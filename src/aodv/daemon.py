#!/usr/bin/env python3
"""Userspace AODV daemon (RFC 3561 subset) with hop-by-hop signed control messages.

One process per UAV, single-threaded: a select() loop on one UDP socket (port 654) plus a timer heap.
Routes are mirrored into the kernel table (`ip route replace X/32 via NH dev IF onlink`) and the
kernel forwards data. Control messages are single UDP datagrams; the kernel fragments big signed
ones (IP_PMTUDISC_DONT). Broadcasts go to 255.255.255.255 (the /24 on-link route is removed, so
only AODV routes exist).

Deviations from the RFC (documented for the paper):
  * route demand comes from --dests (flows this node sources); no packet buffering during discovery
  * the source refreshes its route with a destination-only RREQ every --refresh s (instead of
    observing data traffic) and routes live ACTIVE_ROUTE_TIMEOUT (default 10 s, not 3 s)
  * no expanding ring search (plain flood), no local repair, no gratuitous RREP, RERR on link break only
  * a link counts as broken after --hello-loss (default 3) HELLO intervals of silence
Extension hooks for the attack / trust phases: `malicious` flag (forged RREPs, see
_forge_rrep) and `blacklist` / `blacklist_node(ip)`.
"""

import argparse
import heapq
import itertools
import json
import os
import queue
import random
import select
import signal
import socket
import subprocess
import threading
import time
from typing import TYPE_CHECKING

from aodv import messages as M
from aodv.routing_table import RoutingTable, seq_gt
from crypto.signer import Signer
from metrics.logger import JsonlLogger

if TYPE_CHECKING:
    from trust.watchdog import Watchdog

PORT = 654
BCAST = "255.255.255.255"
NODE_TRAVERSAL = 0.015
NET_DIAMETER = 16
RREQ_RETRIES = 2
PATH_DISCOVERY_TIME = 2 * NODE_TRAVERSAL * NET_DIAMETER * 2
SO_BINDTODEVICE = 25
IP_MTU_DISCOVER, IP_PMTUDISC_DONT = 10, 0


class KernelRoutes:
    """Mirrors AODV routes into the Linux routing table of this namespace."""

    def __init__(self, iface):
        self.iface = iface

    def _ip(self, *args):
        subprocess.run(
            ["ip", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )

    def set(self, dst, nh):
        self._ip(
            "route", "replace", f"{dst}/32", "via", nh, "dev", self.iface, "onlink"
        )

    def delete(self, dst):
        self._ip("route", "del", f"{dst}/32", "dev", self.iface)

    def drop_onlink_subnet(self):
        self._ip("route", "flush", "dev", self.iface)


def parse_station_dump(text):
    """`iw dev X station dump` -> {mac: {tx_failed, tx_packets}} (counters since the peer was added)."""
    out, cur = {}, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Station "):
            cur = out.setdefault(line.split()[1].lower(), {})
        elif cur is not None and line.startswith("tx failed:"):
            cur["tx_failed"] = int(line.split()[-1])
        elif cur is not None and line.startswith("tx packets:"):
            cur["tx_packets"] = int(line.split()[-1])
    return out


def link_failed(prev, cur, min_fail=2, min_ratio=0.5):
    """Link-layer feedback rule: >= min_fail frames to the peer gave up (no 802.11 ACK after all
    retries) since the last sample and they are >= min_ratio of the frames sent to it."""
    df = cur.get("tx_failed", 0) - prev.get("tx_failed", 0)
    dp = cur.get("tx_packets", 0) - prev.get("tx_packets", 0)
    return df >= min_fail and df >= min_ratio * max(dp, 1), df, dp


class AodvDaemon:
    def __init__(
        self,
        ip,
        iface,
        signer,
        log,
        dests=(),
        kernel=None,
        hello_interval=1.0,
        hello_loss=3,
        min_hellos=2,
        active_route_timeout=10.0,
        refresh=5.0,
        malicious=False,
        sock=None,
        clock=time.time,
        mac2ip=None,
        lf_interval=0.0,
        lf_quarantine=3.0,
        bl_timeout=0.0,
        bl_double=False,
        bl_probation=-1.0,
    ):
        self.ip, self.id = ip, M.node_id(ip)
        self.iface, self.signer, self.log = iface, signer, log
        self.dests = list(dests)
        self.kernel = kernel
        self.hello_interval, self.hello_timeout = (
            hello_interval,
            hello_loss * hello_interval,
        )
        self.art, self.refresh = active_route_timeout, refresh
        self.min_hellos = min_hellos
        self.hello_hist = {}  # ip -> recent HELLO arrival times (link-quality filter)
        self.malicious = malicious
        self.blacklist = set()
        self.events = (
            queue.Queue()
        )  # (kind, ip, info) from helper threads (watchdog, link feedback)
        self.mac2ip = {k.lower(): v for k, v in (mac2ip or {}).items()}
        self.lf_interval, self.lf_quarantine = lf_interval, lf_quarantine
        self.quarantine = {}  # ip -> time until which a link-layer-failed neighbour is ignored
        self.watchdog: Watchdog | None = None
        self.bl_timeout = bl_timeout  # 0 = permanent blacklist
        self.bl_until = {}
        self.bl_double = (
            bl_double  # repeat offence doubles the blacklist time (penalty memory)
        )
        self.bl_probation = (
            bl_probation  # on expiry trust restarts at theta + probation (<0: T0)
        )
        self.bl_offences = {}
        self.clock = clock
        self.table = RoutingTable()
        self.seq, self.rreq_id = 1, 0
        self.seen = {}  # (orig, rreq_id) -> expiry
        self.neighbors = {}  # ip -> last heard
        self.pending = {}  # dst -> discovery state
        self.last_ok = {}  # dst -> time of last successful (re)discovery
        self.cooldown = {}  # dst -> no new discovery before this time
        self.timers, self._cnt = [], itertools.count()
        self.sock = sock or self._make_socket()
        self.running = True
        self.t_start = clock()

    # ---------------------------------------------------------------- plumbing
    def _make_socket(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        s.setsockopt(
            socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT
        )  # let the kernel fragment
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, self.iface.encode() + b"\0")
        s.bind(("", PORT))
        s.setblocking(False)
        return s

    def call_later(self, delay, fn, *args):
        h = [self.clock() + delay, next(self._cnt), fn, args, True]
        heapq.heappush(self.timers, h)
        return h

    @staticmethod
    def cancel(h):
        if h:
            h[4] = False

    def run(self, duration=None):
        end = self.clock() + duration if duration else None
        self.log.log(
            "daemon_start",
            ip=self.ip,
            iface=self.iface,
            crypto=self.signer.mode,
            dests=self.dests,
            malicious=self.malicious,
        )
        if self.kernel:
            self.kernel.drop_onlink_subnet()
        self.call_later(random.uniform(0, self.hello_interval), self._hello)
        self.call_later(0.5, self._housekeeping)
        if self.lf_interval > 0 and self.mac2ip:
            threading.Thread(target=self._lf_loop, daemon=True).start()
        while self.running and (end is None or self.clock() < end):
            now = self.clock()
            while self.timers and self.timers[0][0] <= now:
                t = heapq.heappop(self.timers)
                if t[4]:
                    t[2](*t[3])
            wait = (
                max(0.0, min(self.timers[0][0] - self.clock(), 0.2))
                if self.timers
                else 0.2
            )
            r, _, _ = select.select([self.sock], [], [], wait)
            while r:
                try:
                    data, addr = self.sock.recvfrom(65535)
                except BlockingIOError:
                    break
                self.on_datagram(data, addr[0])
        if self.watchdog:
            self.watchdog.close()
        self.log.log("daemon_end", routes=len(self.table.routes))

    # ---------------------------------------------------------------- send / receive
    def send(self, mtype, msg, dst_ip=None):
        """Sign + transmit. dst_ip None = broadcast."""
        body = M.pack_body(mtype, msg)
        t0 = time.perf_counter()
        sig = self.signer.sign(M.signed_part(mtype, self.id, body))
        sign_us = (time.perf_counter() - t0) * 1e6
        data = M.pack_envelope(mtype, self.id, body, sig)
        try:
            self.sock.sendto(data, (dst_ip or BCAST, PORT))
        except OSError as e:
            self.log.log(
                "ctrl_tx_fail", type=M.TYPE_NAMES[mtype], dst=dst_ip, err=str(e)
            )
            return
        self.log.log(
            "ctrl_tx",
            type=M.TYPE_NAMES[mtype],
            bytes=len(data),
            frags=M.fragments(len(data)),
            dst=dst_ip or "bcast",
            sign_us=round(sign_us, 1),
            sig_bytes=len(sig),
        )

    def on_datagram(self, data, src):
        if src == self.ip:
            return  # own broadcast looped back
        try:
            mtype, sender, body, sig = M.unpack_envelope(data)
            msg = M.unpack_body(mtype, body)
        except (ValueError, KeyError):
            self.log.log("ctrl_drop", reason="malformed", src=src, bytes=len(data))
            return
        name = M.TYPE_NAMES[mtype]
        if sender != M.node_id(src):
            self.log.log("ctrl_drop", reason="sender_mismatch", src=src, type=name)
            return
        if self.quarantine.get(src, 0) > self.clock():
            self.log.log("ctrl_drop", reason="quarantine", src=src, type=name)
            return
        if src in self.blacklist:
            self.log.log("ctrl_drop", reason="blacklist", src=src, type=name)
            return
        if mtype != M.HELLO_T and src not in self.neighbors:
            # weak/unidirectional link (RFC 3561 6.8 spirit): only trust nodes whose HELLOs we hear reliably
            self.log.log("ctrl_drop", reason="weak_link", src=src, type=name)
            return
        t0 = time.perf_counter()
        ok = self.signer.verify(sender, M.signed_part(mtype, sender, body), sig)
        verify_us = round((time.perf_counter() - t0) * 1e6, 1)
        if not ok:
            self.log.log(
                "verify_fail", type=name, src=src, bytes=len(data), verify_us=verify_us
            )
            return
        self.log.log(
            "ctrl_rx",
            type=name,
            src=src,
            bytes=len(data),
            frags=M.fragments(len(data)),
            verify_us=verify_us,
        )
        if mtype == M.HELLO_T:
            self._on_hello(src)
        else:
            self._touch_neighbor(src)
        if mtype == M.RREQ_T:
            self._on_rreq(msg, src)
        elif mtype == M.RREP_T:
            self._on_rrep(msg, src)
        elif mtype == M.RERR_T:
            self._on_rerr(msg, src)
        # HELLO: _touch_neighbor is all that is needed

    # ---------------------------------------------------------------- routes
    def _install(self, dst, nh, hops, seq, seq_valid, lifetime, reason):
        r = self.table.update(dst, nh, hops, seq, seq_valid, self.clock() + lifetime)
        if r is not None:
            if self.kernel:
                self.kernel.set(dst, nh)
            self.log.log(
                "route_add", dst=dst, nh=nh, hops=hops, seq=r.seq, reason=reason
            )
        return r

    def _remove(self, route, reason):
        if self.kernel:
            self.kernel.delete(route.dst)
        self.log.log("route_del", dst=route.dst, nh=route.nh, reason=reason)

    def _on_hello(self, ip):
        """A neighbour is declared up once >= min_hellos HELLOs arrived within 5 intervals; it then
        stays up until hello_timeout of silence. Filters out marginal links that only deliver
        the (robust, low-rate) broadcasts occasionally but cannot carry data."""
        now = self.clock()
        hist = [
            t for t in self.hello_hist.get(ip, []) if now - t < 5 * self.hello_interval
        ] + [now]
        self.hello_hist[ip] = hist
        if ip in self.neighbors or len(hist) >= self.min_hellos:
            self._touch_neighbor(ip)

    def _touch_neighbor(self, ip):
        new = ip not in self.neighbors
        self.neighbors[ip] = self.clock()
        self._install(ip, ip, 1, 0, False, self.hello_timeout, "neighbor")
        if new:
            self.log.log("neighbor_up", nbr=ip)

    def _break_link(self, nbr, reason):
        """Invalidate every route via `nbr`, send RERR to precursors, rediscover what we need."""
        self.neighbors.pop(nbr, None)
        self.hello_hist.pop(nbr, None)
        lost = []
        for r in self.table.routes_via(nbr):
            self.table.invalidate(r.dst)
            self._remove(r, reason)
            lost.append(r)
        self.log.log("link_break", nbr=nbr, reason=reason, routes=len(lost))
        self._send_rerr(lost)
        self._demand()

    def _send_rerr(self, lost):
        lost = [r for r in lost if r.precursors]
        if not lost:
            return
        pre = set().union(*(r.precursors for r in lost))
        msg = M.Rerr(0, [(r.dst, r.seq) for r in lost])
        for r in lost:
            r.precursors = set()
        if len(pre) == 1:
            self.send(M.RERR_T, msg, next(iter(pre)))
        else:
            self.send(M.RERR_T, msg)

    def blacklist_node(self, ip, reason="trust"):
        """Trust-phase hook: ignore `ip` from now on, flush routes via it, rediscover."""
        if ip in self.blacklist:
            return
        self.blacklist.add(ip)
        n = self.bl_offences.get(ip, 0)
        self.bl_offences[ip] = n + 1
        if self.bl_timeout > 0:
            dur = self.bl_timeout * (2**n if self.bl_double else 1)
            self.bl_until[ip] = self.clock() + dur
        self.log.log("blacklist", node=ip, reason=reason)
        self._break_link(ip, "blacklist")

    # ---------------------------------------------------------------- HELLO / housekeeping
    def _hello(self):
        m = M.Rrep(0, 0, 0, self.ip, self.seq, self.ip, int(self.hello_timeout * 1000))
        self.send(M.HELLO_T, m)
        self.call_later(self.hello_interval * random.uniform(0.9, 1.1), self._hello)

    def _lf_loop(self):
        """Link-layer feedback: poll `iw station dump` and report next hops whose unicast frames fail."""
        prev = {}
        while self.running:
            time.sleep(self.lf_interval)
            try:
                out = subprocess.run(
                    ["iw", "dev", self.iface, "station", "dump"],
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                ).stdout
            except (OSError, subprocess.SubprocessError):
                continue
            cur = parse_station_dump(out)
            for mac, c in cur.items():
                ip = self.mac2ip.get(mac)
                if ip is None or mac not in prev:
                    continue
                bad, df, dp = link_failed(prev[mac], c)
                if bad:
                    self.events.put(("lf", ip, {"failed": df, "sent": dp}))
            prev = cur

    def _drain_events(self):
        while True:
            try:
                kind, ip, info = self.events.get_nowait()
            except queue.Empty:
                return
            if kind == "blacklist":
                self.blacklist_node(ip, "trust")
            elif kind == "lf" and ip in self.neighbors and ip not in self.blacklist:
                self.log.log("lf_break", nbr=ip, **info)
                self.quarantine[ip] = self.clock() + self.lf_quarantine
                self._break_link(ip, "link_feedback")

    def _housekeeping(self):
        now = self.clock()
        self._drain_events()
        for ip in [i for i, t in self.bl_until.items() if t <= now]:
            del self.bl_until[ip]
            self.blacklist.discard(ip)
            if self.watchdog:
                self.watchdog.reset(
                    ip,
                    None
                    if self.bl_probation < 0
                    else self.watchdog.table.theta + self.bl_probation,
                )
            self.log.log("unblacklist", node=ip)
        for nbr in [
            n for n, t in self.neighbors.items() if now - t > self.hello_timeout
        ]:
            self._break_link(nbr, "hello_timeout")
        for r in self.table.expired(now):
            self.table.invalidate(r.dst)
            self._remove(r, "expired")
        self.seen = {k: v for k, v in self.seen.items() if v > now}
        self._demand()
        self.call_later(0.25, self._housekeeping)

    # ---------------------------------------------------------------- route discovery (source side)
    def _demand(self):
        now = self.clock()
        if now < self.t_start + (self.min_hellos + 2) * self.hello_interval:
            return  # let HELLOs establish neighbours first
        for d in self.dests:
            if d in self.pending or now < self.cooldown.get(d, 0):
                continue
            r = self.table.valid(d, now)
            if r is None:
                self._discover(d, "repair" if d in self.last_ok else "initial")
            elif d not in self.last_ok:
                self._discover(d, "initial")
            elif now - self.last_ok[d] > self.refresh:
                self._discover(
                    d, "refresh"
                )  # destination-only RREQ keeps the whole path alive

    def _discover(self, dst, reason):
        self.pending[dst] = {
            "t0": self.clock(),
            "tries": 0,
            "reason": reason,
            "timer": None,
        }
        self._send_rreq(dst)

    def _send_rreq(self, dst):
        st = self.pending[dst]
        old = self.table.get(dst)
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        self.rreq_id += 1
        flags = M.F_D if st["reason"] == "refresh" else 0
        if old is not None and old.seq_valid:
            dseq = old.seq
        else:
            dseq, flags = 0, flags | M.F_U
        self.seen[(self.ip, self.rreq_id)] = self.clock() + PATH_DISCOVERY_TIME
        self.send(
            M.RREQ_T, M.Rreq(flags, 0, self.rreq_id, dst, dseq, self.ip, self.seq)
        )
        self.log.log(
            "rreq_sent",
            dst=dst,
            rreq_id=self.rreq_id,
            attempt=st["tries"],
            reason=st["reason"],
        )
        wait = 2 * NODE_TRAVERSAL * NET_DIAMETER * (2 ** st["tries"])
        st["tries"] += 1
        st["timer"] = self.call_later(wait, self._rreq_timeout, dst)

    def _rreq_timeout(self, dst):
        st = self.pending.get(dst)
        if st is None:
            return
        if st["tries"] <= RREQ_RETRIES:
            self._send_rreq(dst)
            return
        del self.pending[dst]
        self.cooldown[dst] = self.clock() + 0.5
        self.log.log("discovery_fail", dst=dst, reason=st["reason"])

    def _discovery_done(self, dst, hops):
        st = self.pending.pop(dst, None)
        self.last_ok[dst] = self.clock()
        if st:
            self.cancel(st["timer"])
            self.log.log(
                "route_installed",
                dst=dst,
                hops=hops,
                reason=st["reason"],
                delay_ms=round((self.clock() - st["t0"]) * 1e3, 2),
                attempts=st["tries"],
            )

    # ---------------------------------------------------------------- message handlers
    def _on_rreq(self, q, prev):
        key = (q.orig, q.rreq_id)
        if q.orig == self.ip or key in self.seen:
            return
        self.seen[key] = self.clock() + PATH_DISCOVERY_TIME
        hops = q.hop + 1
        rev_life = max(PATH_DISCOVERY_TIME, self.art / 2)
        self._install(q.orig, prev, hops, q.orig_seq, True, rev_life, "rreq_reverse")
        if q.dst == self.ip:
            if not (q.flags & M.F_U) and seq_gt(q.dst_seq, self.seq):
                self.seq = q.dst_seq
            self.seq = (
                self.seq + 1
            ) & 0xFFFFFFFF  # fresh seq on every reply (RFC 6.6.1 allows)
            self.send(
                M.RREP_T,
                M.Rrep(0, 0, 0, self.ip, self.seq, q.orig, int(2 * self.art * 1000)),
                prev,
            )
            return
        if self.malicious:
            self._forge_rrep(q, prev)
            return
        r = self.table.valid(q.dst, self.clock())
        if (
            r is not None
            and r.seq_valid
            and not (q.flags & M.F_D)
            and not (q.flags & M.F_U)
            and not seq_gt(q.dst_seq, r.seq)
            and r.hops > 0
            and q.dst != q.orig
        ):
            r.precursors.add(prev)
            rev = self.table.get(q.orig)
            if rev:
                rev.precursors.add(r.nh)
            life = max(int((r.expiry - self.clock()) * 1000), 0)
            self.send(M.RREP_T, M.Rrep(0, 0, r.hops, q.dst, r.seq, q.orig, life), prev)
            return
        if hops >= NET_DIAMETER:
            return
        fwd = q._replace(hop=hops)
        self.call_later(
            random.uniform(0, 0.01), self.send, M.RREQ_T, fwd
        )  # jitter vs. collisions

    def _forge_rrep(self, q, prev):
        """Sinkhole hook (phase P4): claim a 1-hop route with an inflated sequence number."""
        fake_seq = (q.dst_seq + 100) & 0xFFFFFFFF
        self.send(
            M.RREP_T,
            M.Rrep(0, 0, 1, q.dst, fake_seq, q.orig, int(2 * self.art * 1000)),
            prev,
        )
        self.log.log("forged_rrep", victim=q.orig, dst=q.dst, seq=fake_seq, to=prev)

    def _on_rrep(self, p, prev):
        hops = p.hop + 1
        if p.dst == self.ip:
            return
        fwd = self._install(
            p.dst, prev, hops, p.dst_seq, True, p.lifetime_ms / 1000.0, "rrep"
        )
        if p.orig == self.ip:
            if self.table.valid(p.dst, self.clock()):
                self._discovery_done(p.dst, hops)
            return
        if fwd is None:  # not better than what we have: do not forward
            return
        rev = self.table.valid(p.orig, self.clock())
        if rev is None:
            return
        fwd.precursors.add(rev.nh)
        r_prev = self.table.get(prev)
        if r_prev:
            r_prev.precursors.add(rev.nh)
        self.send(M.RREP_T, p._replace(hop=hops), rev.nh)

    def _on_rerr(self, e, prev):
        if self.watchdog:
            self.watchdog.grace(prev)
        lost = []
        for dst, seq in e.dests:
            r = self.table.valid(dst)
            if r is not None and r.nh == prev:
                self.table.invalidate(dst, seq)
                self._remove(r, "rerr")
                lost.append(r)
        self._send_rerr(lost)
        if lost:
            self._demand()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", required=True)
    ap.add_argument("--iface", required=True)
    ap.add_argument("--crypto", default="none")
    ap.add_argument(
        "--keys", default=os.path.join(os.path.dirname(__file__), "..", "..", "keys")
    )
    ap.add_argument(
        "--dests", default="", help="comma list of IPs this node sources traffic to"
    )
    ap.add_argument("--log", required=True)
    ap.add_argument("--duration", type=float, default=None)
    ap.add_argument("--hello-interval", type=float, default=1.0)
    ap.add_argument("--hello-loss", type=int, default=3)
    ap.add_argument("--min-hellos", type=int, default=2)
    ap.add_argument("--route-timeout", type=float, default=10.0)
    ap.add_argument("--refresh", type=float, default=5.0)
    ap.add_argument("--malicious", action="store_true")
    ap.add_argument(
        "--macs",
        default=None,
        help="JSON file {mac: ip} of all nodes (watchdog, link feedback)",
    )
    ap.add_argument(
        "--lf-interval",
        type=float,
        default=0.0,
        help="link-layer feedback poll period in s (0 = off)",
    )
    ap.add_argument("--lf-quarantine", type=float, default=3.0)
    ap.add_argument(
        "--bl-timeout",
        type=float,
        default=0.0,
        help="blacklist entries expire after s (0 = never)",
    )
    ap.add_argument(
        "--bl-double",
        action="store_true",
        help="repeat offence doubles the blacklist time",
    )
    ap.add_argument(
        "--trust-probation",
        type=float,
        default=-1,
        help="after expiry T = theta + this (<0: T0)",
    )
    ap.add_argument(
        "--trust-min-obs",
        type=int,
        default=0,
        help="cumulative S needed before a blacklist decision",
    )
    ap.add_argument(
        "--trust-exempt",
        action="store_true",
        help="no drop count if the neighbour sent a RERR",
    )
    ap.add_argument(
        "--trust",
        action="store_true",
        help="run the trust watchdog (needs --macs, a mon iface)",
    )
    ap.add_argument(
        "--mon",
        default=None,
        help="monitor interface (default <iface minus -wlan0>-mon0)",
    )
    ap.add_argument("--trust-alpha", type=float, default=0.6)
    ap.add_argument("--trust-theta", type=float, default=0.5)
    ap.add_argument("--trust-t0", type=float, default=1.0)
    ap.add_argument("--trust-window", type=float, default=1.0)
    ap.add_argument("--trust-min-s", type=int, default=3)
    ap.add_argument("--trust-min-conf", type=float, default=0.75)
    ap.add_argument("--trust-grace", type=float, default=3.0)
    ap.add_argument("--trust-deadline", type=float, default=0.2)
    ap.add_argument(
        "--trust-min-sig",
        type=float,
        default=-200.0,
        help="discard windows of neighbours whose mean RSSI (dBm) is below this",
    )
    ap.add_argument(
        "--trust-debug",
        default=None,
        help="write a ground-truth frame/decision log (jsonl path)",
    )
    a = ap.parse_args()
    log = JsonlLogger(a.log)
    mac2ip = {}
    if a.macs:
        with open(a.macs) as fh:
            mac2ip = json.load(fh)
    d = AodvDaemon(
        a.ip,
        a.iface,
        Signer(a.crypto, M.node_id(a.ip), a.keys),
        log,
        dests=[x for x in a.dests.split(",") if x],
        kernel=KernelRoutes(a.iface),
        hello_interval=a.hello_interval,
        hello_loss=a.hello_loss,
        min_hellos=a.min_hellos,
        active_route_timeout=a.route_timeout,
        refresh=a.refresh,
        malicious=a.malicious,
        mac2ip=mac2ip,
        lf_interval=a.lf_interval,
        lf_quarantine=a.lf_quarantine,
        bl_timeout=a.bl_timeout,
        bl_double=a.bl_double,
        bl_probation=a.trust_probation,
    )
    if a.trust:
        from trust.watchdog import Watchdog

        with open(f"/sys/class/net/{a.iface}/address") as fh:
            own = fh.read().strip()
        wd = Watchdog(
            own,
            mac2ip,
            log,
            on_blacklist=lambda ip: d.events.put(("blacklist", ip, {})),
            alpha=a.trust_alpha,
            theta=a.trust_theta,
            t0=a.trust_t0,
            min_s=a.trust_min_s,
            window=a.trust_window,
            deadline=a.trust_deadline,
            grace=a.trust_grace,
            min_conf=a.trust_min_conf,
            min_obs=a.trust_min_obs,
            exempt=a.trust_exempt,
            min_sig=a.trust_min_sig,
            dbg=JsonlLogger(a.trust_debug) if a.trust_debug else None,
        )
        d.watchdog = wd
        wd.start(a.mon or a.iface.replace("-wlan0", "-mon0"))

    def stop(*_):
        d.running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    d.run(a.duration)
    log.close()


if __name__ == "__main__":
    main()
