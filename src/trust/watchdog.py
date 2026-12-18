"""Local-trust watchdog (P5): overhears next-hop forwarding on the monitor interface.

For every data frame this node transmits (addr2 == own MAC) to a next hop j that is not the IP
destination, the frame key (ip.src, ip.dst, ip.id) is recorded with a deadline (default 200 ms).
If a frame transmitted by j (addr2 == MAC(j)) with the same key is seen before the deadline, the
packet counts as forwarded (F), otherwise only as sent (S). Per window (1 s) and neighbour with
S >= min_s the trust value is updated:  T <- alpha*T + (1-alpha)*F/S  (T0 = 1). T < theta fires
`on_blacklist(j)` once.

Thread model: the sniffer thread calls Watchdog.on_frame(); a ticker thread calls tick() once per
window; both share state under one lock. on_blacklist is called from the ticker thread - the
daemon only enqueues the node and applies it from its select loop (thread-safe).
Retransmissions (802.11 retry flag, same key) neither create a new record nor count twice.
"""

import threading
import time
from pathlib import Path

from metrics.logger import JsonlLogger  # noqa: F401  (type reference only)

UDP, AODV_PORT = 17, 654


class TrustTable:
    def __init__(self, alpha=0.6, theta=0.5, t0=1.0, min_s=3):
        self.alpha, self.theta, self.t0, self.min_s = alpha, theta, t0, min_s
        self.T = {}
        self.win = {}  # nbr -> [S, F] of the current window

    def count(self, nbr, forwarded):
        w = self.win.setdefault(nbr, [0, 0])
        w[0] += 1
        w[1] += 1 if forwarded else 0

    def close_window(self):
        """Returns [(nbr, S, F, T, updated)] for neighbours with S > 0 and resets the counters."""
        out = []
        for nbr, (s, f) in self.win.items():
            t = self.T.get(nbr, self.t0)
            upd = s >= self.min_s
            if upd:
                t = self.alpha * t + (1 - self.alpha) * f / s
                self.T[nbr] = t
            out.append((nbr, s, f, t, upd))
        self.win = {}
        return out


class Watchdog:
    def __init__(
        self,
        own_mac,
        mac2ip,
        log,
        on_blacklist=None,
        alpha=0.6,
        theta=0.5,
        t0=1.0,
        min_s=3,
        window=1.0,
        deadline=0.2,
        clock=time.time,
        grace=3.0,
        min_conf=0.75,
        conf_windows=5,
        min_obs=0,
        exempt=False,
        dbg=None,
        min_sig=-200.0,
    ):
        self.own = own_mac.lower()
        self.dbg = dbg  # optional JsonlLogger: ground-truth frame/decision log (off by default)
        self.mac2ip = {k.lower(): v for k, v in mac2ip.items()}
        self.log, self.on_blacklist = log, on_blacklist
        self.table = TrustTable(alpha, theta, t0, min_s)
        self.window, self.deadline, self.clock = window, deadline, clock
        self.pending = {}  # key -> (t, nbr_ip)
        self.done = {}  # key -> t (resolved/expired: ignore retries and duplicates)
        self.flagged = set()
        self.min_obs, self.exempt = (
            min_obs,
            exempt,
        )  # cumulative-S gate; RERR exemption for benign failures
        self.cum_s = {}  # nbr -> S summed over all windows
        self.last_rerr = {}  # nbr -> time of its last RERR to us
        self.grace_s = grace
        # Overhearing confidence per transmitter: fraction of j's 802.11 sequence numbers we heard.
        # Below min_conf the watchdog cannot tell "j dropped it" from "we missed j's frame"
        # (marginal link, > ~0.8 of the radio range), so the window is not used.
        self.min_conf, self.conf_windows = min_conf, conf_windows
        # Marginal-link gate: a data frame (~600 B) is lost at the observer far more often than a small
        # HELLO at the same SNR, so seq gaps of the frames we do hear cannot reveal a link on which we
        # miss (almost) all of j's data frames. The mean RSSI of j's frames is the directly observable
        # proxy; below min_sig (dBm) the window is not used.
        self.min_sig = min_sig
        self.sig_cur, self.sig_hist = {}, {}
        self.last_seq = {}  # nbr ip -> last 12-bit seq heard
        self.seq_cur = {}  # nbr -> [heard, expected] in the current window
        self.seq_hist = {}  # nbr -> list of past windows [heard, expected]
        self.grace_until = {}  # nbr -> no samples for it until then (it announced a route break)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.iface: str | None = None  # set by start()
        self.stats = {
            "frames": 0,
            "own_tx": 0,
            "tracked": 0,
            "forwarded": 0,
            "expired": 0,
            "own_txfail": 0,
            "graced": 0,
        }

    def on_seq(self, addr2, seq, retry=False, addr1=None, sig=None):
        """Any overheard frame of a neighbour: track gaps in its 802.11 sequence numbers. mac80211 keeps
        one counter per (receiver, TID) for QoS data, so gaps are counted per (transmitter, receiver)."""
        nbr = self.mac2ip.get((addr2 or "").lower())
        if nbr is None or retry:
            return
        with self.lock:
            if sig is not None:
                sc = self.sig_cur.setdefault(nbr, [0.0, 0])
                sc[0] += sig
                sc[1] += 1
            last = self.last_seq.get((nbr, addr1))
            self.last_seq[(nbr, addr1)] = seq
            c = self.seq_cur.setdefault(nbr, [0, 0])
            d = 1 if last is None else (seq - last) % 4096
            if d == 0 or d > 200:  # duplicate, or resync after a long silence
                d = 1 if d else 0
            c[0] += 1 if d else 0
            c[1] += d

    def mean_sig(self, nbr):
        h = self.sig_hist.get(nbr, [])
        n = sum(x[1] for x in h)
        return sum(x[0] for x in h) / n if n else None

    def confidence(self, nbr):
        h = self.seq_hist.get(nbr, [])
        heard = sum(x[0] for x in h)
        exp = sum(x[1] for x in h)
        return heard / exp if exp >= 10 else 1.0

    # ------------------------------------------------------------------ frame input
    def on_frame(
        self,
        t,
        addr1,
        addr2,
        ip_src,
        ip_dst,
        ip_id,
        proto,
        dport,
        retry=False,
        acked=True,
        sig=None,
    ):
        """One overheard 802.11 data frame carrying IP. t = capture time (s)."""
        if proto == UDP and dport == AODV_PORT:
            return
        addr1, addr2 = (addr1 or "").lower(), (addr2 or "").lower()
        key = (ip_src, ip_dst, ip_id)
        if self.dbg:
            self.dbg.log(
                "f",
                pt=t,
                a1=addr1,
                a2=addr2,
                k=list(key),
                r=int(retry),
                ok=int(acked),
                sig=sig,
            )
        with self.lock:
            self.stats["frames"] += 1
            if addr2 == self.own:
                self.stats["own_tx"] += 1
                nbr = self.mac2ip.get(addr1)
                if nbr is None or nbr == ip_dst or addr1 == "ff:ff:ff:ff:ff:ff":
                    return  # unknown, broadcast, or j is the final destination
                if key in self.pending or key in self.done:
                    return  # 802.11 retransmission of a frame we already track
                if (
                    not acked
                ):  # radiotap TX flag FAIL: j never ACKed at the MAC layer, so
                    self.done[key] = (
                        t  # the frame was lost on the link, not dropped by j: no sample
                    )
                    self.stats["own_txfail"] += 1
                    return
                if self.grace_until.get(nbr, 0) > t:
                    self.stats["graced"] += 1
                    return
                self.pending[key] = (t, nbr)
                self.stats["tracked"] += 1
                return
            rec = self.pending.get(key)
            if rec is not None and self.mac2ip.get(addr2) == rec[1]:
                del self.pending[key]
                self.done[key] = t
                if self.dbg:
                    self.dbg.log(
                        "fwd", k=list(key), nbr=rec[1], lat=round(t - rec[0], 4)
                    )
                if t - rec[0] <= self.deadline:
                    self.table.count(rec[1], True)
                    self.stats["forwarded"] += 1
                else:  # arrived after the deadline (sniffer lag): counts as dropped
                    self.table.count(rec[1], False)

    def grace(self, nbr, now=None):
        """`nbr` just sent us a RERR: it lost a route and will legitimately not forward for a moment
        (e.g. while it re-discovers after blacklisting the attacker). Do not blame it meanwhile."""
        with self.lock:
            now = self.clock() if now is None else now
            self.last_rerr[nbr] = now
            self.grace_until[nbr] = now + self.grace_s

    def reset(self, nbr, t=None):
        """Blacklist entry expired: T back to T0 (or to `t` = probation value), alarm can fire again."""
        with self.lock:
            if t is None:
                self.table.T.pop(nbr, None)
            else:
                self.table.T[nbr] = t
            self.flagged.discard(nbr)

    # ------------------------------------------------------------------ window processing
    def tick(self, now=None):
        """Expire records, close the window, update trust, fire blacklists. Returns fired nodes."""
        now = self.clock() if now is None else now
        fired = []
        with self.lock:
            for key, (t, nbr) in list(self.pending.items()):
                if now - t > self.deadline + 0.3:  # +0.3 s slack for sniffer lag
                    del self.pending[key]
                    self.done[key] = t
                    if self.dbg:
                        self.dbg.log(
                            "exp",
                            k=list(key),
                            nbr=nbr,
                            pt=t,
                            exempt=int(
                                self.exempt and self.last_rerr.get(nbr, -1e9) >= t - 0.5
                            ),
                        )
                    if self.exempt and self.last_rerr.get(nbr, -1e9) >= t - 0.5:
                        self.stats["exempt"] = (
                            self.stats.get("exempt", 0) + 1
                        )  # nbr lost its route: benign
                        continue
                    self.table.count(nbr, False)
                    self.stats["expired"] += 1
            self.done = {k: v for k, v in self.done.items() if now - v < 2.0}
            for nbr, c in self.seq_cur.items():
                h = self.seq_hist.setdefault(nbr, [])
                h.append(c)
                del h[: -self.conf_windows]
            self.seq_cur = {}
            for nbr, c in self.sig_cur.items():
                h = self.sig_hist.setdefault(nbr, [])
                h.append(c)
                del h[: -self.conf_windows]
            self.sig_cur = {}
            for nbr, (s, f) in list(self.table.win.items()):
                ms = self.mean_sig(nbr)
                if self.confidence(nbr) < self.min_conf or (
                    ms is not None and ms < self.min_sig
                ):  # cannot judge nbr: discard the window
                    self.table.win[nbr] = [
                        min(s, 2),
                        0,
                    ]  # (S<min_s: no update, T unchanged)
            rows = self.table.close_window()
            for nbr, s, f, t, upd in rows:
                self.cum_s[nbr] = self.cum_s.get(nbr, 0) + s
                self.log.log(
                    "trust",
                    nbr=nbr,
                    S=s,
                    F=f,
                    T=round(t, 4),
                    upd=upd,
                    conf=round(self.confidence(nbr), 3),
                    sig=None if (ms := self.mean_sig(nbr)) is None else round(ms, 1),
                )
                if (
                    upd
                    and t < self.table.theta
                    and nbr not in self.flagged
                    and self.cum_s[nbr] >= self.min_obs
                ):
                    self.flagged.add(nbr)
                    fired.append(nbr)
        for nbr in fired:
            self.log.log("trust_alarm", nbr=nbr, T=round(self.table.T[nbr], 4))
            if self.on_blacklist:
                self.on_blacklist(nbr)
        return fired

    # ------------------------------------------------------------------ threads
    def _ticker(self):
        while not self.stop.wait(self.window):
            self.tick()

    def _sniffer(self, iface):
        from scapy.layers.dot11 import Dot11, RadioTap
        from scapy.layers.inet import IP
        from scapy.layers.inet import UDP as SUDP
        from scapy.sendrecv import sniff

        def prn(pkt):
            self.stats["sniffed"] = self.stats.get("sniffed", 0) + 1
            if not pkt.haslayer(Dot11):
                return
            d = pkt[Dot11]
            if d.type != 2:
                return
            sig = (
                getattr(pkt[RadioTap], "dBm_AntSignal", None)
                if pkt.haslayer(RadioTap)
                else None
            )
            self.on_seq(
                d.addr2, int(d.SC) >> 4, bool(int(d.FCfield) & 0x08), d.addr1, sig
            )
            if not pkt.haslayer(IP):
                return
            ip = pkt[IP]
            tx = (
                getattr(pkt[RadioTap], "TXFlags", None)
                if pkt.haslayer(RadioTap)
                else None
            )
            acked = not (tx is not None and int(tx) & 1)
            dport = pkt[SUDP].dport if pkt.haslayer(SUDP) else None
            self.on_frame(
                float(pkt.time),
                d.addr1,
                d.addr2,
                ip.src,
                ip.dst,
                ip.id,
                ip.proto,
                dport,
                bool(int(d.FCfield) & 0x08),
                acked,
                sig,
            )

        sniff(
            iface=iface, prn=prn, store=False, stop_filter=lambda _: self.stop.is_set()
        )

    def start(self, iface):
        self.iface = iface
        threading.Thread(target=self._ticker, daemon=True).start()
        threading.Thread(target=self._sniffer, args=(iface,), daemon=True).start()
        self.log.log(
            "watchdog_start",
            iface=iface,
            alpha=self.table.alpha,
            theta=self.table.theta,
            window=self.window,
            deadline=self.deadline,
            min_s=self.table.min_s,
        )

    def close(self):
        self.stop.set()
        if self.dbg:
            try:
                st = {
                    k: int(
                        Path(f"/sys/class/net/{self.iface}/statistics/{k}").read_text()
                    )
                    for k in ("rx_packets", "rx_dropped")
                }
            except (OSError, ValueError):
                st = {}
            self.dbg.log("end", sniffed=self.stats.get("sniffed", 0), **st)
            self.dbg.close()
        self.log.log("watchdog_end", **self.stats)
