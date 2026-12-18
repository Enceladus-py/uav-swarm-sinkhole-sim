"""Offline tests (no root): python tests/test_aodv.py   (or pytest -q tests if available)."""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)
from aodv import messages as M
from aodv.daemon import AodvDaemon
from aodv.routing_table import RoutingTable, seq_gt
from crypto.signer import MODES, Signer, generate_keypair


def test_roundtrip():
    msgs = {
        M.RREQ_T: M.Rreq(M.F_D | M.F_U, 3, 77, "10.0.0.5", 9, "10.0.0.1", 12),
        M.RREP_T: M.Rrep(0, 0, 2, "10.0.0.254", 40, "10.0.0.1", 20000),
        M.HELLO_T: M.Rrep(0, 0, 0, "10.0.0.3", 5, "10.0.0.3", 3000),
        M.RERR_T: M.Rerr(0, [("10.0.0.5", 3), ("10.0.0.254", 4000000000)]),
    }
    for t, m in msgs.items():
        body = M.pack_body(t, m)
        assert M.unpack_body(t, body) == m
        env = M.pack_envelope(t, 7, body, b"sig" * 5)
        assert M.unpack_envelope(env) == (t, 7, body, b"sig" * 5)
        try:
            M.unpack_envelope(env[:-1])
            assert False, "truncated accepted"
        except ValueError:
            pass
    assert M.node_id("10.0.0.254") == 254
    assert M.fragments(1472) == 1 and M.fragments(1473) == 2 and M.fragments(3400) == 3


def test_signer_all_modes():
    with tempfile.TemporaryDirectory() as d:
        for mode in MODES:
            if mode != "none":
                os.makedirs(os.path.join(d, mode))
                pks = {}
                for i in (1, 2):
                    sk, pk = generate_keypair(mode)
                    Path(d, mode, f"{i}.sk").write_bytes(sk)
                    pks[str(i)] = pk.hex()
                Path(d, mode, "pubkeys.json").write_text(json.dumps(pks))
            s1, s2 = Signer(mode, 1, d), Signer(mode, 2, d)
            msg = b"type|sender|body" * 3
            sig = s1.sign(msg)
            assert s2.verify(1, msg, sig), mode
            if mode == "none":
                continue
            assert not s2.verify(1, msg + b"x", sig), mode  # tampered message
            bad = bytearray(sig)
            bad[len(bad) // 2] ^= 1
            assert not s2.verify(1, msg, bytes(bad)), mode  # tampered signature
            assert not s2.verify(2, msg, sig), mode  # wrong claimed signer
            assert not s2.verify(99, msg, sig), mode  # unknown signer
            assert not s2.verify(1, msg, b""), mode


def _some(x):
    """Assert a lookup found something (also narrows Optional for the type checker)."""
    assert x is not None
    return x


def test_routing_table():
    t = RoutingTable()
    assert t.update("d", "a", 3, 10, True, 100) is not None
    assert t.update("d", "b", 3, 10, True, 100) is None  # same seq, not fewer hops
    assert _some(t.update("d", "b", 2, 10, True, 100)).nh == "b"  # fewer hops wins
    assert t.update("d", "c", 5, 9, True, 100) is None  # older seq rejected
    assert _some(t.update("d", "c", 5, 11, True, 100)).nh == "c"  # newer seq wins
    _some(t.get("d")).precursors.add("p")
    assert t.routes_via("c") and not t.routes_via("a")
    r = _some(t.invalidate("d"))
    assert not r.valid and r.seq == 12 and t.valid("d") is None
    assert (
        t.update("d", "a", 9, 12, True, 100) is not None
    )  # invalid route replaced even if longer
    assert _some(t.get("d")).precursors == set()
    t.invalidate("d", 500)
    assert _some(t.get("d")).seq == 500
    assert t.expired(1000) == []
    t.update("e", "x", 1, 1, True, 5)
    assert [r.dst for r in t.expired(6)] == ["e"]
    assert seq_gt(1, 0xFFFFFFFF) and not seq_gt(0xFFFFFFFF, 1)


class FakeSock:
    def __init__(self):
        self.out = []

    def sendto(self, data, addr):
        self.out.append((data, addr))


class FakeKernel:
    def __init__(self):
        self.r = {}

    def set(self, d, nh):
        self.r[d] = nh

    def delete(self, d):
        self.r.pop(d, None)


class NullLog:
    def __init__(self):
        self.ev = []

    def log(self, e, **kw):
        self.ev.append((e, kw))


def _node(ip, now, dests=(), **kw):
    kw.setdefault("min_hellos", 1)
    sock, k, log = FakeSock(), FakeKernel(), NullLog()
    d = AodvDaemon(
        ip,
        "x",
        Signer("none"),
        log,
        dests=dests,
        kernel=k,
        sock=sock,
        clock=lambda: now[0],
        **kw,
    )
    d.t_start = -1e9  # skip the start-up grace period
    return d, sock, k, log


def _deliver(sock, dst_node, src_ip):
    out, sock.out = sock.out, []
    for data, _ in out:
        dst_node.on_datagram(data, src_ip)


def test_discovery_and_link_break():
    """A(1) - B(2) - C(254): discovery, RREP precursor setup, link break -> RERR -> rediscovery."""
    now = [100.0]
    A, sa, ka, la = _node("10.0.0.1", now, dests=["10.0.0.254"])
    B, sb, kb, lb = _node("10.0.0.2", now)
    C, sc, _kc, lc = _node("10.0.0.254", now)
    A.neighbors["10.0.0.2"] = B.neighbors["10.0.0.1"] = B.neighbors["10.0.0.254"] = now[
        0
    ]
    C.neighbors["10.0.0.2"] = now[0]
    A._discover("10.0.0.254", "initial")
    B.timers.clear()
    _deliver(sa, B, "10.0.0.1")
    assert kb.r["10.0.0.1"] == "10.0.0.1"
    for t in list(B.timers):  # run RREQ forwarding jitter timer
        B.timers.remove(t)
        t[2](*t[3])
    assert [e for e in lb.ev if e[0] == "ctrl_tx" and e[1]["type"] == "RREQ"]
    _deliver(sb, C, "10.0.0.2")
    _deliver(sb, C, "10.0.0.2")  # duplicate RREQ id ignored
    assert len([e for e in lc.ev if e[0] == "ctrl_tx"]) == 1
    _deliver(sc, B, "10.0.0.254")
    assert kb.r["10.0.0.254"] == "10.0.0.254"
    _deliver(sb, A, "10.0.0.2")
    assert ka.r["10.0.0.254"] == "10.0.0.2"
    assert _some(A.table.get("10.0.0.254")).hops == 2 and not A.pending
    assert any(e[0] == "route_installed" for e in la.ev)
    assert _some(B.table.get("10.0.0.254")).precursors == {"10.0.0.1"}
    # B loses neighbour C: RERR to A, A invalidates and starts rediscovery
    sb.out.clear()
    B._break_link("10.0.0.254", "hello_timeout")
    assert "10.0.0.254" not in kb.r
    assert len(sb.out) == 1 and sb.out[0][1][0] == "10.0.0.1"
    _deliver(sb, A, "10.0.0.2")
    assert "10.0.0.254" not in ka.r and "10.0.0.254" in A.pending
    assert _some(A.table.get("10.0.0.254")).seq > 0


def test_blacklist_and_signature_drop():
    now = [0.0]
    A, _sa, ka, la = _node("10.0.0.1", now)
    B, sb, _kb, _lb = _node("10.0.0.2", now)
    B._hello()
    data = sb.out[0][0]
    A.on_datagram(data, "10.0.0.2")
    assert ka.r.get("10.0.0.2") == "10.0.0.2"
    A.blacklist_node("10.0.0.2")
    assert "10.0.0.2" not in ka.r
    A.on_datagram(data, "10.0.0.2")
    assert "10.0.0.2" not in ka.r and la.ev[-1][1].get("reason") == "blacklist"
    A.on_datagram(b"\x01\x00", "10.0.0.9")  # malformed
    assert la.ev[-1][1]["reason"] == "malformed"


def test_weak_link_filter():
    now = [0.0]
    A, _sa, ka, la = _node("10.0.0.1", now, min_hellos=3)
    B, sb, _kb, _lb = _node("10.0.0.2", now)
    B._hello()
    hello = sb.out[0][0]
    for i in range(2):
        now[0] += 1
        A.on_datagram(hello, "10.0.0.2")
    assert "10.0.0.2" not in ka.r
    A.on_datagram(
        M.pack_envelope(
            M.RREQ_T,
            2,
            M.pack_body(M.RREQ_T, M.Rreq(0, 0, 1, "10.0.0.9", 0, "10.0.0.2", 1)),
            b"",
        ),
        "10.0.0.2",
    )
    assert la.ev[-1][1].get("reason") == "weak_link"
    now[0] += 1
    A.on_datagram(hello, "10.0.0.2")
    assert ka.r.get("10.0.0.2") == "10.0.0.2"


def test_signed_tamper_rejected():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "ecdsa"))
        pks = {}
        for i in (1, 2):
            sk, pk = generate_keypair("ecdsa")
            Path(d, "ecdsa", f"{i}.sk").write_bytes(sk)
            pks[str(i)] = pk.hex()
        Path(d, "ecdsa", "pubkeys.json").write_text(json.dumps(pks))
        la, lb = NullLog(), NullLog()
        sock = FakeSock()
        A = AodvDaemon(
            "10.0.0.1",
            "x",
            Signer("ecdsa", 1, d),
            la,
            sock=FakeSock(),
            kernel=FakeKernel(),
        )
        B = AodvDaemon(
            "10.0.0.2", "x", Signer("ecdsa", 2, d), lb, sock=sock, kernel=FakeKernel()
        )
        B._hello()
        data = bytearray(sock.out[0][0])
        A.on_datagram(bytes(data), "10.0.0.2")
        assert any(e[0] == "ctrl_rx" for e in la.ev)
        data[8] ^= 0xFF  # flip a body byte
        A.on_datagram(bytes(data), "10.0.0.2")
        assert la.ev[-1][0] == "verify_fail"


def test_watchdog_trust():
    from trust.watchdog import Watchdog

    me, j, k = "aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"
    m2i = {me: "10.0.0.1", j: "10.0.0.2", k: "10.0.0.3"}
    log = NullLog()
    fired = []
    w = Watchdog(me, m2i, log, on_blacklist=fired.append)
    t = 1000.0
    for i in range(10):  # j forwards 7 of 10 (0.7 > theta), k never forwards
        w.on_frame(t, j, me, "10.0.0.1", "10.0.0.9", i, 17, 9000)
        w.on_frame(t, k, me, "10.0.0.1", "10.0.0.9", 100 + i, 17, 9000)
        w.on_frame(
            t, j, me, "10.0.0.1", "10.0.0.9", i, 17, 9000, True
        )  # 802.11 retry: no new record
        if i < 7:
            w.on_frame(
                t + 0.01, "ff:ff:ff:ff:ff:ff", j, "10.0.0.1", "10.0.0.9", i, 17, 9000
            )
        t += 0.01
    w.on_frame(
        t, j, me, "10.0.0.1", "10.0.0.2", 500, 17, 9000
    )  # j is the destination: skipped
    w.on_frame(t, j, me, "10.0.0.1", "10.0.0.9", 600, 17, 654)  # AODV control: skipped
    assert len(w.pending) == 13 and w.stats["tracked"] == 20
    assert (
        w.tick(now=t + 1.0) == []
    )  # first window: expire, T_j = .6+.4*.7=.88, T_k = .6
    assert (
        abs(w.table.T["10.0.0.2"] - 0.88) < 1e-9
        and abs(w.table.T["10.0.0.3"] - 0.6) < 1e-9
    )
    for i in range(10):
        w.on_frame(t + 2, k, me, "10.0.0.1", "10.0.0.9", 200 + i, 17, 9000)
    assert w.tick(now=t + 3.0) == ["10.0.0.3"] and fired == ["10.0.0.3"]  # 0.36 < 0.5
    for i in range(10):
        w.on_frame(t + 4, k, me, "10.0.0.1", "10.0.0.9", 300 + i, 17, 9000)
    assert w.tick(now=t + 5.0) == []  # alarm fires once
    assert any(e == "trust" for e, _ in log.ev)
    w2 = Watchdog(me, m2i, NullLog())
    w2.grace("10.0.0.2", now=t)
    w2.on_frame(
        t + 1, j, me, "10.0.0.1", "10.0.0.9", 7, 17, 9000
    )  # within grace: not tracked
    assert not w2.pending and w2.stats["graced"] == 1
    w2.on_frame(t + 4, j, me, "10.0.0.1", "10.0.0.9", 8, 17, 9000)
    assert len(w2.pending) == 1
    w2 = Watchdog(me, m2i, NullLog())
    w2.on_frame(
        t, j, me, "10.0.0.1", "10.0.0.9", 1, 17, 9000, False, False
    )  # not ACKed: no sample
    assert not w2.pending and w2.stats["own_txfail"] == 1


def test_overhearing_confidence():
    from trust.watchdog import Watchdog

    me, j = "aa:00:00:00:00:01", "aa:00:00:00:00:02"
    w = Watchdog(me, {me: "10.0.0.1", j: "10.0.0.2"}, NullLog())
    for sq in range(0, 40, 2):  # every other frame of j missed
        w.on_seq(j, sq)
    w.on_seq(j, 38, retry=True)  # retry: ignored
    for i in range(10):  # j never forwards, 10 samples
        w.on_frame(1000.0, j, me, "10.0.0.1", "10.0.0.9", i, 17, 9000)
    assert w.tick(now=1002.0) == []  # confidence ~0.5 < 0.75: window discarded
    assert "10.0.0.2" not in w.table.T and w.confidence("10.0.0.2") < 0.75
    for sq in range(40, 80):  # now heard perfectly
        w.on_seq(j, sq)
    w.tick(now=1003.0)
    for sq in range(80, 120):
        w.on_seq(j, sq)
    w.tick(now=1004.0)
    for sq in range(120, 160):
        w.on_seq(j, sq)
    w.tick(now=1005.0)
    assert w.confidence("10.0.0.2") > 0.75
    for i in range(10):
        w.on_frame(1005.5, j, me, "10.0.0.1", "10.0.0.9", 50 + i, 17, 9000)
    w.tick(now=1007.0)
    assert abs(w.table.T["10.0.0.2"] - 0.6) < 1e-9


def test_trust_min_samples():
    from trust.watchdog import TrustTable

    tt = TrustTable()
    tt.count("x", False)
    tt.count("x", False)
    assert tt.close_window()[0][4] is False and "x" not in tt.T  # S < 3: no update


def test_link_feedback_and_events():
    from aodv.daemon import link_failed, parse_station_dump

    txt = "Station aa:bb:cc:dd:ee:01 (on w)\n\ttx packets:\t50\n\ttx failed:\t3\nStation AA:BB:CC:DD:EE:02 (on w)\n\ttx packets:\t9\n\ttx failed:\t0\n"
    d = parse_station_dump(txt)
    assert (
        d["aa:bb:cc:dd:ee:01"] == {"tx_packets": 50, "tx_failed": 3}
        and "aa:bb:cc:dd:ee:02" in d
    )
    assert link_failed(
        {"tx_packets": 40, "tx_failed": 0}, {"tx_packets": 46, "tx_failed": 4}
    )[0]
    assert not link_failed(
        {"tx_packets": 40, "tx_failed": 0}, {"tx_packets": 80, "tx_failed": 4}
    )[0]
    assert not link_failed(
        {"tx_packets": 40, "tx_failed": 0}, {"tx_packets": 41, "tx_failed": 1}
    )[0]
    # daemon: lf event breaks the link and quarantines the neighbour; trust event blacklists
    now = [100.0]
    A, _sa, ka, la = _node("10.0.0.1", now)
    B, sb, _kb, _lb = _node("10.0.0.2", now)
    B.send(M.HELLO_T, M.Rrep(0, 0, 0, "10.0.0.2", 1, "10.0.0.2", 3000))
    _deliver(sb, A, "10.0.0.2")
    assert "10.0.0.2" in A.neighbors
    A.events.put(("lf", "10.0.0.2", {"failed": 3, "sent": 4}))
    A._drain_events()
    assert "10.0.0.2" not in A.neighbors and ka.r.get("10.0.0.2") is None
    B.send(M.HELLO_T, M.Rrep(0, 0, 0, "10.0.0.2", 1, "10.0.0.2", 3000))
    _deliver(sb, A, "10.0.0.2")
    assert "10.0.0.2" not in A.neighbors and la.ev[-1][1]["reason"] == "quarantine"
    now[0] += 4
    B.send(M.HELLO_T, M.Rrep(0, 0, 0, "10.0.0.2", 1, "10.0.0.2", 3000))
    _deliver(sb, A, "10.0.0.2")
    assert "10.0.0.2" in A.neighbors
    A.events.put(("blacklist", "10.0.0.2", {}))
    A._drain_events()
    assert "10.0.0.2" in A.blacklist and "10.0.0.2" not in A.neighbors


def test_timed_blacklist_and_redemption():
    from trust.watchdog import Watchdog

    now = [100.0]
    A, _sa, _ka, _la = _node(
        "10.0.0.1", now, bl_timeout=30.0, bl_double=True, bl_probation=0.1
    )
    me, j = "aa:00:00:00:00:01", "aa:00:00:00:00:02"
    A.watchdog = Watchdog(
        me,
        {me: "10.0.0.1", j: "10.0.0.2"},
        NullLog(),
        theta=0.4,
        min_obs=10,
        exempt=True,
    )
    A.watchdog.table.T["10.0.0.2"] = 0.1
    A.blacklist_node("10.0.0.2")  # 1st offence: 30 s
    assert A.bl_until["10.0.0.2"] == 130.0
    now[0] = 129.0
    A._housekeeping()
    assert "10.0.0.2" in A.blacklist
    now[0] = 130.5
    A._housekeeping()
    assert "10.0.0.2" not in A.blacklist
    assert abs(A.watchdog.table.T["10.0.0.2"] - 0.5) < 1e-9  # probation: theta + 0.1
    A.blacklist_node("10.0.0.2")  # 2nd offence: 60 s
    assert abs(A.bl_until["10.0.0.2"] - 190.5) < 1e-9
    # watchdog: <10 cumulative observations -> no alarm; RERR from j exempts expired packets
    w = A.watchdog
    t = 1000.0
    for i in range(4):
        w.on_frame(t, j, me, "10.0.0.1", "10.0.0.9", i, 17, 9000)
    w.grace("10.0.0.2", now=t + 0.1)
    assert (
        w.tick(now=t + 1.0) == []
        and w.stats.get("exempt") == 4
        and w.cum_s.get("10.0.0.2", 0) == 0
    )
    w.grace_until = {}
    w.last_rerr = {}
    for i in range(5):
        w.on_frame(t + 2, j, me, "10.0.0.1", "10.0.0.9", 50 + i, 17, 9000)
    assert w.tick(now=t + 3.0) == []  # S=5 < 10 observations
    for i in range(6):
        w.on_frame(t + 4, j, me, "10.0.0.1", "10.0.0.9", 80 + i, 17, 9000)
    assert w.tick(now=t + 5.0) == ["10.0.0.2"]  # cumulative S=11, T below theta


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
