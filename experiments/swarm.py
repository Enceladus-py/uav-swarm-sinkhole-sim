#!/usr/bin/env python3
"""P1 testbed: N-UAV ad-hoc swarm + GCS in Mininet-WiFi with CBR traffic.

Run (root):  sudo bash scripts/run_swarm.sh --n 5 --topo chain --duration 30

Mobility: Mininet-WiFi's RandomWayPoint is unusable for 15 nodes (a node that reaches its waypoint
in the same 0.5 s step as another one is never given a new waypoint and freezes forever), so
swarm.py runs its own RWP thread (rwp_thread): start = the static random topology, legs with speed
U(0.5,1.5)*--speed, pause U(0,2) s, 0.5 s steps, positions pushed to wmediumd via
node.set_pos_wmediumd(). The gcs stays fixed. positions.jsonl lets analysis/parse_logs.py verify
the real speed.
"""

import argparse
import json
import math
import os
import random
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mininet.log import info, setLogLevel
from mn_wifi.link import adhoc, wmediumd
from mn_wifi.net import Mininet_wifi
from mn_wifi.wmediumdConnector import interference
from topo import ALT, make_positions, node_ip

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(PROJ, "src")
PY = os.environ.get("PY", sys.executable)
PORT = 9000


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=15)
    p.add_argument("--topo", choices=["chain", "grid", "random"], default="chain")
    p.add_argument("--spacing", type=float, default=40)
    # Calibrated scenario (analysis/calibrate.py, seeds 1-20, 15 UAVs, links < 0.9*range, gcs at
    # the x=0 edge of the area, sources uav1/5/9): 175 m x 175 m with range 60 m gives a median of
    # 3 hops (mean 3.5) from the sources to the gcs on a connected static topology. The range was
    # raised from 50 m (median 4 hops) because under RWP the swarm partitions too often at 50 m
    # (sources connected to the gcs 45% of the time at 10 m/s vs ~80% at 60 m; offline simulation).
    # The chain topology keeps the P1 range of 50 m.
    p.add_argument(
        "--area", type=float, default=175, help="side of the area for grid/random/rwp"
    )
    p.add_argument(
        "--range",
        type=float,
        default=None,
        dest="range_",
        help="radio range m (60; chain 50)",
    )
    p.add_argument("--mobility", choices=["none", "rwp"], default="none")
    p.add_argument("--speed", type=float, default=5, help="mean speed in m/s (rwp)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--duration", type=float, default=60)
    p.add_argument("--rate", type=float, default=10)
    p.add_argument("--size", type=int, default=512)
    p.add_argument("--routing", choices=["static", "aodv"], default="static")
    p.add_argument(
        "--crypto",
        default="none",
        choices=["none", "ecdsa", "mldsa44", "mldsa65", "mldsa87"],
    )
    p.add_argument("--hello-interval", type=float, default=1.0)
    p.add_argument("--hello-loss", type=int, default=3)
    p.add_argument(
        "--fixed-rate",
        type=float,
        default=6,
        help="fixed unicast bitrate in Mbps (0 = rate adaptation). A fixed rate equal to the "
        "broadcast rate makes the overhearing range match the HELLO range, which the watchdog needs",
    )
    p.add_argument(
        "--mcast-rate",
        type=float,
        default=6,
        help="IBSS multicast/broadcast rate in Mbps (0 = leave the default; 6 = 6 Mbps). Broadcast control "
        "messages otherwise go out at the lowest basic rate",
    )
    p.add_argument("--min-hellos", type=int, default=2)
    p.add_argument("--route-timeout", type=float, default=10.0)
    p.add_argument("--refresh", type=float, default=5.0)
    p.add_argument(
        "--route-warmup",
        type=float,
        default=15.0,
        help="max wait for source routes (aodv)",
    )
    p.add_argument(
        "--lf-interval",
        type=float,
        default=0.4,
        help="link-layer feedback poll period in s (iw station dump; 0 = off)",
    )
    p.add_argument(
        "--attacker",
        default="none",
        help="node name of the sinkhole attacker, e.g. uav8",
    )
    p.add_argument("--attack", choices=["off", "black", "grey"], default="off")
    p.add_argument(
        "--grey-p", type=float, default=0.5, help="drop probability of the grey hole"
    )
    p.add_argument(
        "--trust",
        choices=["on", "off"],
        default="off",
        help="trust watchdog (needs --monitor, aodv)",
    )
    p.add_argument("--trust-alpha", type=float, default=0.8)
    p.add_argument("--trust-theta", type=float, default=0.4)
    p.add_argument(
        "--bl-timeout",
        type=float,
        default=30.0,
        help="first-offence blacklist time in s (0 = permanent)",
    )
    p.add_argument(
        "--no-bl-double",
        dest="bl_double",
        action="store_false",
        default=True,
        help="repeat offences do not double the blacklist time",
    )
    p.add_argument(
        "--trust-probation",
        type=float,
        default=0.1,
        help="after expiry T = theta + this (<0: T0)",
    )
    p.add_argument(
        "--trust-min-obs",
        type=int,
        default=10,
        help="cumulative S needed before a blacklist decision",
    )
    p.add_argument(
        "--no-trust-exempt",
        dest="trust_exempt",
        action="store_false",
        default=True,
        help="disable the RERR exemption",
    )
    p.add_argument("--trust-t0", type=float, default=1.0)
    p.add_argument("--trust-window", type=float, default=1.0)
    p.add_argument("--trust-min-s", type=int, default=3)
    p.add_argument("--trust-deadline", type=float, default=0.2)
    p.add_argument(
        "--trust-min-sig",
        type=float,
        default=-88.5,
        help="marginal-link gate: min mean RSSI (dBm) of a neighbour; below ~-89 dBm (>56 m) a 600 B data frame is overheard in under half of the cases",
    )
    p.add_argument(
        "--trust-debug",
        action="store_true",
        help="per-node ground-truth watchdog log <node>_wdbg.jsonl",
    )
    p.add_argument(
        "--trust-min-conf",
        type=float,
        default=0.75,
        help="skip windows for neighbours whose 802.11 seq numbers we hear < this fraction",
    )
    p.add_argument(
        "--trust-grace",
        type=float,
        default=3.0,
        help="no blame for a neighbour for s after its RERR",
    )
    p.add_argument(
        "--flows", default="1:N", help="comma list of src:dst, indexes, N or gcs"
    )
    p.add_argument("--monitor", dest="monitor", action="store_true", default=True)
    p.add_argument("--no-monitor", dest="monitor", action="store_false")
    p.add_argument("--run-id", default="auto")
    p.add_argument("--cli", action="store_true")
    a = p.parse_args()
    if a.trust == "on" and (not a.monitor or a.routing != "aodv"):
        p.error("--trust on needs --monitor and --routing aodv")
    if a.attack != "off" and a.attacker == "none":
        p.error("--attack needs --attacker uavK")
    if a.range_ is None:
        a.range_ = 50.0 if a.topo == "chain" else 60.0
    return a


def parse_flows(spec, n):
    flows = []
    for k, item in enumerate(spec.split(","), 1):
        s, d = item.split(":")
        names = []
        for tok in (s, d):
            tok = tok.strip()
            names.append(
                "gcs" if tok == "gcs" else f"uav{n if tok.upper() == 'N' else int(tok)}"
            )
        flows.append({"id": k, "src": names[0], "dst": names[1]})
    return flows


def pick_attacker(pos, flows, reach):
    """--attacker auto: relay on the initial BFS paths of the flows (unit-disk graph, `reach` m) whose
    removal still leaves every flow connected (else the attack and its mitigation are confounded
    by a partition); most flows carried first, then the lowest index. Falls back to the relay
    that carries the most flows."""

    def bfs(s, d, ban=None):
        prev, todo = {s: None}, [s]
        for u in todo:
            for v in sorted(pos):
                if v not in prev and v != ban and math.dist(pos[u], pos[v]) < reach:
                    prev[v] = u
                    todo.append(v)
        path, x = [], d if d in prev else None
        while x:
            path.append(x)
            x = prev[x]
        return path[::-1]

    endpoints = {f["src"] for f in flows} | {f["dst"] for f in flows}
    load = {}
    for f in flows:
        for v in bfs(f["src"], f["dst"])[1:-1]:
            load[v] = load.get(v, 0) + 1
    cands = sorted(
        (v for v in load if v not in endpoints), key=lambda v: (-load[v], int(v[3:]))
    )
    for v in cands:
        if all(bfs(f["src"], f["dst"], ban=v) for f in flows):
            return v
    return cands[0] if cands else "none"


def sh(node, cmd):
    return node.cmd(cmd)


def configure_ip(node):
    ifn = f"{node.name}-wlan0"
    for c in [
        "net.ipv4.ip_forward=1",
        "net.ipv4.conf.all.send_redirects=0",
        "net.ipv4.conf.all.accept_redirects=0",
        f"net.ipv4.conf.{ifn}.send_redirects=0",
        f"net.ipv4.conf.{ifn}.accept_redirects=0",
        "net.ipv4.conf.all.rp_filter=0",
        f"net.ipv4.conf.{ifn}.rp_filter=0",
        "net.ipv4.conf.default.rp_filter=0",
    ]:
        node.cmd(f"sysctl -w {c}")


def add_chain_routes(order, nodes):
    """Static host routes along the chain; neighbours stay on-link."""
    for i, name in enumerate(order):
        for j, dst in enumerate(order):
            if abs(i - j) > 1:
                nh = order[i + 1] if j > i else order[i - 1]
                nodes[name].cmd(f"ip route replace {node_ip(dst)}/32 via {node_ip(nh)}")


def warm_up(pairs, nodes, timeout=10):
    """Ping each pair until one reply arrives (first ping in a fresh IBSS is lost)."""
    for a_, b_ in pairs:
        t0 = time.time()
        while time.time() - t0 < timeout:
            out = nodes[a_].cmd(f"ping -c1 -W1 {node_ip(b_)}")
            if " 1 received" in out or "1 packets received" in out:
                break
            time.sleep(0.5)
        else:
            info(f"*** warm-up: {a_} -> {b_} no reply in {timeout}s\n")


def ensure_keys(a):
    """Key pairs come from scripts/gen_keys.py (pure user space); generate if missing."""
    if a.crypto == "none":
        return
    sys.path.insert(0, os.path.join(PROJ, "scripts"))
    import gen_keys

    gen_keys.gen(a.crypto, max(32, a.n), os.path.join(PROJ, "keys"))
    if os.environ.get("SUDO_UID"):
        os.system(
            f"chown -R {os.environ['SUDO_UID']}:{os.environ.get('SUDO_GID', '')} {PROJ}/keys"
        )


def start_aodv(a, flows, nodes, outdir, spawn):
    ensure_keys(a)
    info("*** starting AODV daemons\n")
    macs = os.path.join(outdir, "macs.json")
    with open(macs, "w") as fh:
        json.dump(
            {n.MAC(f"{n.name}-wlan0").lower(): node_ip(n.name) for n in nodes.values()},
            fh,
        )
    for name, n in nodes.items():
        dests = ",".join(sorted({node_ip(f["dst"]) for f in flows if f["src"] == name}))
        extra = ["--macs", macs]
        if a.lf_interval > 0:
            extra += ["--lf-interval", a.lf_interval]
        is_att = a.attack != "off" and name == a.attacker
        if is_att:
            extra.append("--malicious")
        if a.bl_timeout > 0:
            extra += [
                "--bl-timeout",
                a.bl_timeout,
                "--trust-probation",
                a.trust_probation,
            ]
            if a.bl_double:
                extra += ["--bl-double"]
        if a.trust == "on" and not is_att:  # the attacker itself runs no watchdog
            extra += [
                "--trust",
                "--trust-alpha",
                a.trust_alpha,
                "--trust-theta",
                a.trust_theta,
                "--trust-t0",
                a.trust_t0,
                "--trust-window",
                a.trust_window,
                "--trust-min-s",
                a.trust_min_s,
                "--trust-deadline",
                a.trust_deadline,
                "--trust-grace",
                a.trust_grace,
                "--trust-min-conf",
                a.trust_min_conf,
                "--trust-min-obs",
                a.trust_min_obs,
                "--trust-min-sig",
                a.trust_min_sig,
            ]
            if a.trust_exempt:
                extra += ["--trust-exempt"]
            if a.trust_debug:
                extra += ["--trust-debug", os.path.join(outdir, f"{name}_wdbg.jsonl")]
        spawn(
            n,
            [
                os.path.join(SRC, "aodv", "daemon.py"),
                "--ip",
                node_ip(name),
                "--iface",
                f"{name}-wlan0",
                "--crypto",
                a.crypto,
                "--keys",
                os.path.join(PROJ, "keys"),
                "--dests",
                dests,
                "--log",
                os.path.join(outdir, f"{name}_aodv.jsonl"),
                "--hello-interval",
                a.hello_interval,
                "--hello-loss",
                a.hello_loss,
                "--min-hellos",
                a.min_hellos,
                "--route-timeout",
                a.route_timeout,
                "--refresh",
                a.refresh,
            ]
            + extra,
            "aodv",
        )


def setup_attacker_rules(node, a, flows):
    """Sinkhole data plane. Packets to be forwarded (dst not local) are counted per flow source and
    then dropped (black) or dropped with probability --grey-p (grey), except AODV control (UDP 654)
    and traffic addressed to the attacker itself. The rules sit in mangle PREROUTING, i.e. at the
    same point of the forwarding path as FORWARD but *before* the routing decision: the attacker
    has no route to the victim destinations (it never relays RREQs), so a FORWARD chain would never
    see these packets."""
    t = "iptables -t mangle"
    node.cmd(f"{t} -F PREROUTING")
    nl = "-m addrtype ! --dst-type LOCAL"
    node.cmd(f"{t} -A PREROUTING -d {node_ip(node.name)} -j ACCEPT")
    node.cmd(f"{t} -A PREROUTING -p udp --dport 654 -j ACCEPT")
    for src in sorted({node_ip(f["src"]) for f in flows}):
        node.cmd(
            f"{t} -A PREROUTING -s {src} -p udp --dport {PORT} {nl}"
        )  # counter only
    stat = (
        f"-m statistic --mode random --probability {a.grey_p} "
        if a.attack == "grey"
        else ""
    )
    node.cmd(f"{t} -A PREROUTING {nl} {stat}-j DROP")


def read_attacker_counters(node, flows):
    """-> dict(in_by_src={ip: pkts}, drops=pkts) from the PREROUTING counters."""
    rows = [
        l.split()
        for l in node.cmd("iptables -t mangle -L PREROUTING -v -n -x").splitlines()[2:]
        if l.strip()
    ]
    srcs = sorted({node_ip(f["src"]) for f in flows})
    pk = [int(r[0]) for r in rows]
    if len(pk) != len(srcs) + 3:
        return {"error": f"unexpected rule count {len(pk)}"}
    return {"in_by_src": dict(zip(srcs, pk[2 : 2 + len(srcs)])), "drops": pk[-1]}


def wait_routes(flows, nodes, timeout):
    """Route warm-up: at least 6 s of HELLOs, then wait (bounded) until sources have their routes."""
    time.sleep(6)
    t0 = time.time()
    missing = list(flows)
    while time.time() - t0 < timeout:
        missing = [
            f
            for f in flows
            if not nodes[f["src"]].cmd(f"ip route show {node_ip(f['dst'])}/32").strip()
        ]
        if not missing:
            return
        time.sleep(1)
    info(f"*** route warm-up: no route for flows {[f['id'] for f in missing]}\n")


def rwp_thread(nodes, a, stop_evt, dt=0.5):
    """Random waypoint mobility in [0,area]^2 at altitude ALT (see module docstring)."""
    rnd = random.Random(a.seed)
    st = {}
    for name, n in nodes.items():
        p = [float(c) for c in n.position]
        st[name] = {"p": p, "wp": p, "v": 0.0, "pause": 0.0}
    while not stop_evt.is_set():
        for name, n in nodes.items():
            s = st[name]
            if s["pause"] > 0:
                s["pause"] -= dt
                continue
            dx, dy = s["wp"][0] - s["p"][0], s["wp"][1] - s["p"][1]
            dist = math.hypot(dx, dy)
            if dist <= s["v"] * dt:  # arrived: pause, then pick a new leg
                s["p"] = list(s["wp"])
                s["pause"] = rnd.uniform(0, 2)
                s["wp"] = [rnd.uniform(0, a.area), rnd.uniform(0, a.area), ALT]
                s["v"] = rnd.uniform(0.5, 1.5) * a.speed
            else:
                s["p"] = [
                    s["p"][0] + dx / dist * s["v"] * dt,
                    s["p"][1] + dy / dist * s["v"] * dt,
                    ALT,
                ]
            n.position = tuple(s["p"])
            n.set_pos_wmediumd(n.position)
        stop_evt.wait(dt)


def log_positions(nodes, path, stop_evt):
    with open(path, "a", buffering=1) as f:
        while not stop_evt.is_set():
            t = time.time()
            for name, n in nodes.items():
                p = getattr(n, "position", None)
                if p is not None:
                    f.write(
                        json.dumps(
                            {
                                "t": t,
                                "node": name,
                                "x": float(p[0]),
                                "y": float(p[1]),
                                "z": float(p[2]),
                            }
                        )
                        + "\n"
                    )
            stop_evt.wait(1.0)


def set_fixed_rate(nodes, rate, basic=1):
    """Pin the unicast TX rate (no rate adaptation to 54 Mbps on strong links: a frame sent at a high
    rate to a nearby next hop is hardly overheard by a neighbour at 40-60 m, which made honest relays
    look like droppers). Once the IBSS is joined, mac80211 rejects (EINVAL) a rate mask that contains no
    basic rate (1 Mbps CCK), so fall back to {basic, rate}: minstrel then uses `rate` and only falls
    back to the 1 Mbps basic rate after failures."""
    bad = []
    for name, n in nodes.items():
        ifn = f"{name}-wlan0"
        if n.cmd(f"iw dev {ifn} set bitrates legacy-2.4 {basic:g} {rate:g}").strip():
            bad.append(name)
    info(
        f"*** fixed rate {rate:g} Mbps: {'all nodes' if not bad else 'FAILED on ' + ','.join(bad)}\n"
    )


def main():
    a = parse_args()
    run_id = (
        a.run_id
        if a.run_id != "auto"
        else (
            time.strftime("%Y%m%d_%H%M%S")
            + f"_{a.topo}_n{a.n}"
            + (f"_{a.routing}_{a.crypto}" if a.routing == "aodv" else "")
        )
    )
    outdir = os.path.join(PROJ, "results", run_id)
    os.makedirs(outdir, exist_ok=True)
    flows = parse_flows(a.flows, a.n)
    names = [f"uav{i}" for i in range(1, a.n + 1)]
    pos = make_positions(a)
    if a.attacker == "auto":
        a.attacker = pick_attacker(pos, flows, 0.9 * a.range_)
        info(f"*** attacker auto -> {a.attacker}\n")
    rwp = a.mobility == "rwp"
    t_start = time.time()
    procs, net, stop_evt, pos_thread = [], None, threading.Event(), None
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + (":" + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    def spawn(node, args, tag):
        # stays open for the process lifetime; closed in the finally block below
        err = open(os.path.join(outdir, f"{node.name}_{tag}.err"), "w")  # noqa: SIM115
        procs.append(
            (
                node.popen(
                    [PY] + [str(x) for x in args], stdout=err, stderr=err, env=env
                ),
                err,
            )
        )

    try:
        # mn_wifi infers its parameter types from the defaults; wmediumd/interference are the documented values
        net = Mininet_wifi(link=wmediumd, wmediumd_mode=interference)  # pyright: ignore[reportArgumentType]
        nodes = {}
        for name in names:
            kw = {
                "ip": f"{node_ip(name)}/24",
                "range": a.range_,
                "position": "{},{},{}".format(*pos[name]),
            }
            nodes[name] = net.addStation(name, **kw)
        nodes["gcs"] = net.addStation(
            "gcs",
            ip=f"{node_ip('gcs')}/24",
            position="{},{},{}".format(*pos["gcs"]),
            range=a.range_,
        )
        net.setPropagationModel(model="logDistance", exp=4)
        net.configureNodes()
        for n in nodes.values():
            net.addLink(
                n,
                cls=adhoc,
                intf=f"{n.name}-wlan0",
                ssid="uavSwarm",
                mode="g",
                channel=5,
            )
        net.build()

        info("*** configuring IP forwarding / redirects\n")
        for n in nodes.values():
            configure_ip(n)
        if a.mcast_rate:
            for n in nodes.values():
                out = n.cmd(f"iw dev {n.name}-wlan0 set mcast_rate {a.mcast_rate:g}")
                if out.strip():
                    info(f"*** {n.name}: mcast_rate: {out.strip()}\n")
        if a.fixed_rate:
            set_fixed_rate(nodes, a.fixed_rate)

        if a.monitor:
            info("*** adding monitor interfaces\n")
            for name, n in nodes.items():
                n.cmd(f"iw dev {name}-wlan0 interface add {name}-mon0 type monitor")
                n.cmd(f"ip link set {name}-mon0 up")

        order = names + ["gcs"]
        if a.routing == "aodv":
            start_aodv(a, flows, nodes, outdir, spawn)
            pairs = []
        elif a.topo == "chain":
            add_chain_routes(order, nodes)
            pairs = [(order[i], order[i + 1]) for i in range(len(order) - 1)]
        elif not rwp:  # static grid/random: 1-hop pairs by geometric distance
            pairs = [
                (x, y)
                for i, x in enumerate(order)
                for y in order[i + 1 :]
                if math.dist(pos[x], pos[y]) < 0.9 * a.range_
            ]
        else:
            pairs = []
        info(f"*** warm-up ({len(pairs)} neighbour pairs)\n")
        warm_up(pairs, nodes)
        if a.routing == "aodv":
            wait_routes(flows, nodes, a.route_warmup)
        elif rwp:
            time.sleep(3)

        if rwp:
            threading.Thread(
                target=rwp_thread,
                daemon=True,
                args=({k: v for k, v in nodes.items() if k != "gcs"}, a, stop_evt),
            ).start()
            pos_thread = threading.Thread(
                target=log_positions,
                daemon=True,
                args=(nodes, os.path.join(outdir, "positions.jsonl"), stop_evt),
            )
            pos_thread.start()

        run_len = a.duration + 2
        for d in sorted({f["dst"] for f in flows}):
            spawn(
                nodes[d],
                [
                    os.path.join(SRC, "traffic", "cbr_recv.py"),
                    "--port",
                    PORT,
                    "--duration",
                    run_len + 2,
                    "--log",
                    os.path.join(outdir, f"{d}_recv.jsonl"),
                ],
                "recv",
            )
        if a.monitor:
            for name, n in nodes.items():
                spawn(
                    n,
                    [
                        os.path.join(SRC, "sniff", "overhear.py"),
                        "--iface",
                        f"{name}-mon0",
                        "--port",
                        PORT,
                        "--duration",
                        run_len + 1,
                        "--log",
                        os.path.join(outdir, f"{name}_mon.jsonl"),
                    ],
                    "mon",
                )
        time.sleep(2)  # let receivers/sniffers come up
        att = nodes.get(a.attacker) if a.attack != "off" else None
        if att is not None:
            setup_attacker_rules(att, a, flows)
        info(f"*** sending traffic for {a.duration}s\n")
        t_traffic = time.time()
        for f in flows:
            spawn(
                nodes[f["src"]],
                [
                    os.path.join(SRC, "traffic", "cbr_send.py"),
                    "--dst",
                    node_ip(f["dst"]),
                    "--port",
                    PORT,
                    "--rate",
                    a.rate,
                    "--size",
                    a.size,
                    "--duration",
                    a.duration,
                    "--flow",
                    f["id"],
                    "--log",
                    os.path.join(outdir, f"{f['src']}_send.jsonl"),
                ],
                f"send{f['id']}",
            )
        if a.cli:
            from mn_wifi.cli import CLI

            CLI(net)
        else:
            time.sleep(a.duration + 2)

        att_counters = read_attacker_counters(att, flows) if att is not None else None
        meta = dict(
            vars(a),
            attacker_counters=att_counters,
            t_traffic=t_traffic,
            run_id=run_id,
            flows=flows,
            order=order,
            py=sys.version,
            nodes={
                n: {
                    "ip": node_ip(n),
                    "mac": nodes[n].MAC(f"{n}-wlan0"),
                    "pos0": pos.get(n),
                }
                for n in order
            },
            t_start=t_start,
            t_end=time.time(),
            mobility_model="own RWP thread: leg speed U(0.5,1.5)*speed, pause U(0,2) s, dt 0.5 s",
        )
        with open(os.path.join(outdir, "meta.json"), "w") as fh:
            json.dump(meta, fh, indent=1)
    finally:
        stop_evt.set()
        for p, err in procs:  # SIGTERM: daemons/receivers flush their logs and exit
            if p.poll() is None:
                p.terminate()
        for p, err in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            err.close()
        if net is not None:
            net.stop()
    info(f"*** results in {outdir}\n")


if __name__ == "__main__":
    setLogLevel("info")
    main()
