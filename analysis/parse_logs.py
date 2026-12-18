#!/usr/bin/env python3
"""Summarise a swarm run: per-flow PDR/latency, overhearing check, real speed.

Usage: python analysis/parse_logs.py results/<run_id>   (writes summary.json)
"""

import glob
import itertools
import json
import math
import os
import sys
from collections import defaultdict

import numpy as np


def read_jsonl(path):
    out = []
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass  # truncated last line
    return out


def flow_stats(run, flows, rx_by_dst):
    res = []
    for fl in flows:
        sent = 0
        for e in read_jsonl(os.path.join(run, f"{fl['src']}_send.jsonl")):
            if e["event"] == "send_end" and e["flow"] == fl["id"]:
                sent += e["sent"] + e.get(
                    "errors", 0
                )  # failed sendto (no route) counts as lost
        rx = [e for e in rx_by_dst.get(fl["dst"], []) if e.get("flow") == fl["id"]]
        uniq = {e["seq"] for e in rx}
        lat = np.array([e["latency_ms"] for e in rx]) if rx else np.array([])
        r = {
            "flow": fl["id"],
            "src": fl["src"],
            "dst": fl["dst"],
            "sent": sent,
            "received": len(uniq),
            "duplicates": len(rx) - len(uniq),
            "pdr": len(uniq) / sent if sent else None,
        }
        if len(lat):
            r.update(
                lat_mean_ms=float(lat.mean()),
                lat_p50_ms=float(np.percentile(lat, 50)),
                lat_p95_ms=float(np.percentile(lat, 95)),
            )
        res.append(r)
    return res


def overhear_check(run, meta, flows, rx_by_dst):
    """For chain paths A->B->C: fraction of B's forwards that A's monitor saw.

    Ground truth for 'B forwarded the packet' = the packet reached the flow's
    destination (every relay on the path must have forwarded it).
    """
    order = meta["order"]
    mac = {n: meta["nodes"][n]["mac"].lower() for n in order}
    mon = {n: read_jsonl(os.path.join(run, f"{n}_mon.jsonl")) for n in order}
    out = []
    for fl in flows:
        i, j = order.index(fl["src"]), order.index(fl["dst"])
        path = order[i : j + 1] if i <= j else order[j : i + 1][::-1]
        delivered = {
            e["seq"] for e in rx_by_dst.get(fl["dst"], []) if e.get("flow") == fl["id"]
        }
        for k in range(1, len(path) - 1):
            a, b = path[k - 1], path[k]
            seen = {
                e["seq"]
                for e in mon[a]
                if e.get("event") == "ovh"
                and e["flow"] == fl["id"]
                and (e["tx"] or "").lower() == mac[b]
            }
            frac = len(seen & delivered) / len(delivered) if delivered else None
            out.append(
                {
                    "flow": fl["id"],
                    "watcher": a,
                    "forwarder": b,
                    "delivered": len(delivered),
                    "overheard": len(seen & delivered),
                    "fraction": frac,
                }
            )
    return out


def speed_stats(run):
    pos = defaultdict(list)
    for e in read_jsonl(os.path.join(run, "positions.jsonl")):
        pos[e["node"]].append(e)
    per_node = {}
    for n, pts in pos.items():
        d = [
            math.dist((p["x"], p["y"], p["z"]), (q["x"], q["y"], q["z"]))
            / (q["t"] - p["t"])
            for p, q in itertools.pairwise(pts)
            if q["t"] > p["t"]
        ]
        if d:
            per_node[n] = float(np.mean(d))
    moving = [v for n, v in per_node.items() if n != "gcs"]
    return {
        "samples": sum(len(v) for v in pos.values()),
        "per_node_mean_mps": per_node,
        "mean_mps": float(np.mean(moving)) if moving else None,
    }


def _stats(x):
    if not len(x):
        return None
    x = np.asarray(x, dtype=float)
    return {
        "n": len(x),
        "mean": float(x.mean()),
        "p50": float(np.percentile(x, 50)),
        "p95": float(np.percentile(x, 95)),
        "max": float(x.max()),
    }


def aodv_stats(run, rx_by_dst):
    """Control-plane summary from <node>_aodv.jsonl (empty dict when the run has no AODV logs)."""
    ev = defaultdict(list)
    for p in glob.glob(os.path.join(run, "*_aodv.jsonl")):
        for e in read_jsonl(p):
            ev[e["event"]].append(e)
    if not ev:
        return {}
    per_type = {}
    for e in ev["ctrl_tx"]:
        d = per_type.setdefault(e["type"], {"msgs": 0, "bytes": 0, "frags": 0})
        d["msgs"] += 1
        d["bytes"] += e["bytes"]
        d["frags"] += e["frags"]
    for d in per_type.values():
        d["frags_per_msg"] = d["frags"] / d["msgs"]
        d["bytes_per_msg"] = d["bytes"] / d["msgs"]
    ctrl_bytes = sum(d["bytes"] for d in per_type.values())
    seen = {}
    for rows in rx_by_dst.values():
        for e in rows:
            seen[(e["flow"], e["seq"])] = e.get("size", 0)
    delivered = sum(seen.values())
    disc = [
        e["delay_ms"]
        for e in ev["route_installed"]
        if e["reason"] in ("initial", "repair")
    ]
    return {
        "ctrl": per_type,
        "ctrl_bytes": ctrl_bytes,
        "delivered_data_bytes": delivered,
        "routing_overhead": ctrl_bytes / delivered if delivered else None,
        "discovery_delay_ms": _stats(disc),
        "discovery_by_reason": {
            r: sum(1 for e in ev["route_installed"] if e["reason"] == r)
            for r in ("initial", "repair", "refresh")
        },
        "discovery_fail": len(ev["discovery_fail"]),
        "link_breaks": len(ev["link_break"]),
        "rerr_sent": per_type.get("RERR", {}).get("msgs", 0),
        "sign_us": _stats([e["sign_us"] for e in ev["ctrl_tx"]]),
        "verify_us": _stats([e["verify_us"] for e in ev["ctrl_rx"]]),
        "verify_fail": len(ev["verify_fail"]),
        "ctrl_drop": {
            r: sum(1 for e in ev["ctrl_drop"] if e["reason"] == r)
            for r in {e["reason"] for e in ev["ctrl_drop"]}
        },
    }


def print_aodv(a):
    print(f"AODV control plane (crypto={a.get('crypto')}):")
    for t, d in sorted(a["ctrl"].items()):
        print(
            f"  {t:5} msgs={d['msgs']:6} bytes/msg={d['bytes_per_msg']:7.1f} frags/msg={d['frags_per_msg']:.2f}"
            f" total={d['bytes']} B"
        )
    oh = a["routing_overhead"]
    print(
        f"  ctrl bytes={a['ctrl_bytes']}  delivered data bytes={a['delivered_data_bytes']}"
        f"  routing overhead={'n/a' if oh is None else f'{oh:.3f}'}"
    )
    dd = a["discovery_delay_ms"]
    if dd:
        print(
            f"  discovery delay (initial+repair, n={dd['n']}): mean {dd['mean']:.1f} p50 {dd['p50']:.1f} "
            f"p95 {dd['p95']:.1f} ms; by reason {a['discovery_by_reason']}; failures {a['discovery_fail']}"
        )
    print(f"  link breaks={a['link_breaks']} RERR sent={a['rerr_sent']}")
    for k in ("sign_us", "verify_us"):
        if a[k]:
            print(
                f"  {k}: mean {a[k]['mean']:.1f} p50 {a[k]['p50']:.1f} p95 {a[k]['p95']:.1f} (n={a[k]['n']})"
            )
    print(f"  verify failures={a['verify_fail']}  drops={a['ctrl_drop']}")


def _components_connected(pts, src, dst, reach):
    """BFS over the unit-disk graph (3D distance < reach) of one position snapshot."""
    if src not in pts or dst not in pts:
        return False
    seen, todo = {src}, [src]
    while todo:
        u = todo.pop()
        for v in pts:
            if v not in seen and math.dist(pts[u], pts[v]) < reach:
                seen.add(v)
                todo.append(v)
    return dst in seen


def ceiling_stats(run, meta, flows):
    """Connectivity ceiling per flow: fraction of 1 s position snapshots (inside the traffic window)
    in which src and dst are connected in the unit-disk graph at the configured radio range
    (and at 0.9*range, the range the topology generator/weak-link filter effectively uses).
    Static runs use the initial positions. ceiling_ratio = PDR / ceiling."""
    rng = meta.get("range_") or 60.0
    snaps = defaultdict(dict)
    for e in read_jsonl(os.path.join(run, "positions.jsonl")):
        snaps[round(e["t"], 0)][e["node"]] = (e["x"], e["y"], e["z"])
    out = []
    for fl in flows:
        send = read_jsonl(os.path.join(run, f"{fl['src']}_send.jsonl"))
        t0 = min((e["t"] for e in send if e["event"] == "send_start"), default=None)
        t1 = max((e["t"] for e in send if e["event"] == "send_end"), default=None)
        res = {"flow": fl["id"]}
        for tag, reach in (("", rng), ("_90", 0.9 * rng)):
            if snaps and t0 is not None:
                ok = [
                    _components_connected(p, fl["src"], fl["dst"], reach)
                    for t, p in sorted(snaps.items())
                    if t0 - 1 <= t <= t1
                ]
            else:
                pts = {
                    n: tuple(v["pos0"])
                    for n, v in meta["nodes"].items()
                    if v.get("pos0")
                }
                ok = [_components_connected(pts, fl["src"], fl["dst"], reach)]
            res["ceiling" + tag] = float(np.mean(ok)) if ok else None
        out.append(res)
    return out


def _bin_pdr(meta, flows, rx_by_dst, width=10.0):
    """PDR timeline: delivered / expected per `width` s bin of send time (relative to traffic start)."""
    t0 = meta.get("t_traffic")
    if t0 is None:
        return None
    nb = int(meta["duration"] // width)
    got = [0] * nb
    for fl in flows:
        seen = set()
        for e in rx_by_dst.get(fl["dst"], []):
            if e.get("flow") != fl["id"] or e["seq"] in seen:
                continue
            seen.add(e["seq"])
            b = int((e["t"] - e["latency_ms"] / 1e3 - t0) // width)
            if 0 <= b < nb:
                got[b] += 1
    exp = meta["rate"] * width * len(flows)
    return [round(g / exp, 3) for g in got]


def _neighbour_sets(run, meta, att):
    """Honest nodes within 0.9*range of the attacker (3D) in the first snapshot of the traffic window."""
    rng = 0.9 * (meta.get("range_") or 60.0)
    t0 = meta.get("t_traffic") or 0
    snaps = defaultdict(dict)
    for e in read_jsonl(os.path.join(run, "positions.jsonl")):
        snaps[e["t"]][e["node"]] = (e["x"], e["y"], e["z"])
    pts = None
    for t in sorted(snaps):
        if t >= t0 - 1:
            pts = snaps[t]
            break
    if pts is None:
        pts = {n: tuple(v["pos0"]) for n, v in meta["nodes"].items() if v.get("pos0")}
    return sorted(n for n in pts if n != att and math.dist(pts[n], pts[att]) < rng)


def attack_stats(run, meta, flows):
    """Sinkhole / trust analysis (empty dict when the run has neither attack nor trust)."""
    att = meta.get("attacker", "none") if meta.get("attack", "off") != "off" else None
    trust_on = meta.get("trust") == "on"
    if not att and not trust_on:
        return {}
    t_tr = meta.get("t_traffic") or 0
    nodes = meta["nodes"]
    ip2n = {v["ip"]: n for n, v in nodes.items()}
    out = {"attacker": att, "attack": meta.get("attack"), "trust": meta.get("trust")}
    ev = defaultdict(list)
    for n in meta["order"]:
        for e in read_jsonl(os.path.join(run, f"{n}_aodv.jsonl")):
            e["who"] = n
            ev[e["event"]].append(e)
    if att:
        out["forged_rrep"] = len(ev["forged_rrep"])
        c = meta.get("attacker_counters") or {}
        out["attacker_drops"] = c.get("drops")
        sent_by_src = {}
        for r in flows:
            sent_by_src[nodes[r["src"]]["ip"]] = sum(
                e["sent"]
                for e in read_jsonl(os.path.join(run, f"{r['src']}_send.jsonl"))
                if e["event"] == "send_end" and e["flow"] == r["id"]
            )
        inn = c.get("in_by_src") or {}
        tot_sent = sum(sent_by_src.values())
        out["attacker_in_pkts"] = sum(inn.values()) if inn else None
        out["attacker_share"] = (
            (sum(inn.values()) / tot_sent) if inn and tot_sent else None
        )
        out["attacker_share_by_flow"] = {
            ip2n[ip]: (inn[ip] / sent_by_src[ip] if sent_by_src.get(ip) else None)
            for ip in inn
        }
    if not trust_on:
        return out
    trace = sorted(
        (
            {
                "t": round(e["t"] - t_tr, 3),
                "observer": e["who"],
                "nbr": ip2n.get(e["nbr"], e["nbr"]),
                "S": e["S"],
                "F": e["F"],
                "T": e["T"],
                "upd": e["upd"],
            }
            for e in ev["trust"]
        ),
        key=lambda r: r["t"],
    )
    if trace:
        with open(os.path.join(run, "trust_trace.csv"), "w") as f:
            f.write("t,observer,nbr,S,F,T,upd\n")
            for r in trace:
                f.write(
                    f"{r['t']},{r['observer']},{r['nbr']},{r['S']},{r['F']},{r['T']},{int(r['upd'])}\n"
                )
    bl = {}  # (blacklister, target) -> first time rel. to traffic start
    for e in ev["blacklist"]:
        bl.setdefault(
            (e["who"], ip2n.get(e["node"], e["node"])), round(e["t"] - t_tr, 3)
        )
    observed = {(r["observer"], r["nbr"]) for r in trace if r["S"] > 0}
    honest_obs = {p for p in observed if att not in p}
    fp = {p: t for p, t in bl.items() if p[1] != att}
    out["observed_pairs"] = len(observed)
    out["honest_observed_pairs"] = len(honest_obs)
    out["false_positives"] = len(fp)
    out["fpr"] = len(fp) / len(honest_obs) if honest_obs else None
    out["false_positive_pairs"] = sorted(f"{a}>{b}" for a, b in fp)
    hon = [r["T"] for r in trace if r["nbr"] != att and r["upd"]]
    if hon:
        out["honest_T"] = {
            "mean": float(np.mean(hon)),
            "p5": float(np.percentile(hon, 5)),
            "min": float(min(hon)),
        }
    if att:
        atk = [r["T"] for r in trace if r["nbr"] == att and r["upd"]]
        out["attacker_T"] = (
            {"mean": float(np.mean(atk)), "min": float(min(atk))} if atk else None
        )
        det = {w: t for (w, tgt), t in bl.items() if tgt == att}
        out["detected_by"] = sorted(det)
        out["detection_time_s"] = (
            {
                "first": min(det.values()),
                "mean": float(np.mean(list(det.values()))),
                "per_node": det,
            }
            if det
            else None
        )
        obs = sorted({o for o, n in observed if n == att})
        geo = _neighbour_sets(run, meta, att)
        out["attacker_neighbours"] = geo
        out["attacker_observers"] = obs
        for tag, group in (("geo", geo), ("observers", obs)):
            ts = sorted(det[g] for g in group if g in det)
            need = len(group) // 2 + 1
            out[f"t_majority_{tag}"] = (
                ts[need - 1] if group and len(ts) >= need else None
            )
        out["detected"] = bool(det)
    return out


def main():
    run = sys.argv[1]
    with open(os.path.join(run, "meta.json")) as f:
        meta = json.load(f)
    flows = meta["flows"]
    rx_by_dst = {}
    for p in glob.glob(os.path.join(run, "*_recv.jsonl")):
        rx_by_dst[os.path.basename(p)[: -len("_recv.jsonl")]] = [
            e for e in read_jsonl(p) if e["event"] == "rx"
        ]

    summary = {"run_id": meta.get("run_id"), "flows": flow_stats(run, flows, rx_by_dst)}
    print(f"run {summary['run_id']}  topo={meta.get('topo')} n={meta.get('n')}")
    for r in summary["flows"]:
        pdr = "n/a" if r["pdr"] is None else f"{100 * r['pdr']:.1f}%"
        line = f"  flow {r['flow']} {r['src']}->{r['dst']}: sent={r['sent']} recv={r['received']} PDR={pdr} dup={r['duplicates']}"
        if "lat_mean_ms" in r:
            line += f"  lat mean/p50/p95 = {r['lat_mean_ms']:.2f}/{r['lat_p50_ms']:.2f}/{r['lat_p95_ms']:.2f} ms"
        print(line)

    for r, c in zip(summary["flows"], ceiling_stats(run, meta, flows)):
        r["ceiling"], r["ceiling_90"] = c["ceiling"], c["ceiling_90"]
        r["pdr_over_ceiling"] = (
            (r["pdr"] / c["ceiling"]) if r["pdr"] is not None and c["ceiling"] else None
        )
        print(
            f"  flow {r['flow']} ceiling={c['ceiling']:.2f} (0.9R: {c['ceiling_90']:.2f})"
            + (
                ""
                if r["pdr_over_ceiling"] is None
                else f"  PDR/ceiling={r['pdr_over_ceiling']:.2f}"
            )
        )
    fl_ok = [r for r in summary["flows"] if r["pdr"] is not None]
    if fl_ok:
        summary["pdr_mean"] = float(np.mean([r["pdr"] for r in fl_ok]))
        cs = [r["ceiling"] for r in fl_ok if r.get("ceiling") is not None]
        summary["ceiling_mean"] = float(np.mean(cs)) if cs else None
        summary["pdr_over_ceiling"] = (
            summary["pdr_mean"] / summary["ceiling_mean"]
            if summary["ceiling_mean"]
            else None
        )
        print(
            f"  mean PDR={summary['pdr_mean']:.3f} ceiling={summary['ceiling_mean']} "
            f"PDR/ceiling={summary['pdr_over_ceiling']}"
        )

    tl = _bin_pdr(meta, flows, rx_by_dst)
    if tl:
        summary["pdr_timeline_10s"] = tl
        print(f"  PDR per 10 s bin: {tl}")
    atk = attack_stats(run, meta, flows)
    if atk:
        summary["attack"] = atk
        print(
            "attack/trust:",
            json.dumps(
                {
                    k: v
                    for k, v in atk.items()
                    if k
                    not in (
                        "attacker_neighbours",
                        "attacker_observers",
                        "false_positive_pairs",
                    )
                }
            ),
        )
        if atk.get("false_positive_pairs"):
            print("  FP pairs:", atk["false_positive_pairs"])

    ast = aodv_stats(run, rx_by_dst)
    if ast:
        ast["crypto"] = meta.get("crypto")
        summary["aodv"] = ast
        print_aodv(ast)

    if (
        meta.get("topo") == "chain"
        and meta.get("monitor", True)
        and meta.get("routing") != "aodv"
    ):
        ov = overhear_check(run, meta, flows, rx_by_dst)
        summary["overhearing"] = ov
        print("overhearing (watcher sees forwarder's retransmission):")
        for o in ov:
            fr = "n/a" if o["fraction"] is None else f"{o['fraction']:.2f}"
            print(
                f"  flow {o['flow']} {o['watcher']} watches {o['forwarder']}: {o['overheard']}/{o['delivered']} = {fr}"
            )
        fr = [o["fraction"] for o in ov if o["fraction"] is not None]
        if fr:
            summary["overhearing_mean"] = float(np.mean(fr))
            print(
                f"  mean overhearing fraction = {summary['overhearing_mean']:.2f} (target > 0.8)"
            )

    if os.path.exists(os.path.join(run, "positions.jsonl")):
        sp = speed_stats(run)
        summary["speed"] = sp
        print(
            f"positions: {sp['samples']} samples, mean real speed = {sp['mean_mps']:.2f} m/s "
            f"(requested --speed {meta.get('speed')})"
        )

    with open(os.path.join(run, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)


if __name__ == "__main__":
    main()
