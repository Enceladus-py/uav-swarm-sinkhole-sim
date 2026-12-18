"""Aggregate matrix runs. Usage: python analysis/aggregate.py results/matrix
Writes results/agg_runs.csv (one row per run) and results/agg.csv (grouped, mean/std/n/ci95)."""

import json
import os
import re
import sys
from typing import cast

import numpy as np
import pandas as pd
from scipy import stats

ID = re.compile(r"m_(\w+?)_(off|black|grey)_s(\d+)_r(\d+)_t(on|off)$")
METRICS = [
    "pdr_mean",
    "pdr_over_ceiling",
    "lat_mean_ms",
    "lat_p95_ms",
    "routing_overhead",
    "ctrl_bytes",
    "frags_per_msg",
    "discovery_ms",
    "discovery_init_ms",
    "disc_retry",
    "sign_us",
    "verify_us",
    "attacker_share",
    "det_first_s",
    "det_mean_s",
    "det_majority_s",
    "fpr",
    "blacklisted",
    "detected",
    "cpu",
]


_DCACHE = {}


def disc_stats(rd):
    """Route discovery from the raw daemon logs: every RREQ->RREP round trip that installed a route
    (initial, repair and the periodic refresh). The initial/repair-only mean in summary.json has n=3 in
    static runs and is dominated by cold-start retries. Returns (median ms, fraction needing >1 attempt)."""
    k = os.path.basename(rd)
    if k not in _DCACHE:
        v, retry = [], 0
        for f in os.listdir(rd):
            if f.endswith("_aodv.jsonl"):
                with open(os.path.join(rd, f)) as fh:
                    for line in fh:
                        if '"route_installed"' in line:
                            e = json.loads(line)
                            v.append(e["delay_ms"])
                            retry += e.get("attempts", 1) > 1
        _DCACHE[k] = [float(np.median(v)), retry / len(v)] if v else [np.nan, np.nan]
    return _DCACHE[k]


def g(d, *ks):
    for k in ks:
        if not isinstance(d, dict) or k not in d:
            return np.nan
        d = d[k]
    return np.nan if d is None else d


def row(rd):
    m = ID.match(os.path.basename(rd))
    if m is None:
        raise ValueError(f"unexpected run directory name {rd}")
    with open(os.path.join(rd, "summary.json")) as fh:
        s = json.load(fh)
    fl = [f for f in s.get("flows", []) if f.get("lat_mean_ms") is not None]
    ctrl = g(s, "aodv", "ctrl")
    # frags per message for signed messages: use RREQ/RREP (the large ones)
    big = [
        ctrl[k]["frags_per_msg"]
        for k in ("RREQ", "RREP")
        if isinstance(ctrl, dict) and k in ctrl
    ]
    att = s.get("attack", {}) or {}
    det = att.get("detection_time_s") or {}
    maj = att.get("t_majority_observers")
    if maj is None:
        maj = att.get("t_majority_geo")
    cpu = g(s, "cpu", "mean")
    return {
        "run_id": os.path.basename(rd),
        "crypto": m[1],
        "attack": m[2],
        "speed": int(m[3]),
        "seed": int(m[4]),
        "trust": m[5],
        "pdr_mean": g(s, "pdr_mean"),
        "pdr_over_ceiling": g(s, "pdr_over_ceiling"),
        "lat_mean_ms": np.mean([f["lat_mean_ms"] for f in fl]) if fl else np.nan,
        "lat_p95_ms": np.mean([f["lat_p95_ms"] for f in fl]) if fl else np.nan,
        "routing_overhead": g(s, "aodv", "routing_overhead"),
        "ctrl_bytes": g(s, "aodv", "ctrl_bytes"),
        "frags_per_msg": float(np.mean(big)) if big else np.nan,
        "discovery_ms": disc_stats(rd)[0],
        "disc_retry": disc_stats(rd)[1],
        "discovery_init_ms": g(s, "aodv", "discovery_delay_ms", "mean"),
        "sign_us": g(s, "aodv", "sign_us", "mean"),
        "verify_us": g(s, "aodv", "verify_us", "mean"),
        "attacker_share": g(att, "attacker_share"),
        "det_first_s": det.get("first", np.nan)
        if det.get("first") is not None
        else np.nan,
        "det_mean_s": det.get("mean", np.nan)
        if det.get("mean") is not None
        else np.nan,
        "det_majority_s": maj if maj is not None else np.nan,
        "fpr": g(att, "fpr"),
        "blacklisted": (1.0 if att.get("detected") else 0.0)
        if att.get("attack") in ("black", "grey")
        else np.nan,
        "detected": (1.0 if att.get("detected") else 0.0)
        if att.get("attack") in ("black", "grey")
        else np.nan,
        "cpu": cpu,
    }


def ci95(x):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if len(x) < 2:
        return np.nan
    return stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x))


def main(root):
    cache = os.path.join(os.path.dirname(os.path.abspath(root)), "disc_cache.json")
    if os.path.exists(cache):
        with open(cache) as fh:
            _DCACHE.update(json.load(fh))
    rows = []
    for d in sorted(os.listdir(root)):
        p = os.path.join(root, d)
        if ID.match(d) and os.path.exists(os.path.join(p, "summary.json")):
            try:
                rows.append(row(p))
            except Exception as e:  # noqa: BLE001 -- skip a broken run, keep aggregating
                print("skip", d, e)
    with open(cache, "w") as fh:
        json.dump(_DCACHE, fh)
    df = pd.DataFrame(rows)
    seeds = os.environ.get(
        "AGG_SEEDS"
    )  # e.g. "1" or "1,2,3": restrict to complete seeds
    if seeds:
        df = df[df.seed.isin([int(x) for x in seeds.split(",")])]
    out = os.path.join(os.path.dirname(os.path.abspath(root)))
    df.to_csv(os.path.join(out, "agg_runs.csv"), index=False)
    recs = []
    for key, grp in df.groupby(["crypto", "attack", "speed", "trust"]):
        # groupby on a list of columns yields tuple keys
        r: dict[str, object] = dict(
            zip(["crypto", "attack", "speed", "trust"], cast("tuple", key))
        )
        for m in METRICS:
            v = pd.Series(grp[m], dtype=float).dropna()
            r[m + "_mean"] = v.mean() if len(v) else np.nan
            r[m + "_std"] = v.std(ddof=1) if len(v) > 1 else np.nan
            r[m + "_n"] = len(v)
            r[m + "_ci95"] = ci95(v)
        r["n_runs"] = len(grp)
        recs.append(r)
    pd.DataFrame(recs).to_csv(os.path.join(out, "agg.csv"), index=False)
    print(f"{len(df)} runs, {len(recs)} configs -> {out}/agg_runs.csv, agg.csv")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/matrix")
