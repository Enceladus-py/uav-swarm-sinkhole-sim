#!/usr/bin/env python3
"""Offline scenario calibration: hop counts from flow sources to the gcs on the static random
topology (unit-disk graph, 3D distance < frac*range, BFS).

Usage: python analysis/calibrate.py --area 200 --range 50 [--n 15] [--seeds 1-10] [--frac 0.9]
"""

import argparse
import collections
import math
import os
import statistics
import sys
from types import SimpleNamespace

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "experiments")
)
from topo import make_positions


def hops_to_gcs(pos, reach):
    dist = {"gcs": 0}
    q = collections.deque(["gcs"])
    while q:
        u = q.popleft()
        for v in pos:
            if v not in dist and math.dist(pos[u], pos[v]) < reach:
                dist[v] = dist[u] + 1
                q.append(v)
    return dist


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=15)
    ap.add_argument("--area", type=float, default=200)
    ap.add_argument("--range", type=float, default=50, dest="range_")
    ap.add_argument("--seeds", default="1-10")
    ap.add_argument("--frac", type=float, default=0.9)
    ap.add_argument("--sources", default="1,5,9")
    a = ap.parse_args()
    lo, hi = (int(x) for x in a.seeds.split("-"))
    srcs = [f"uav{s}" for s in a.sources.split(",")]
    allh, srch, unreach = [], [], 0
    for seed in range(lo, hi + 1):
        pos = make_positions(
            SimpleNamespace(
                topo="random", n=a.n, area=a.area, seed=seed, range_=a.range_
            )
        )
        d = hops_to_gcs(pos, a.frac * a.range_)
        unreach += sum(1 for k in pos if k not in d)
        allh += [d[k] for k in pos if k in d and k != "gcs"]
        sh = [d.get(s) for s in srcs]
        srch.append(sh)
        print(
            f"seed {seed}: source hops {sh}  all-uav median "
            f"{statistics.median([d[k] for k in pos if k in d and k != 'gcs'] or [0])}"
        )
    flat = [h for r in srch for h in r if h]
    print(
        f"area={a.area} range={a.range_}: median source hops {statistics.median(flat)} "
        f"(mean {statistics.mean(flat):.2f}), disconnected sources "
        f"{sum(1 for r in srch for h in r if h is None)}, median all UAVs {statistics.median(allh)}"
    )


if __name__ == "__main__":
    main()
