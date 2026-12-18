"""Node placement shared by swarm.py and analysis/calibrate.py (no Mininet imports)."""

import math
import random

ALT = 30


def make_positions(a):
    """Return {name: (x,y,z)} for uav1..uavN and gcs (used when mobility is off)."""
    pos = {}
    rnd = random.Random(a.seed)
    if a.topo == "chain":
        for i in range(1, a.n + 1):
            pos[f"uav{i}"] = (10 + (i - 1) * a.spacing, 10, ALT)
        # GCS continues the chain: 0.5*spacing beyond the last UAV, on the ground.
        # 3D distance to uavN = sqrt((s/2)^2+30^2) < range, to uavN-1 > range.
        pos["gcs"] = (10 + (a.n - 1) * a.spacing + a.spacing / 2, 10, 0)
    elif a.topo == "grid":
        cols = math.ceil(math.sqrt(a.n))
        for i in range(a.n):
            pos[f"uav{i + 1}"] = (
                10 + (i % cols) * a.spacing,
                10 + (i // cols) * a.spacing,
                ALT,
            )
        pos["gcs"] = (
            10 + (cols - 1) * a.spacing / 2,
            10 + (cols - 1) * a.spacing / 2,
            0,
        )
    else:
        # random uniform, resampled until every UAV has a multi-hop path to the gcs
        # (all links < 0.9*range), so that failures are routing failures, not partitions
        for _ in range(10000):
            pos = {
                f"uav{i}": (rnd.uniform(0, a.area), rnd.uniform(0, a.area), ALT)
                for i in range(1, a.n + 1)
            }
            pos["gcs"] = (0, a.area / 2, 0)  # ground station at the area edge
            if connected(pos, 0.9 * getattr(a, "range_", 50)):
                break
    return pos


def connected(pos, reach):
    seen, todo = {"gcs"}, ["gcs"]
    while todo:
        u = todo.pop()
        for v in pos:
            if v not in seen and math.dist(pos[u], pos[v]) < reach:
                seen.add(v)
                todo.append(v)
    return len(seen) == len(pos)


def node_ip(name):
    return "10.0.0.254" if name == "gcs" else f"10.0.0.{name[3:]}"
