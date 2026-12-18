"""P6 matrix driver (run as root via run_matrix.sh). Resumable, sequential."""

import argparse
import fnmatch
import json
import os
import subprocess
import sys
import time

PROJ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(PROJ, "results", "matrix")
CRYPTOS = ["none", "ecdsa", "mldsa44", "mldsa65", "mldsa87"]
ATTACKS = ["off", "black", "grey"]
SPEEDS = [0, 5, 10, 20]


def build(seeds):
    runs = []
    for seed in seeds:
        for trust in ("on", "off"):
            for crypto in CRYPTOS if trust == "on" else ["none"]:
                for attack in ATTACKS:
                    for speed in SPEEDS:
                        rid = f"m_{crypto}_{attack}_s{speed}_r{seed}_t{trust}"
                        runs.append(
                            {
                                "id": rid,
                                "crypto": crypto,
                                "attack": attack,
                                "speed": speed,
                                "seed": seed,
                                "trust": trust,
                            }
                        )
    return runs


def swarm_cmd(r):
    c = [
        sys.executable,
        "-W",
        "ignore",
        os.path.join(PROJ, "experiments", "swarm.py"),
        "--n",
        "15",
        "--topo",
        "random",
        "--area",
        "175",
        "--range",
        "60",
        "--routing",
        "aodv",
        "--crypto",
        r["crypto"],
        "--seed",
        str(r["seed"]),
        "--duration",
        "90",
        "--rate",
        "10",
        "--size",
        "512",
        "--flows",
        "1:gcs,5:gcs,9:gcs",
        "--hello-interval",
        "1.0",
        "--lf-interval",
        "0.4",
        "--mcast-rate",
        "6",
        "--monitor",
        "--trust",
        r["trust"],
        # frozen watchdog variant C (results/tune): slow alpha, timed blacklist, min-obs, RERR exemption
        "--trust-alpha",
        "0.8",
        "--bl-timeout",
        "30",
        "--trust-probation",
        "0.1",
        "--trust-min-obs",
        "10",
        "--run-id",
        "matrix/" + r["id"],
    ]
    if r["speed"] > 0:
        c += ["--mobility", "rwp", "--speed", str(r["speed"])]
    else:
        c += ["--mobility", "none"]
    if r["attack"] == "off":
        c += ["--attack", "off", "--attacker", "none"]
    else:
        c += ["--attack", r["attack"], "--attacker", "auto"]
    return c


def sh(cmd, log, timeout):
    with open(log, "w") as f:
        try:
            return subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.STDOUT,
                cwd=PROJ,
                timeout=timeout,
                check=False,
            ).returncode
        except subprocess.TimeoutExpired:
            return -9


def chown():
    u = os.environ.get("SUDO_USER")
    if u:
        subprocess.run(
            ["chown", "-R", f"{u}:{u}", os.path.join(PROJ, "results")],
            stderr=subprocess.DEVNULL,
            check=False,
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=os.environ.get("MATRIX_ONLY", "*"))
    ap.add_argument("--seeds", default=os.environ.get("MATRIX_SEEDS", "1,2,3,4,5"))
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    seeds = [int(s) for s in a.seeds.split(",")]
    runs = [
        r
        for r in build(seeds)
        if any(fnmatch.fnmatch(r["id"], g) for g in a.only.split(","))
    ]
    if a.dry_run:
        for r in runs:
            print(r["id"])
        print(f"# {len(runs)} runs")
        return 0
    os.makedirs(OUT, exist_ok=True)
    plog = open(os.path.join(OUT, "progress.log"), "a")  # noqa: SIM115 -- open for the whole matrix run

    def log(msg):
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
        print(line, flush=True)
        plog.write(line + "\n")
        plog.flush()

    N = len(runs)
    t_all = time.time()
    for i, r in enumerate(runs, 1):
        d = os.path.join(OUT, r["id"])
        if os.path.exists(os.path.join(d, "summary.json")):
            log(f"{i}/{N} {r['id']} skip (done)")
            continue
        t0 = time.time()
        ok = False
        for attempt in (1, 2):
            subprocess.run(
                ["mn", "-c"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if os.path.isdir(d):
                subprocess.run(["rm", "-rf", d], check=False)
            os.makedirs(OUT, exist_ok=True)
            rc = sh(swarm_cmd(r), os.path.join(OUT, r["id"] + ".swarm.log"), 900)
            if rc == 0 and os.path.isdir(d):
                rc = sh(
                    [
                        sys.executable,
                        "-W",
                        "ignore",
                        os.path.join(PROJ, "analysis", "parse_logs.py"),
                        d,
                    ],
                    os.path.join(OUT, r["id"] + ".parse.log"),
                    300,
                )
                if rc == 0 and os.path.exists(os.path.join(d, "summary.json")):
                    ok = True
                    break
            log(f"{i}/{N} {r['id']} attempt {attempt} failed rc={rc}")
        subprocess.run(
            ["mn", "-c"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        chown()
        if ok:
            with open(os.path.join(d, "summary.json")) as fh:
                pdr = json.load(fh).get("pdr_mean")
            log(
                f"{i}/{N} {r['id']} elapsed={time.time() - t0:.0f}s total={(time.time() - t_all) / 60:.1f}min pdr={pdr if pdr is None else round(pdr, 3)}"
            )
        else:
            with open(os.path.join(OUT, "failed.txt"), "a") as f:
                f.write(r["id"] + "\n")
            log(f"{i}/{N} {r['id']} FAILED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
