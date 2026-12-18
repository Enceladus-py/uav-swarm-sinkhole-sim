#!/usr/bin/env python3
"""Microbenchmark: sign/verify latency and sizes, ML-DSA (liboqs) vs ECDSA P-256.

Signs a 24-byte payload (size of an RFC 3561 RREQ) and reports medians.
Also computes how many IPv4 fragments a signed AODV control message needs
on a 1500-byte MTU link.

Run:  source env.sh && python experiments/bench_sign.py [--iters 2000]
Writes results/bench_sign.csv
"""

import argparse
import csv
import math
import os
import platform
import statistics
import time
import warnings

warnings.filterwarnings("ignore")
import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

RREQ_LEN = 24  # RFC 3561 RREQ
ID_LEN = 4  # signer id field in our message format
MTU = 1500
IP_HDR, UDP_HDR = 20, 8
FRAG_PAYLOAD = (MTU - IP_HDR) // 8 * 8  # 1480 bytes of IP payload per fragment


def timeit(fn, iters):
    samples = []
    for _ in range(iters):
        t = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t) / 1000.0)
    return statistics.median(samples), statistics.quantiles(samples, n=100)[94]


def cpu_model():
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=2000)
    args = ap.parse_args()
    msg = os.urandom(RREQ_LEN)
    rows = []

    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
        with oqs.Signature(alg) as s:
            pk = s.generate_keypair()
            sig = s.sign(msg)
            sign_med, sign_p95 = timeit(lambda: s.sign(msg), args.iters)
            ver_med, ver_p95 = timeit(
                lambda sig=sig, pk=pk: s.verify(msg, sig, pk), args.iters
            )
            rows.append((alg, len(pk), len(sig), sign_med, sign_p95, ver_med, ver_p95))

    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key()
    algo = ec.ECDSA(hashes.SHA256())
    sig = key.sign(msg, algo)
    pk_len = len(
        pub.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        )
    )
    sign_med, sign_p95 = timeit(lambda: key.sign(msg, algo), args.iters)
    ver_med, ver_p95 = timeit(lambda: pub.verify(sig, msg, algo), args.iters)
    # DER-encoded ECDSA signatures vary (70-72 B); report the maximum
    rows.append(("ECDSA-P256", pk_len, 72, sign_med, sign_p95, ver_med, ver_p95))

    os.makedirs("results", exist_ok=True)
    out = "results/bench_sign.csv"
    print(f"CPU: {cpu_model()}  liboqs {oqs.oqs_version()}  iters={args.iters}")
    hdr = [
        "scheme",
        "pk_B",
        "sig_B",
        "sign_med_us",
        "sign_p95_us",
        "verify_med_us",
        "verify_p95_us",
        "signed_rreq_B",
        "ip_fragments",
    ]
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(hdr)
        for r in rows:
            udp_payload = RREQ_LEN + ID_LEN + r[2]
            frags = math.ceil((udp_payload + UDP_HDR) / FRAG_PAYLOAD)
            row = list(r) + [udp_payload, frags]
            w.writerow(
                [row[0], row[1], row[2]] + [f"{x:.1f}" for x in row[3:7]] + row[7:]
            )
            print(
                f"{r[0]:11} pk={r[1]:5}B sig={r[2]:5}B  sign {r[3]:7.1f}us (p95 {r[4]:7.1f})"
                f"  verify {r[5]:7.1f}us (p95 {r[6]:7.1f})  signed RREQ {udp_payload}B -> {frags} frag"
            )
    print("wrote", out)


if __name__ == "__main__":
    main()
