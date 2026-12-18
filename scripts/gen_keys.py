#!/usr/bin/env python3
"""Offline 'CA' step: generate node key pairs + public key table (pure user space).

Usage: python scripts/gen_keys.py [--crypto ecdsa mldsa65 ...] [--n 32] [--out keys] [--force]
Node ids 1..n and 254 (gcs). Files: keys/<mode>/<id>.sk and keys/<mode>/pubkeys.json
"""

import argparse
import json
import os
import sys

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)
from crypto.signer import MODES, generate_keypair


def gen(mode, n, out, force=False):
    d = os.path.join(out, mode)
    pkf = os.path.join(d, "pubkeys.json")
    ids = list(range(1, n + 1)) + [254]
    if not force and os.path.exists(pkf):
        with open(pkf) as fh:
            have = {int(k) for k in json.load(fh)}
        if set(ids) <= have:
            return
    os.makedirs(d, exist_ok=True)
    pks = {}
    for i in ids:
        sk, pk = generate_keypair(mode)
        with open(os.path.join(d, f"{i}.sk"), "wb") as f:
            f.write(sk)
        os.chmod(os.path.join(d, f"{i}.sk"), 0o600)
        pks[str(i)] = pk.hex()
    with open(pkf, "w") as f:
        json.dump(pks, f)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--crypto", nargs="*", default=[m for m in MODES if m != "none"])
    ap.add_argument("--n", type=int, default=32)
    ap.add_argument(
        "--out",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "keys"),
    )
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    for m in a.crypto:
        gen(m, a.n, a.out, a.force)
        print("keys ready:", m)
