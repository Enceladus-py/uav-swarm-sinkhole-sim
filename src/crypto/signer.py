"""Pluggable message signer: none | ecdsa (P-256/SHA-256) | mldsa44/65/87 (liboqs).

Key files (see scripts/gen_keys.py): keys/<mode>/<id>.sk (raw secret key bytes, ECDSA = PKCS8 DER)
and keys/<mode>/pubkeys.json ({"<id>": hex(public key)}, ECDSA = SubjectPublicKeyInfo DER).
Node ids are the last octet of the node IP (gcs = 254).
"""

import json
import os
import warnings

MODES = ("none", "ecdsa", "mldsa44", "mldsa65", "mldsa87")
OQS_NAMES = {"mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}


def generate_keypair(mode):
    """Return (secret_bytes, public_bytes) for `mode` (not 'none')."""
    if mode == "ecdsa":
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec

        k = ec.generate_private_key(ec.SECP256R1())
        return (
            k.private_bytes(
                ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
            ),
            k.public_key().public_bytes(
                ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
            ),
        )
    warnings.filterwarnings("ignore")
    import oqs

    with oqs.Signature(OQS_NAMES[mode]) as s:
        pk = s.generate_keypair()
        return s.export_secret_key(), pk


class Signer:
    def __init__(self, mode="none", node_id=None, keydir=None):
        if mode not in MODES:
            raise ValueError(f"unknown crypto mode {mode}")
        self.mode = mode
        self.node_id = node_id
        self._oqs_signer = self._oqs_verifier = self._ec_sk = None
        self._pks: dict[int, bytes] = {}
        self._ec_pks: dict = {}
        if mode == "none":
            return
        if keydir is None:
            raise ValueError(f"crypto mode {mode} needs a keydir")
        d = os.path.join(keydir, mode)
        with open(os.path.join(d, "pubkeys.json")) as f:
            raw = {int(k): bytes.fromhex(v) for k, v in json.load(f).items()}
        with open(os.path.join(d, f"{node_id}.sk"), "rb") as f:
            sk = f.read()
        if mode == "ecdsa":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives import serialization as ser
            from cryptography.hazmat.primitives.asymmetric import ec

            self._ec = ec.ECDSA(hashes.SHA256())
            ec_sk = ser.load_der_private_key(sk, None)
            if not isinstance(ec_sk, ec.EllipticCurvePrivateKey):
                raise TypeError(f"{node_id}.sk is not an EC private key")
            self._ec_sk = ec_sk
            self._ec_pks = {}
            for i, b in raw.items():
                pub = ser.load_der_public_key(b)
                if not isinstance(pub, ec.EllipticCurvePublicKey):
                    raise TypeError(f"public key of node {i} is not an EC key")
                self._ec_pks[i] = pub
            self._pks = raw
        else:
            warnings.filterwarnings("ignore")
            import oqs

            self._oqs_signer = oqs.Signature(OQS_NAMES[mode], sk)
            self._oqs_verifier = oqs.Signature(OQS_NAMES[mode])
            self._pks = raw

    def sign(self, data):
        if self.mode == "none":
            return b""
        if self.mode == "ecdsa":
            assert self._ec_sk is not None
            return self._ec_sk.sign(data, self._ec)
        assert self._oqs_signer is not None
        return self._oqs_signer.sign(data)

    def verify(self, node_id, data, sig):
        """True iff `sig` is a valid signature of `data` by node `node_id`."""
        if self.mode == "none":
            return sig == b""
        pk = self._pks.get(node_id)
        if pk is None or not sig:
            return False
        try:
            if self.mode == "ecdsa":
                self._ec_pks[node_id].verify(sig, data, self._ec)
                return True
            assert self._oqs_verifier is not None
            return bool(self._oqs_verifier.verify(data, sig, pk))
        except Exception:  # noqa: BLE001 -- fail closed: InvalidSignature, malformed key/sig
            return False
