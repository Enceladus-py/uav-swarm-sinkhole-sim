"""AODV (RFC 3561) message formats and the signed envelope.

Envelope:  type(u8) | sender_id(u16) | body | sig_len(u16) | sig
The signature covers type|sender_id|body, so it is hop-by-hop (the mutable hop count is
covered, and is re-signed by every forwarder). HELLO is an RREP body with hop 0, dst = sender.
IPs are dotted strings in the Python objects and u32 on the wire.
"""

import math
import socket
import struct
from collections import namedtuple

RREQ_T, RREP_T, RERR_T, HELLO_T = 1, 2, 3, 4
TYPE_NAMES = {RREQ_T: "RREQ", RREP_T: "RREP", RERR_T: "RERR", HELLO_T: "HELLO"}

# RREQ flags (RFC 3561 6.3)
F_J, F_R, F_G, F_D, F_U = 0x8000, 0x4000, 0x2000, 0x1000, 0x0800

_HDR = struct.Struct("!BH")
_RREQ = struct.Struct("!HBIIIII")  # flags hop rreq_id dst dst_seq orig orig_seq
_RREP = struct.Struct("!BBBIIII")  # flags prefix hop dst dst_seq orig lifetime_ms
_RERR_H = struct.Struct("!BB")  # flags count
_RERR_E = struct.Struct("!II")  # dst dst_seq

Rreq = namedtuple("Rreq", "flags hop rreq_id dst dst_seq orig orig_seq")
Rrep = namedtuple("Rrep", "flags prefix hop dst dst_seq orig lifetime_ms")  # also HELLO
Rerr = namedtuple("Rerr", "flags dests")  # dests: [(ip, seq)]


def ip2i(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def i2ip(i):
    return socket.inet_ntoa(struct.pack("!I", i))


def node_id(ip):
    """Node id = last octet of the IP (gcs = 254)."""
    return int(ip.rsplit(".", 1)[1])


def pack_body(mtype, m):
    if mtype == RREQ_T:
        return _RREQ.pack(
            m.flags, m.hop, m.rreq_id, ip2i(m.dst), m.dst_seq, ip2i(m.orig), m.orig_seq
        )
    if mtype in (RREP_T, HELLO_T):
        return _RREP.pack(
            m.flags,
            m.prefix,
            m.hop,
            ip2i(m.dst),
            m.dst_seq,
            ip2i(m.orig),
            m.lifetime_ms,
        )
    if mtype == RERR_T:
        return _RERR_H.pack(m.flags, len(m.dests)) + b"".join(
            _RERR_E.pack(ip2i(d), s) for d, s in m.dests
        )
    raise ValueError("bad type")


def unpack_body(mtype, b):
    if mtype == RREQ_T:
        f, hop, rid, dst, ds, orig, os_ = _RREQ.unpack(b)
        return Rreq(f, hop, rid, i2ip(dst), ds, i2ip(orig), os_)
    if mtype in (RREP_T, HELLO_T):
        f, pre, hop, dst, ds, orig, life = _RREP.unpack(b)
        return Rrep(f, pre, hop, i2ip(dst), ds, i2ip(orig), life)
    if mtype == RERR_T:
        f, n = _RERR_H.unpack_from(b)
        return Rerr(
            f,
            [
                (i2ip(d), s)
                for d, s in (_RERR_E.unpack_from(b, 2 + 8 * k) for k in range(n))
            ],
        )
    raise ValueError("bad type")


def _body_len(mtype, data, off):
    if mtype == RREQ_T:
        return _RREQ.size
    if mtype in (RREP_T, HELLO_T):
        return _RREP.size
    if mtype == RERR_T:
        return 2 + 8 * data[off + 1]
    raise ValueError("bad type")


def signed_part(mtype, sender, body):
    return _HDR.pack(mtype, sender) + body


def pack_envelope(mtype, sender, body, sig):
    return signed_part(mtype, sender, body) + struct.pack("!H", len(sig)) + sig


def unpack_envelope(data):
    """Return (mtype, sender, body, sig); raises ValueError on malformed input."""
    try:
        mtype, sender = _HDR.unpack_from(data)
        off = _HDR.size
        blen = _body_len(mtype, data, off)
        body = bytes(data[off : off + blen])
        off += blen
        (slen,) = struct.unpack_from("!H", data, off)
        sig = bytes(data[off + 2 : off + 2 + slen])
        if len(body) != blen or len(sig) != slen or off + 2 + slen != len(data):
            raise ValueError("length mismatch")
        return mtype, sender, body, sig
    except (struct.error, IndexError) as e:
        raise ValueError(str(e))


def fragments(udp_payload_len, mtu=1500):
    """IPv4 fragments needed for a UDP datagram with this payload (IP 20 B, UDP 8 B)."""
    return math.ceil((udp_payload_len + 8) / ((mtu - 20) // 8 * 8))
