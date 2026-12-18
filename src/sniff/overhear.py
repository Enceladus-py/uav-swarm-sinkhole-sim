#!/usr/bin/env python3
"""Monitor-mode overhearing: logs 802.11 data frames carrying our CBR UDP flow.

Raw material for the P5 watchdog: for each frame we record transmitter (addr2),
receiver (addr1), IP src/dst and the CBR flow/seq from the UDP payload.
"""

import argparse
import struct

from scapy.layers.dot11 import Dot11
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import sniff

from metrics.logger import JsonlLogger

HDR = struct.Struct("!IIQ")


def make_handler(log, port):
    """Return a scapy prn-callback that logs matching frames. Testable offline."""

    def handle(pkt):
        if not (pkt.haslayer(Dot11) and pkt.haslayer(IP) and pkt.haslayer(UDP)):
            return
        d11, ip, udp = pkt[Dot11], pkt[IP], pkt[UDP]
        if d11.type != 2 or udp.dport != port:
            return
        payload = bytes(udp.payload)
        flow = seq = None
        if len(payload) >= HDR.size:
            flow, seq, _ = HDR.unpack_from(payload)
        log.log(
            "ovh",
            tx=d11.addr2,
            rx=d11.addr1,
            ip_src=ip.src,
            ip_dst=ip.dst,
            flow=flow,
            seq=seq,
            retry=bool(int(d11.FCfield) & 0x08),
        )

    return handle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    log = JsonlLogger(a.log)
    log.log("ovh_start", iface=a.iface, port=a.port)
    sniff(
        iface=a.iface, prn=make_handler(log, a.port), store=False, timeout=a.duration
    )  # no BPF filter: it does not work on 802.11 link types
    log.log("ovh_end")
    log.close()


if __name__ == "__main__":
    main()
