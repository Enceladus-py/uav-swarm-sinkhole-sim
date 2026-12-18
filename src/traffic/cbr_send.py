#!/usr/bin/env python3
"""CBR UDP sender. Payload = !IIQ (flow, seq, t_send_ns) padded to --size."""

import argparse
import socket
import struct
import time

from metrics.logger import JsonlLogger

HDR = struct.Struct("!IIQ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dst", required=True)
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--rate", type=float, default=10.0, help="packets per second")
    ap.add_argument("--size", type=int, default=512, help="UDP payload bytes")
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--flow", type=int, default=1)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()

    size = max(a.size, HDR.size)
    pad = bytes(size - HDR.size)
    log = JsonlLogger(a.log)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    interval = 1.0 / a.rate
    log.log(
        "send_start",
        flow=a.flow,
        dst=a.dst,
        port=a.port,
        rate=a.rate,
        size=size,
        duration=a.duration,
    )

    start = time.monotonic()
    sent = errors = 0
    seq = 0
    while True:
        deadline = start + seq * interval  # absolute deadline: no drift
        if deadline - start >= a.duration:
            break
        delay = deadline - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            sock.sendto(HDR.pack(a.flow, seq, time.time_ns()) + pad, (a.dst, a.port))
            sent += 1
        except OSError:  # e.g. ENETUNREACH while link is down
            errors += 1
        seq += 1
    log.log("send_end", flow=a.flow, sent=sent, errors=errors)
    log.close()


if __name__ == "__main__":
    main()
