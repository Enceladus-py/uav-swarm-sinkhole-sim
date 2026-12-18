#!/usr/bin/env python3
"""CBR UDP receiver: logs one `rx` line per packet with one-way latency."""

import argparse
import signal
import socket
import time

from metrics.logger import JsonlLogger
from traffic.cbr_send import HDR


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--log", required=True)
    ap.add_argument("--bind", default="0.0.0.0")
    a = ap.parse_args()

    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))

    log = JsonlLogger(a.log)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((a.bind, a.port))
    sock.settimeout(0.2)
    log.log("recv_start", port=a.port, duration=a.duration)

    end = time.monotonic() + a.duration
    n = 0
    while not stop["flag"] and time.monotonic() < end:
        try:
            data, addr = sock.recvfrom(65535)
        except TimeoutError:
            continue
        except InterruptedError:
            continue
        now_ns = time.time_ns()
        if len(data) < HDR.size:
            continue
        flow, seq, t_ns = HDR.unpack_from(data)
        log.log(
            "rx",
            flow=flow,
            seq=seq,
            src=addr[0],
            size=len(data),
            latency_ms=(now_ns - t_ns) / 1e6,
        )
        n += 1
    log.log("recv_end", received=n)
    log.close()


if __name__ == "__main__":
    main()
