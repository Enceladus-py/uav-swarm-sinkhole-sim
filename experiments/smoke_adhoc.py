#!/usr/bin/env python3
"""Smoke test: 4-UAV ad-hoc swarm in Mininet-WiFi.
- builds an IBSS (ad-hoc) network with wmediumd interference model
- checks 1-hop connectivity
- runs a liboqs ML-DSA-65 sign/verify *inside* a UAV network namespace

Run:  source env.sh && sudo -E $PY experiments/smoke_adhoc.py
"""

import os
import sys

from mininet.log import info, setLogLevel
from mn_wifi.link import adhoc, wmediumd
from mn_wifi.net import Mininet_wifi
from mn_wifi.wmediumdConnector import interference

PY = os.environ.get("PY", sys.executable)


def main():
    # mn_wifi infers its parameter types from the defaults; wmediumd/interference are the documented values
    net = Mininet_wifi(link=wmediumd, wmediumd_mode=interference)  # pyright: ignore[reportArgumentType]
    uavs = []
    for i, pos in enumerate(["10,10,30", "50,10,30", "90,10,30", "50,50,30"], 1):
        uavs.append(
            net.addStation(f"uav{i}", ip=f"10.0.0.{i}/24", position=pos, range=60)
        )
    net.setPropagationModel(model="logDistance", exp=4)
    net.configureNodes()
    for u in uavs:
        net.addLink(
            u, cls=adhoc, intf=f"{u.name}-wlan0", ssid="uavSwarm", mode="g", channel=5
        )
    net.build()

    info("*** 1-hop ping uav1 -> uav2\n")
    loss = net.ping([uavs[0], uavs[1]], timeout="2")
    info(f"*** packet loss: {loss}%\n")

    info("*** ML-DSA inside uav1 namespace\n")
    out = uavs[0].cmd(
        f"{PY} -c \"import oqs;s=oqs.Signature('ML-DSA-65');pk=s.generate_keypair();"
        f"print('ML-DSA in netns verify =', s.verify(b'm', s.sign(b'm'), pk))\""
    )
    info(out)

    net.stop()
    ok = loss < 100 and "verify = True" in out
    print("SMOKE TEST", "PASSED" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    setLogLevel("info")
    main()
