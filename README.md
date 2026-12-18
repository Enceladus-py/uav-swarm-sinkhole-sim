# Sinkhole Attack Detection in UAV Swarms via ML-DSA and Local Trust Models

CMPE 581 term project, Boğaziçi University, by Berat Dalsuna.

A digital signature proves who sent a routing message, not that the sender behaves honestly.
This project combines post-quantum signatures (ML-DSA) on AODV control messages with a local
trust model that watches whether neighbours really forward packets, and evaluates both in
Mininet-WiFi on an emulated swarm of 15 UAVs and a ground station.

![Replay of a black-hole attack with trust off and on](docs/demo.gif)

*Replay of two recorded runs at 4x speed: the same static black-hole attack (UAV 12) with trust off
(left) and on (right). This is seed 3, one of the better seeds; see the five-seed means below.*

## Results

Mean packet delivery ratio (PDR) under a black-hole attack, 5 seeds, ± 95% CI:

| Configuration | Static | 5 m/s |
|---|---|---|
| No signatures, trust off | 0.18 ± 0.14 | 0.20 ± 0.20 |
| No signatures, trust on | 0.59 ± 0.26 | 0.31 ± 0.20 |
| ECDSA P-256, trust on | 0.63 ± 0.22 | 0.33 ± 0.21 |
| ML-DSA-65, trust on | 0.75 ± 0.05 | 0.25 ± 0.18 |

- ML-DSA verifies faster than ECDSA, but its 2.4-4.6 kB signatures split each signed message into
  2 to 4 IP fragments, which raises routing overhead and lowers PDR under mobility.
- The trust gain is clear in the static swarm and only partial under mobility.

The full 360-run evaluation is in the [paper](paper/conference_101719.pdf) and the
[slides](presentation/slides.pdf).

## Layout

| Path | Contents |
|---|---|
| `src/` | AODV daemon, signing, trust watchdog, overhearing, traffic, metrics |
| `experiments/` | Mininet-WiFi swarm runner and signature microbenchmark |
| `scripts/` | Setup, key generation, run matrix, patches for Mininet-WiFi and wmediumd |
| `analysis/` | Log parsing, aggregation, figures and tables |
| `results/` | Aggregated CSVs |
| `demo/` | `swarmviz`, a Rust terminal replay of finished runs |
| `tests/` | Unit tests |
| `paper/`, `presentation/` | LaTeX sources and PDFs |

## Setup

Developed on Ubuntu 22.04 with Python 3.10. `setup_root.sh` installs system packages and
Open vSwitch, so a VM is a good idea.

```bash
mkdir -p third_party && cd third_party
git clone https://github.com/open-quantum-safe/liboqs.git
git -C liboqs checkout f4b9622
git clone https://github.com/open-quantum-safe/liboqs-python.git
git -C liboqs-python checkout 7906e78
git clone https://github.com/intrig-unicamp/mininet-wifi.git
git -C mininet-wifi checkout 90c2d1d
git -C mininet-wifi apply ../../scripts/patches/mininet-wifi-90c2d1d.patch
cd ..

sudo apt install cmake ninja-build libssl-dev python3-venv python3-dev
cmake -S third_party/liboqs -B third_party/liboqs/build -GNinja \
  -DCMAKE_INSTALL_PREFIX="$PWD/third_party/oqs-install" -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=ON -DCMAKE_BUILD_TYPE=Release
cmake --build third_party/liboqs/build --target install

python3 -m venv --system-site-packages .venv
.venv/bin/pip install third_party/liboqs-python scapy cryptography pyOpenSSL psutil \
  "numpy<2" "pandas<2.3" matplotlib pyyaml

sudo bash scripts/setup_root.sh
sudo bash scripts/build_wmediumd.sh     # wmediumd with the overhearing patch
bash scripts/check_env.sh
source env.sh && python scripts/gen_keys.py
```

Keys are not in the repository; `gen_keys.py` creates them.

## Usage

```bash
source env.sh
python tests/test_aodv.py                                          # unit tests
sudo bash scripts/run_swarm.sh --n 5 --topo chain --duration 30    # one run
sudo bash scripts/run_matrix.sh                                    # all 360 runs, about 14 h
python analysis/aggregate.py results/matrix                        # write the CSVs
python analysis/plots.py                                           # paper figures
demo/run_demo.sh 0 --start -6                                      # replay, needs the matrix runs
```
