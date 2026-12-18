"""Paper figures from results/agg.csv. Usage: python analysis/plots.py [outdir=paper]
Tolerates missing configs (partial matrix)."""

import json
import os
import sys
from typing import cast

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.axes import Axes

PROJ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RES = os.path.join(PROJ, "results")
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROJ, "paper")
CRYPTOS = ["none", "ecdsa", "mldsa44", "mldsa65", "mldsa87"]
LABEL = {
    "none": "none",
    "ecdsa": "ECDSA",
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
}
COL = {
    "none": "#4d4d4d",
    "ecdsa": "#0072B2",
    "mldsa44": "#009E73",
    "mldsa65": "#E69F00",
    "mldsa87": "#D55E00",
}
MARK = {"none": "o", "ecdsa": "s", "mldsa44": "^", "mldsa65": "D", "mldsa87": "v"}
plt.rcParams.update(
    {
        "font.size": 8,
        "axes.labelsize": 8,
        "legend.fontsize": 8,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "pdf.fonttype": 42,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.dpi": 150,
        "savefig.bbox": "tight",
    }
)
W = 3.5
agg = (
    pd.read_csv(os.path.join(RES, "agg.csv"))
    if os.path.exists(os.path.join(RES, "agg.csv"))
    else pd.DataFrame()
)


# The "pyright: ignore" comments below work around matplotlib 3.5's inferred types
# (e.g. axhline's y is taken to be int from its default 0); the calls are correct.


def _subplots(figsize):
    """plt.subplots() for a single Axes, typed as such for the type checker."""
    fig, ax = plt.subplots(figsize=figsize)
    return fig, cast(Axes, ax)


def get(crypto, attack, speed, trust, metric):
    if agg.empty:
        return np.nan, np.nan
    r = agg.loc[
        (agg.crypto == crypto)
        & (agg.attack == attack)
        & (agg.speed == speed)
        & (agg.trust == trust)
    ]
    if r.empty:
        return np.nan, np.nan
    return float(r[metric + "_mean"].iloc[0]), float(
        np.nan_to_num(r[metric + "_ci95"].iloc[0])
    )


def series(crypto, attack, trust, metric, speeds):
    v = [get(crypto, attack, s, trust, metric) for s in speeds]
    return np.array([a for a, _ in v]), np.array([b for _, b in v])


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name))
    plt.close(fig)
    print("wrote", name)


def speeds_present():
    return sorted(agg.speed.unique()) if not agg.empty else []


def fig_pdr_speed():
    sp = speeds_present()
    fig, ax = _subplots(figsize=(W, 2.3))
    for c in CRYPTOS:
        m, e = series(c, "off", "on", "pdr_mean", sp)
        if not np.all(np.isnan(m)):
            ax.errorbar(
                np.array(sp, float),
                m,
                yerr=e,
                color=COL[c],
                marker=MARK[c],
                ms=4,
                lw=1.2,
                capsize=2,
                label=LABEL[c],
            )
    m, e = series("none", "off", "off", "pdr_mean", sp)
    if not np.all(np.isnan(m)):
        ax.errorbar(
            np.array(sp, float),
            m,
            yerr=e,
            color="k",
            ls="--",
            lw=1,
            capsize=2,
            label="none, trust off",
        )
    ax.set_xlabel("Mean speed (m/s)")
    ax.set_ylabel("PDR")
    ax.set_ylim(0, 1.0)
    ax.legend(
        ncol=3,
        frameon=False,
        fontsize=7,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
    )
    save(fig, "fig_pdr_speed.pdf")


def fig_pdr_attack():
    scen = [
        ("S1 no attack\nnone, trust off", "none", "off", "off", "#999999"),
        ("S2 black\nnone, trust off", "none", "black", "off", "#bbbbbb"),
        ("S3 black\nECDSA, trust", "ecdsa", "black", "on", COL["ecdsa"]),
        ("S4 black\nML-DSA-65, trust", "mldsa65", "black", "on", COL["mldsa65"]),
        ("S3g grey\nECDSA, trust", "ecdsa", "grey", "on", "#7fb8dd"),
        ("S4g grey\nML-DSA-65, trust", "mldsa65", "grey", "on", "#f2cf80"),
    ]
    sps = [s for s in (0, 10) if s in speeds_present()] or [0]
    fig, ax = _subplots(figsize=(W, 2.5))
    n = len(scen)
    bw = 0.8 / n
    for j, (lab, c, a, t, col) in enumerate(scen):
        m, e = series(c, a, t, "pdr_mean", sps)
        ax.bar(
            np.arange(len(sps)) + (j - (n - 1) / 2) * bw,
            np.nan_to_num(m),
            bw,
            yerr=e,
            color=col,
            capsize=1.5,
            error_kw={"lw": 0.8},
            label=lab.replace("\n", ", "),
        )
    ax.set_xticks(range(len(sps)))  # pyright: ignore[reportCallIssue]
    ax.set_xticklabels([f"{s} m/s" for s in sps])  # pyright: ignore[reportCallIssue]
    ax.set_ylabel("PDR")
    ax.set_ylim(0, 1.05)
    ax.legend(
        frameon=False,
        fontsize=7,
        ncol=2,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
    )
    save(fig, "fig_pdr_attack.pdf")


def fig_overhead():
    sp = speeds_present()
    fig, ax = _subplots(figsize=(W, 2.3))
    for c in CRYPTOS:
        m, e = series(c, "off", "on", "routing_overhead", sp)
        if not np.all(np.isnan(m)):
            ax.errorbar(
                np.array(sp, float),
                m,
                yerr=e,
                color=COL[c],
                marker=MARK[c],
                ms=4,
                lw=1.2,
                capsize=2,
                label=LABEL[c],
            )
    ax.set_yscale("log")
    ax.set_xlabel("Mean speed (m/s)")
    ax.set_ylabel("Routing overhead (B/B)")
    ax.legend(
        ncol=3,
        frameon=False,
        fontsize=7,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
    )
    save(fig, "fig_overhead.pdf")


def fig_discovery():
    sps = [s for s in (0, 10) if s in speeds_present()] or [0]
    fig, ax = _subplots(figsize=(W, 2.3))
    bw = 0.8 / max(len(sps), 1)
    for j, s in enumerate(sps):
        v = [get(c, "off", s, "on", "discovery_ms") for c in CRYPTOS]
        ax.bar(
            np.arange(len(CRYPTOS)) + (j - (len(sps) - 1) / 2) * bw,
            [np.nan_to_num(a) for a, _ in v],
            bw,
            yerr=[b for _, b in v],
            capsize=2,
            color=["#555555" if j else "#999999"] * len(CRYPTOS) if False else None,
            label=f"{s} m/s",
            alpha=1.0 - 0.45 * j,
            error_kw={"lw": 0.8},
        )
    ax.set_xticks(range(len(CRYPTOS)))  # pyright: ignore[reportCallIssue]
    ax.set_xticklabels([LABEL[c] for c in CRYPTOS], rotation=20)  # pyright: ignore[reportCallIssue]
    ax.set_ylabel("Route discovery, median (ms)")
    ax.legend(frameon=False)
    save(fig, "fig_discovery.pdf")


def fig_detection():
    sps = [s for s in (0, 10) if s in speeds_present()] or [0]
    combos = [(a, s) for a in ("black", "grey") for s in sps]
    cr = CRYPTOS
    fig, axs = plt.subplots(
        1, 2, figsize=(W, 2.4), gridspec_kw={"width_ratios": [2, 1]}
    )
    n = len(combos)
    bw = 0.8 / n
    hat = ["", "//", "..", "xx"]
    for k, metric, ax, lab in (
        (0, "det_first_s", axs[0], "Detection time (s)"),
        (1, "fpr", axs[1], "FPR"),
    ):
        for j, (a, s) in enumerate(combos):
            v = [get(c, a, s, "on", metric) for c in cr]
            ax.bar(
                np.arange(len(cr)) + (j - (n - 1) / 2) * bw,
                [np.nan_to_num(x) for x, _ in v],
                bw,
                yerr=[y for _, y in v],
                capsize=1.2,
                color=[COL[c] for c in cr],
                hatch=hat[j % 4],
                edgecolor="white",
                error_kw={"lw": 0.7},
            )
        ax.set_xticks(range(len(cr)))
        ax.set_xticklabels(
            [LABEL[c].replace("ML-DSA-", "M") for c in cr], rotation=60, fontsize=7
        )
        ax.set_ylabel(lab)
    # mean detection time as markers on first panel
    for j, (a, s) in enumerate(combos):
        v = [get(c, a, s, "on", "det_mean_s")[0] for c in cr]
        axs[0].plot(np.arange(len(cr)) + (j - (n - 1) / 2) * bw, v, "k_", ms=5, mew=1.2)
    from matplotlib.artist import Artist
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch

    h: list[Artist] = [
        Patch(
            facecolor="#bbbbbb",
            hatch=hat[j % 4],
            edgecolor="white",
            label=f"{a}, {s} m/s",
        )
        for j, (a, s) in enumerate(combos)
    ]
    h.append(Line2D([], [], color="k", marker="_", ls="", label="mean over observers"))
    fig.legend(
        handles=h,
        frameon=False,
        fontsize=8,
        ncol=3,
        loc="lower center",
        bbox_to_anchor=(0.5, -0.2),
    )
    fig.tight_layout()
    save(fig, "fig_detection.pdf")


def fig_trust_trace():
    base = os.path.join(RES, "matrix")
    cands = [
        "m_mldsa65_black_s0_r1_ton",
        "m_ecdsa_black_s0_r1_ton",
        "m_none_black_s0_r1_ton",
    ]
    if os.path.isdir(base):
        cands += sorted(
            d for d in os.listdir(base) if "_black_" in d and d.endswith("_ton")
        )
    for c in cands:
        p = os.path.join(base, c)
        if os.path.exists(os.path.join(p, "trust_trace.csv")) and os.path.exists(
            os.path.join(p, "summary.json")
        ):
            break
    else:
        print("no trust trace available")
        return
    with open(os.path.join(p, "summary.json")) as fh:
        s = json.load(fh)
    att = s["attack"]["attacker"]
    df = pd.read_csv(os.path.join(p, "trust_trace.csv"))
    theta = 0.4
    fig, ax = _subplots(figsize=(W, 2.3))
    a = df[df.nbr == att]
    for i, (obs, g) in enumerate(a.groupby("observer")):
        ax.step(
            np.asarray(g["t"]),
            np.asarray(g["T"]),
            where="post",
            color="#D55E00",
            lw=0.8,
            alpha=0.8,
            label="attacker (per observer)" if i == 0 else None,
        )
    h = df[df.nbr != att].copy()
    h["bin"] = np.floor(h.t)
    gb = h.groupby("bin")["T"]
    x = np.asarray(gb.mean().index, dtype=float) + 0.5
    ax.plot(
        x, gb.mean().values, color="#0072B2", lw=1.3, label="honest neighbours (mean)"
    )
    ax.fill_between(
        x,
        gb.quantile(0.1).values,
        gb.quantile(0.9).values,  # pyright: ignore[reportArgumentType]
        color="#0072B2",
        alpha=0.2,
        lw=0,
        label="honest 10-90%",
    )
    ax.axhline(theta, color="k", ls=":", lw=1, label=r"threshold $\theta$")  # pyright: ignore[reportArgumentType]
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Trust T")
    ax.set_ylim(0, 1.05)
    ax.legend(
        frameon=False, fontsize=7, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2
    )
    save(fig, "fig_trust_trace.pdf")
    print("trace from", os.path.basename(p))


if __name__ == "__main__":
    for f in (
        fig_pdr_speed,
        fig_pdr_attack,
        fig_overhead,
        fig_discovery,
        fig_detection,
        fig_trust_trace,
    ):
        try:
            f()
        except Exception as e:  # noqa: BLE001 -- one failing figure must not stop the others
            import traceback

            traceback.print_exc()
            print("FAILED", f.__name__, e)
