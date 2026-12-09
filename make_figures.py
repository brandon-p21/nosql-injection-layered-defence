"""Regenerate the report's figures from the CSV files in results/.

The experiments (run_all.py) produce the numbers in results/.  This script
turns those numbers into the graphs used in the paper and writes them to
figures/.  It does NOT touch MongoDB; it only reads the saved CSV files.

usage:  python make_figures.py
"""
import os
import pandas as pd
import matplotlib.pyplot as plt

os.makedirs("figures", exist_ok=True)

# Colour and style per configuration (greys = weak, blues = our layers, dashed = baselines)
STYLE = {
    "C0":    ("#9e9e9e", "-",  "o", "C0 no defence"),
    "C1":    ("#bdbdbd", ":",  "s", "C1 L1"),
    "C2":    ("#6baed6", "-",  "^", "C2 L1+L2"),
    "C3":    ("#2171b5", "-",  "o", "C3 L1+L2+L3"),
    "C4":    ("#08306b", "-",  "v", "C4 L1-L4"),
    "B-SAN": ("#636363", "--", "x", "B-SAN sanitiser"),
    "B-ML":  ("#d62728", "--", "D", "B-ML ML detector"),
}
ORDER = ["C0", "C1", "C2", "C3", "C4", "B-SAN", "B-ML"]


def fig_perf():
    df = pd.read_csv("results/perf.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9, 3.4))
    for cfg in ORDER:
        d = df[df.config == cfg].sort_values("users")
        c, ls, mk, lbl = STYLE[cfg]
        ax1.errorbar(d.users, d.rps, yerr=d.rps_sd, color=c, ls=ls, marker=mk, label=lbl, capsize=3, ms=5)
        ax2.plot(d.users, d.avg_ms, color=c, ls=ls, marker=mk, label=lbl, ms=5)
    ax1.set(xlabel="Concurrent users", ylabel="Throughput (req/s)")
    ax2.set(xlabel="Concurrent users", ylabel="Mean latency (ms)")
    for ax in (ax1, ax2):
        ax.set_xticks([10, 50, 100]); ax.grid(alpha=0.3)
    ax1.legend(ncol=4, fontsize=7, loc="upper center", bbox_to_anchor=(1.1, 1.22))
    fig.tight_layout(); fig.savefig("figures/fig_perf.png", dpi=150, bbox_inches="tight")
    print("wrote figures/fig_perf.png")


def fig_blockrate():
    df = pd.read_csv("results/attack_results.csv")
    br = (df.groupby("config")["success"].apply(lambda s: 100 * (1 - s.mean()))).reindex(ORDER).dropna()
    fig, ax = plt.subplots(figsize=(6, 3.4))
    ax.bar(range(len(br)), br.values, color=[STYLE[c][0] for c in br.index])
    ax.set_xticks(range(len(br))); ax.set_xticklabels(br.index, rotation=20)
    ax.set(ylabel="Attacks blocked (%)", ylim=(0, 105))
    for i, v in enumerate(br.values):
        ax.text(i, v + 1, f"{v:.1f}", ha="center", fontsize=8)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig("figures/fig_blockrate.png", dpi=150, bbox_inches="tight")
    print("wrote figures/fig_blockrate.png")


def fig_scale():
    df = pd.read_csv("results/scale.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9, 3.4))
    for cfg in ("C0", "C4"):
        d = df[df.config == cfg].sort_values("records")
        c, ls, mk, lbl = STYLE[cfg]
        ax1.plot(d.records, d.avg_ms, color=c, ls=ls, marker=mk, label=lbl, ms=6)
        ax2.plot(d.records, d.rps, color=c, ls=ls, marker=mk, label=lbl, ms=6)
    for ax in (ax1, ax2):
        ax.set_xscale("log"); ax.set_xticks([10000, 100000, 500000])
        ax.set_xticklabels(["10k", "100k", "500k"]); ax.set_xlabel("Records"); ax.grid(alpha=0.3); ax.legend()
    ax1.set_ylabel("Mean latency (ms)"); ax2.set_ylabel("Throughput (req/s)")
    fig.tight_layout(); fig.savefig("figures/fig_scale.png", dpi=150, bbox_inches="tight")
    print("wrote figures/fig_scale.png")


if __name__ == "__main__":
    fig_perf()
    fig_blockrate()
    fig_scale()
    print("done - see the figures/ folder")
