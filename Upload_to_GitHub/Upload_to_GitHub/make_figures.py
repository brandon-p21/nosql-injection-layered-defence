"""Regenerate the report's figures from the CSV files in results/.

The experiments (run_all.py) produce the numbers in results/.  This script
turns those numbers into the graphs used in the paper and writes them to
figures/.  It does NOT touch MongoDB; it only reads the saved CSV files.

usage:  python make_figures.py
"""
import json
import os
import pandas as pd
import matplotlib.pyplot as plt

os.makedirs("figures", exist_ok=True)
plt.rcParams.update({"font.family": "serif", "font.size": 10,
                     "axes.spines.top": False, "axes.spines.right": False})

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


FAMILIES = [("operator_injection", "Operator"), ("regex_extraction", "Regex"),
            ("js_where_injection", "JavaScript"), ("type_confusion", "Type\nconfusion"),
            ("privilege_abuse", "Privilege\nabuse")]


def save(fig, name):
    fig.savefig(f"figures/{name}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote figures/{name}.png")


def fig_family():
    """Block rate of every configuration against every attack family."""
    df = pd.read_csv("results/attack_results.csv")
    rows = [("C0", "C0 none"), ("C1", "C1 L1"), ("C2", "C2 L1+L2"), ("C3", "C3 L1\u2013L3"),
            ("C4", "C4 L1\u2013L4"), ("A-L2only", "L2 only"), ("A-L3only", "L3 only"),
            ("A-L4only", "L4 only"), ("B-SAN", "B-SAN"), ("B-ML", "B-ML")]
    t = 100 * (1 - df.pivot_table(index="config", columns="group", values="success", aggfunc="mean"))
    t = t.loc[[r[0] for r in rows], [f[0] for f in FAMILIES]]
    fig, ax = plt.subplots(figsize=(4.6, 4.3))
    ax.imshow(t.values, cmap="Blues", vmin=0, vmax=100, aspect="auto")
    for i in range(t.shape[0]):
        for j in range(t.shape[1]):
            v = t.values[i, j]
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", color="white" if v > 60 else "black")
    ax.set_xticks(range(5)); ax.set_xticklabels([f[1] for f in FAMILIES])
    ax.set_yticks(range(len(rows))); ax.set_yticklabels([r[1] for r in rows])
    ax.tick_params(length=0)
    for y in (4.5, 7.5):
        ax.axhline(y, color="black", lw=1)
    ax.set_xlabel("Attack family (% of payloads blocked)")
    save(fig, "fig_family")


def fig_p95():
    """95th-percentile response time under load."""
    df = pd.read_csv("results/perf.csv")
    fig, ax = plt.subplots(figsize=(4.6, 2.9))
    for k, u in enumerate((50, 100)):
        d = df[df.users == u].set_index("config").loc[ORDER]
        bars = ax.bar([i + (k - 0.5) * 0.4 for i in range(len(ORDER))], d.p95_ms, 0.38,
                      color=("#9ecae1", "#1f5fa8")[k], label=f"{u} users")
        ax.bar_label(bars, fmt="%.0f", fontsize=7, padding=1)
    ax.set_xticks(range(len(ORDER))); ax.set_xticklabels(ORDER)
    ax.set_ylabel("95th-percentile latency (ms)"); ax.set_ylim(0, 2550)
    ax.legend(frameon=False, ncol=2, loc="upper right")
    save(fig, "fig_p95")


def fig_recall():
    """L4 recall on held-out attacks, by family."""
    m = json.load(open("results/detector_metrics_base.json"))
    r = sorted(((100 * m["recall_by_group"][k], n.replace("\n", " ")) for k, n in FAMILIES))
    fig, ax = plt.subplots(figsize=(4.6, 2.2))
    bars = ax.barh([n for _, n in r], [v for v, _ in r], color="#1f5fa8", height=0.6)
    ax.bar_label(bars, fmt="%.1f%%", padding=3)
    ax.set_xlim(0, 118); ax.set_xticks(range(0, 101, 20))
    ax.set_xlabel(f"Held-out attacks detected (%), {m['recall']:.1%} overall")
    save(fig, "fig_recall")


def fig_perf():
    df = pd.read_csv("results/perf.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7, 3.4))
    for cfg in ORDER:
        d = df[df.config == cfg].sort_values("users")
        c, ls, mk, _ = STYLE[cfg]
        kw = dict(color=c, ls=ls, marker=mk, capsize=3, ms=5, label=cfg)
        ax1.errorbar(d.users, d.rps, yerr=d.rps_sd, **kw)
        ax2.errorbar(d.users, d.avg_ms, yerr=d.avg_ms_sd, **kw)
    ax1.set(xlabel="Concurrent users", ylabel="Throughput (req/s)")
    ax2.set(xlabel="Concurrent users", ylabel="Mean latency (ms)")
    for ax in (ax1, ax2):
        ax.set_xticks([10, 50, 100])
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    h, l = ax1.get_legend_handles_labels()
    fig.legend(h, l, ncol=7, loc="upper center", fontsize=9, frameon=False)
    save(fig, "fig_perf")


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
    fig_family()
    fig_p95()
    fig_recall()
    print("done - see the figures/ folder")
