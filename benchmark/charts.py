#!/usr/bin/env python3
"""Render README charts from results/*.json (static PNGs, light mode)."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
S1, S2 = "#257de0", "#f47230"
TXT, TXT2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 10, "text.color": TXT, "axes.labelcolor": TXT2, "xtick.color": TXT2,
                     "ytick.color": TXT2, "axes.edgecolor": GRID, "axes.spines.top": False,
                     "axes.spines.right": False, "font.family": "DejaVu Sans"})


def response_chart():
    r = json.loads((ROOT / "results/robustness.json").read_text())["response"]
    names = {"fail2ban_default": "fail2ban\ndefault", "fail2ban_strict": "fail2ban\nstrict",
             "this_project": "This\nproject", "this_project+strike3": "This project\n+ strike-3"}
    keys = list(names)
    panels = [("attack_attempts_blocked_pct", "Attack attempts blocked (%)", "{:.0f}%"),
              ("legit_logins_denied", "Legitimate logins denied", "{:.0f}"),
              ("compromises", "Compromises that succeed (of 3)", "{:.0f}")]
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8))
    for ax, (k, title, fmt) in zip(axes, panels):
        vals = [r[p][k]["mean"] for p in keys]
        bars = ax.bar(range(len(keys)), vals, color=S1, width=0.55, edgecolor="white", linewidth=2)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v, fmt.format(v), ha="center", va="bottom", color=TXT, fontsize=10)
        ax.set_xticks(range(len(keys)), [names[p] for p in keys], fontsize=9)
        ax.set_title(title, loc="left", fontsize=11, color=TXT)
        ax.yaxis.grid(True, color=GRID, linewidth=0.8); ax.set_axisbelow(True)
        ax.set_ylim(0, max(vals) * 1.25 + 0.5)
    fig.suptitle("v3 dataset, mean of 200 seeds", x=0.01, ha="left", color=TXT2, fontsize=9)
    fig.tight_layout()
    fig.savefig(ROOT / "docs/response_comparison.png", dpi=150)


def grace_chart():
    s = json.loads((ROOT / "results/threshold_sweep.json").read_text())
    g, ng = s["distributed_spray.dist_spray_users"], s["distributed_spray.no_grace.dist_spray_users"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 3.6))
    for rows, color, style, mk, label in ((g, S1, "-", "o", "with 5-min resolution grace"),
                                          (ng, S2, "--", "s", "no grace (counts typos)")):
        xs = [x["threshold"] for x in rows if x["latency_p50_s"] is not None]
        ys = [x["latency_p50_s"] / 60 for x in rows if x["latency_p50_s"] is not None]
        a1.plot(xs, ys, style, color=color, lw=2, marker=mk, ms=7, label=label)
        a1.text(xs[-1] + 0.3, ys[-1], label.split(" (")[0], color=TXT, va="center", fontsize=9)
        fx = [x["threshold"] for x in rows]
        fy = [100 * x["seeds_with_benign_fp"] for x in rows]
        a2.plot(fx, fy, style, color=color, lw=2, marker=mk, ms=7, label=label)
    a1.set_title("Time to detect the proxy spray (median, min)", loc="left", fontsize=11)
    a2.set_title("Runs with a remote-workforce false positive (%)", loc="left", fontsize=11)
    for ax in (a1, a2):
        ax.set_xlabel("distinct accounts threshold")
        ax.yaxis.grid(True, color=GRID, linewidth=0.8); ax.set_axisbelow(True)
    a1.set_xlim(3, 15.5)
    a2.legend(frameon=False, fontsize=9, loc="upper right")
    a2.axvline(12.5, color=TXT2, lw=0.8, ls=":")
    a2.text(15.0, 50, "spray hits only 12 accounts:\nnever detected above 12", color=TXT2, fontsize=8)
    fig.suptitle("distributed_spray rule, 50 seeds", x=0.01, ha="left", color=TXT2, fontsize=9)
    fig.tight_layout()
    fig.savefig(ROOT / "docs/distributed_spray_tradeoff.png", dpi=150)


if __name__ == "__main__":
    response_chart()
    grace_chart()
    print("wrote docs/response_comparison.png, docs/distributed_spray_tradeoff.png")
