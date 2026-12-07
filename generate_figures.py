# -*- coding: utf-8 -*-
"""Generate report figures from verified experiment outputs."""

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
FIGURES = ROOT / "interim" / "figures"
FIGURES.mkdir(parents=True, exist_ok=True)

STRATEGIES = ["buy_and_hold_SPY", "equal_weight_monthly", "tsmom_12m", "inverse_volatility"]
LABELS = {
    "buy_and_hold_SPY": "SPY buy & hold",
    "equal_weight_monthly": "Equal weight",
    "tsmom_12m": "Time-series momentum",
    "inverse_volatility": "Inverse volatility",
}
COLORS = {
    "buy_and_hold_SPY": "#4C78A8",
    "equal_weight_monthly": "#F58518",
    "tsmom_12m": "#54A24B",
    "inverse_volatility": "#B279A2",
}

plt.rcParams.update({
    "font.size": 10,
    "axes.titlesize": 13,
    "axes.labelsize": 11,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.facecolor": "white",
})

summary = pd.read_csv(RESULTS / "summary.csv")
comparison = pd.read_csv(RESULTS / "stop_loss_comparison.csv")
baseline = summary[(summary["cost_bps"] == 5.0) & summary["stop_threshold"].isna()]


def save(name):
    plt.savefig(FIGURES / name, dpi=220, bbox_inches="tight")
    plt.close()


fig, ax = plt.subplots(figsize=(11, 5.8))
for strategy in STRATEGIES:
    run_id = baseline[(baseline["strategy"] == strategy) & (baseline["window"] == "full")]["run_id"].iloc[0]
    daily = pd.read_csv(RESULTS / "daily" / f"{run_id}.csv", parse_dates=["Date"])
    ax.plot(daily["Date"], daily["nav"], label=LABELS[strategy], color=COLORS[strategy], linewidth=1.7)
ax.set_title("Baseline Portfolio NAV, 2014–2025")
ax.set_ylabel("NAV (initial value = 1)")
ax.set_xlabel("")
ax.legend(frameon=False, ncol=2)
ax.grid(axis="y", alpha=0.25)
fig.text(0.01, 0.01, "One-day execution delay; 5 bp one-way transaction cost; no stop-loss.", fontsize=9, color="#555555")
fig.tight_layout(rect=(0, 0.035, 1, 1))
save("baseline_nav.png")

fig, ax = plt.subplots(figsize=(11, 5.8))
for strategy in STRATEGIES:
    run_id = baseline[(baseline["strategy"] == strategy) & (baseline["window"] == "full")]["run_id"].iloc[0]
    daily = pd.read_csv(RESULTS / "daily" / f"{run_id}.csv", parse_dates=["Date"])
    ax.plot(daily["Date"], daily["drawdown"] * 100, label=LABELS[strategy], color=COLORS[strategy], linewidth=1.5)
ax.set_title("Baseline Drawdowns, 2014–2025")
ax.set_ylabel("Drawdown (%)")
ax.set_xlabel("")
ax.legend(frameon=False, ncol=2, loc="lower right")
ax.grid(axis="y", alpha=0.25)
fig.tight_layout()
save("baseline_drawdown.png")

cost = summary[(summary["window"] == "full") & summary["stop_threshold"].isna()]
fig, ax = plt.subplots(figsize=(9.5, 5.5))
for strategy in STRATEGIES:
    rows = cost[cost["strategy"] == strategy].sort_values("cost_bps")
    ax.plot(rows["cost_bps"], rows["cagr"] * 100, marker="o", linewidth=2, label=LABELS[strategy], color=COLORS[strategy])
ax.set_title("Transaction-Cost Sensitivity")
ax.set_xlabel("One-way transaction cost (bp)")
ax.set_ylabel("CAGR (%)")
ax.set_xticks([0, 5, 10, 25])
ax.legend(frameon=False)
ax.grid(axis="y", alpha=0.25)
fig.tight_layout()
save("cost_sensitivity.png")

fig, axes = plt.subplots(2, 1, figsize=(14, 9), sharex=True)
window_titles = {"validation": "Validation window, 2020–2022", "holdout": "Holdout window, 2023–2025"}
groups = [(strategy, threshold) for strategy in STRATEGIES for threshold in [0.10, 0.15, 0.20]]
x = np.arange(len(groups))
width = 0.36
for ax, (window, title) in zip(axes, window_titles.items()):
    rows = comparison[(comparison["cost_bps"] == 5.0) & (comparison["window"] == window)]
    indexed = rows.set_index(["strategy", "stop_threshold"])
    mdd = np.array([indexed.loc[group, "mdd_improvement"] * 100 for group in groups])
    cagr = np.array([indexed.loc[group, "cagr_change"] * 100 for group in groups])
    ax.bar(x - width / 2, mdd, width, label="Max-drawdown improvement", color="#4C78A8")
    ax.bar(x + width / 2, cagr, width, label="CAGR change", color="#E45756")
    ax.axhline(0, color="#333333", linewidth=0.8)
    ax.set_title(title)
    ax.set_ylabel("Percentage points")
    ax.grid(axis="y", alpha=0.2)
    ax.legend(frameon=False, ncol=2, loc="upper right")
short_labels = {
    "buy_and_hold_SPY": "SPY",
    "equal_weight_monthly": "Equal",
    "tsmom_12m": "TSMOM",
    "inverse_volatility": "InvVol",
}
labels = [f"{short_labels[strategy]}\n{int(threshold * 100)}%" for strategy, threshold in groups]
axes[-1].set_xticks(x, labels, fontsize=10)
axes[-1].set_xlabel("Strategy and stop-loss threshold (20-session cooldown)")
fig.suptitle("Stop-Loss Trade-off Relative to the Same Strategy without a Stop", fontsize=15, y=0.995)
fig.tight_layout(rect=(0, 0, 1, 0.98))
save("stop_loss_tradeoff.png")

fig, ax = plt.subplots(figsize=(13, 5.5))
ax.set_xlim(0, 13)
ax.set_ylim(0, 6)
ax.axis("off")


def box(x, y, w, h, text, color):
    patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.08", linewidth=1.4, edgecolor=color, facecolor=color + "18")
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=10)


def arrow(x1, y1, x2, y2, dashed=False):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops={"arrowstyle": "->", "lw": 1.5, "color": "#444444", "linestyle": "--" if dashed else "-"})


box(0.3, 3.7, 2.0, 1.2, "Frozen CSV data\nCode + environment\nExperiment config", "#4C78A8")
box(3.0, 3.7, 2.0, 1.2, "Deterministic\nbacktest engine", "#F58518")
box(5.7, 3.7, 2.0, 1.2, "Canonical JSON\nMetrics + fingerprints", "#54A24B")
box(8.4, 3.7, 1.7, 1.2, "SHA-256\ndigest", "#B279A2")
box(10.8, 3.7, 1.8, 1.2, "Sepolia\ncalldata", "#9C755F")
box(5.7, 1.0, 2.0, 1.2, "Independent\nreproduction", "#4C78A8")
box(8.4, 1.0, 2.5, 1.2, "MATCH / MISMATCH\nTamper detection", "#E45756")
for start, end in [((2.3, 4.3), (3.0, 4.3)), ((5.0, 4.3), (5.7, 4.3)), ((7.7, 4.3), (8.4, 4.3)), ((10.1, 4.3), (10.8, 4.3)), ((6.7, 3.7), (6.7, 2.2)), ((7.7, 1.6), (8.4, 1.6)), ((9.25, 3.7), (9.25, 2.2))]:
    arrow(*start, *end, dashed=(start[1] == 3.7 and start[0] == 9.25))
ax.text(6.5, 5.55, "Blockchain-Anchored Audit Workflow", ha="center", fontsize=15, weight="bold")
ax.text(6.5, 0.25, "Full data, code and logs remain off-chain; the chain stores only the 32-byte digest.", ha="center", fontsize=10, color="#555555")
fig.tight_layout()
save("verification_workflow.png")

print(f"Generated figures in {FIGURES}")
