# -*- coding: utf-8 -*-
"""Post-hoc diagnostics on the frozen result set. Read-only: never writes to results/."""

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RESULTS = ROOT / "results"
OUT_JSON = HERE / "diagnostics.json"
OUT_MD = HERE / "diagnostics.md"

COST = 5.0
SEED = 5017
BLOCK = 20
REPS = 10_000
STRATEGIES = ["buy_and_hold_SPY", "equal_weight_monthly", "tsmom_12m", "inverse_volatility"]
LABELS = {
    "buy_and_hold_SPY": "SPY buy-and-hold",
    "equal_weight_monthly": "Equal weight",
    "tsmom_12m": "Time-series momentum",
    "inverse_volatility": "Inverse volatility",
}
PORTFOLIOS = ["equal_weight_monthly", "tsmom_12m", "inverse_volatility"]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def daily(stem: str) -> pd.DataFrame:
    return pd.read_csv(RESULTS / "daily" / f"{stem}.csv", parse_dates=["Date"]).set_index("Date")


def annual_sharpe(returns: np.ndarray) -> float:
    values = np.asarray(returns, dtype=float)
    return float(values.mean() / values.std(ddof=1) * np.sqrt(252))


def summarize_stop_episodes(baseline: pd.Series, stopped: pd.DataFrame) -> dict:
    events = stopped.index[stopped["risk_event"] == "stop_liquidation"]
    forward_baseline, forward_stopped, used = [], [], []
    for when in events:
        i = baseline.index.get_loc(when)
        if i + 21 >= len(baseline):
            continue
        window = baseline.index[i + 1:i + 21]
        forward_baseline.append(float(np.prod(1.0 + baseline.loc[window]) - 1.0))
        forward_stopped.append(float(np.prod(1.0 + stopped.loc[window, "net_return"]) - 1.0))
        used.append(str(when.date()))
    return {
        "n_liquidations": int(len(events)),
        "n_reentries": int((stopped["risk_event"] == "stop_reentry").sum()),
        "event_dates": used,
        "n_used": len(forward_baseline),
        "mean_forward_20_baseline": round(float(np.mean(forward_baseline)), 6) if forward_baseline else None,
        "mean_forward_20_stopped": round(float(np.mean(forward_stopped)), 6) if forward_stopped else None,
        "share_forward_positive": round(float(np.mean(np.array(forward_baseline) > 0.0)), 4) if forward_baseline else None,
    }


def main() -> None:
    summary = pd.read_csv(RESULTS / "summary.csv")
    full = summary[(summary["window"] == "full") & (summary["cost_bps"] == COST)]
    baseline = full[full["stop_threshold"].isna()].set_index("strategy")

    inputs = [RESULTS / "summary.csv"]
    stems = {s: f"{s}__lag1__cost5p0000" for s in STRATEGIES}
    frames = {}
    for strategy, stem in stems.items():
        path = RESULTS / "daily" / f"{stem}.csv"
        inputs.append(path)
        frames[strategy] = daily(stem)

    cash_rows = []
    for strategy in STRATEGIES:
        row = baseline.loc[strategy]
        cash_rows.append({
            "strategy": strategy,
            "label": LABELS[strategy],
            "cagr": round(float(row["cagr"]), 6),
            "sharpe": round(float(row["sharpe"]), 6),
            "max_drawdown": round(float(row["max_drawdown"]), 6),
            "annual_turnover": round(float(row["annual_turnover"]), 6),
            "avg_cash": round(float(row["avg_cash"]), 6),
        })

    stop_rows = []
    for strategy in STRATEGIES:
        stem = f"{stems[strategy]}__stop10p0_cd20"
        path = RESULTS / "daily" / f"{stem}.csv"
        inputs.append(path)
        stopped = daily(stem)
        episode = summarize_stop_episodes(frames[strategy]["net_return"], stopped)
        stop_rows.append({
            "strategy": strategy,
            "label": LABELS[strategy],
            "threshold": 0.10,
            "avg_cash": round(float(stopped["cash"].mean()), 6),
            "annual_turnover": round(float(stopped["turnover"].sum() / (len(stopped) / 252)), 6),
            **episode,
        })

    cost_rows = []
    no_stop = summary[(summary["window"] == "full") & summary["stop_threshold"].isna()]
    cagr = no_stop.pivot(index="strategy", columns="cost_bps", values="cagr")
    turnover = no_stop[no_stop["cost_bps"] == 0.0].set_index("strategy")["annual_turnover"]
    for strategy in STRATEGIES:
        row = {"strategy": strategy, "label": LABELS[strategy],
               "annual_turnover": round(float(turnover.loc[strategy]), 6)}
        for cost in (5.0, 10.0, 25.0):
            observed = float(cagr.loc[strategy, cost] - cagr.loc[strategy, 0.0])
            approximate = -float(turnover.loc[strategy]) * (cost / 1e4)
            row[f"observed_cagr_change_{int(cost)}bp"] = round(observed, 6)
            row[f"turnover_implied_drag_{int(cost)}bp"] = round(approximate, 6)
        cost_rows.append(row)

    concentration_rows = []
    for strategy in PORTFOLIOS:
        weights = frames[strategy][[c for c in frames[strategy] if c.startswith("weight_")]]
        max_weight = weights.max(axis=1)
        concentration_rows.append({
            "strategy": strategy,
            "label": LABELS[strategy],
            "avg_daily_max_weight": round(float(max_weight.mean()), 6),
            "p95_daily_max_weight": round(float(max_weight.quantile(0.95)), 6),
            "max_weight": round(float(max_weight.max()), 6),
            "days_above_40pct": int((max_weight > 0.40).sum()),
            "days_above_50pct": int((max_weight > 0.50).sum()),
        })

    returns = pd.DataFrame({s: frames[s]["net_return"] for s in STRATEGIES}).dropna()
    returns = returns[PORTFOLIOS]
    rng = np.random.default_rng(SEED)
    n_days = len(returns)
    n_blocks = int(np.ceil(n_days / BLOCK))

    def bootstrap_index() -> np.ndarray:
        starts = rng.integers(0, n_days, size=n_blocks)
        return np.concatenate([(s + np.arange(BLOCK)) % n_days for s in starts])[:n_days]

    pairs = [
        ("inverse_volatility", "equal_weight_monthly", "primary"),
        ("inverse_volatility", "tsmom_12m", "secondary"),
        ("equal_weight_monthly", "tsmom_12m", "secondary"),
    ]
    bootstrap_rows = []
    values = {s: returns[s].to_numpy(dtype=float) for s in PORTFOLIOS}
    for left, right, role in pairs:
        observed = annual_sharpe(values[left]) - annual_sharpe(values[right])
        draws = np.empty(REPS)
        for i in range(REPS):
            idx = bootstrap_index()
            draws[i] = annual_sharpe(values[left][idx]) - annual_sharpe(values[right][idx])
        low, high = np.percentile(draws, [2.5, 97.5])
        bootstrap_rows.append({
            "left": left,
            "right": right,
            "role": role,
            "observed_sharpe_left": round(annual_sharpe(values[left]), 6),
            "observed_sharpe_right": round(annual_sharpe(values[right]), 6),
            "observed_difference": round(observed, 6),
            "ci95_low": round(float(low), 6),
            "ci95_high": round(float(high), 6),
            "share_draws_positive": round(float((draws > 0.0).mean()), 4),
            "n_days": n_days,
            "block_sessions": BLOCK,
            "replications": REPS,
            "seed": SEED,
        })

    payload = {
        "schema": "msbd5017.posthoc_diagnostics.v1",
        "scope": "Full descriptive window, 5 bp one-way cost, one-day execution lag, zero cash return.",
        "inputs_sha256": {str(p.relative_to(ROOT)).replace("\\", "/"): sha256(p) for p in inputs},
        "baseline": cash_rows,
        "stop_loss_10pct": stop_rows,
        "cost_drag": cost_rows,
        "concentration": concentration_rows,
        "bootstrap": bootstrap_rows,
        "method": {
            "stop_forward_window": "20 sessions after each liquidation event, matching the 20-session cooldown",
            "stop_counterfactual": "Same strategy and cost without the stop overlay",
            "bootstrap": "Circular block bootstrap on paired daily net returns; 20-session blocks, 10,000 replications, seed 5017",
            "sharpe": "Mean daily net return divided by sample standard deviation, annualised by sqrt(252), zero risk-free rate",
        },
        "caveats": [
            "Post-hoc diagnostics, not part of the pre-registered 64-run grid.",
            "The primary label was assigned before the bootstrap but after the point estimates were observed; it is not a pre-registered test.",
            "Only one comparison is designated primary; the other two are descriptive and are not a multiple-testing correction.",
            "Stop-loss episodes are few and overlap in time, so forward-return averages are descriptive rather than causal.",
            "Cash is assumed to earn zero; the cash exposure is measured, not re-priced.",
        ],
    }
    OUT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def pct(value: float) -> str:
        return f"{value * 100:.2f}%"

    def pp(value: float) -> str:
        return f"{value * 100:+.3f}"

    lines = [
        "# Post-hoc diagnostics",
        "",
        "Derived from the frozen `results/` files; nothing in `results/` is modified.",
        "Full descriptive window, 5 bp one-way cost, one-day execution lag, zero cash return.",
        "",
        "## Cash exposure and stop episodes",
        "",
        "| Portfolio | Turnover | Avg cash | Stop episodes (10%) | Re-entries | Avg cash with stop |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for base_row, stop_row in zip(cash_rows, stop_rows):
        lines.append(
            f"| {base_row['label']} | {base_row['annual_turnover']:.2f} | {pct(base_row['avg_cash'])} | "
            f"{stop_row['n_liquidations']} | {stop_row['n_reentries']} | {pct(stop_row['avg_cash'])} |"
        )
    lines += [
        "",
        "## Forward 20-session return after a 10% stop liquidation",
        "",
        "| Portfolio | Liquidations | Mean forward return without stop | Share positive |",
        "| --- | ---: | ---: | ---: |",
    ]
    for row in stop_rows:
        mean = "n/a" if row["mean_forward_20_baseline"] is None else pct(row["mean_forward_20_baseline"])
        share = "n/a" if row["share_forward_positive"] is None else f"{row['share_forward_positive']:.0%}"
        lines.append(f"| {row['label']} | {row['n_liquidations']} | {mean} | {share} |")
    lines += [
        "",
        "## Cost drag at 25 bp",
        "",
        "| Portfolio | Turnover | Observed CAGR change | Turnover-implied drag |",
        "| --- | ---: | ---: | ---: |",
    ]
    for row in cost_rows:
        lines.append(
            f"| {row['label']} | {row['annual_turnover']:.2f} | "
            f"{pp(row['observed_cagr_change_25bp'])} pp | {pp(row['turnover_implied_drag_25bp'])} pp |"
        )
    lines += [
        "",
        "## Concentration of the three portfolio rules",
        "",
        "| Portfolio | Avg daily max weight | 95th percentile | Maximum | Days above 40% |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for row in concentration_rows:
        lines.append(
            f"| {row['label']} | {pct(row['avg_daily_max_weight'])} | {pct(row['p95_daily_max_weight'])} | "
            f"{pct(row['max_weight'])} | {row['days_above_40pct']} |"
        )
    lines += [
        "",
        "## Paired block-bootstrap Sharpe differences",
        "",
        "| Comparison | Observed difference | 95% interval | Share of draws > 0 |",
        "| --- | ---: | ---: | ---: |",
    ]
    for row in bootstrap_rows:
        role = "primary" if row["role"] == "primary" else "secondary"
        lines.append(
            f"| {LABELS[row['left']]} minus {LABELS[row['right']]} ({role}) | "
            f"{row['observed_difference']:+.4f} | [{row['ci95_low']:+.4f}, {row['ci95_high']:+.4f}] | "
            f"{row['share_draws_positive']:.1%} |"
        )
    lines += [
        "",
        "Method: circular block bootstrap on paired daily net returns, 20-session blocks, 10,000 replications, seed 5017.",
        "The diagnostics are post-hoc. The primary comparison was designated before the bootstrap but after the point estimates were observed, so it is not a pre-registered test. The two secondary comparisons are descriptive.",
        "",
    ]
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")

    print(json.dumps({
        "cash": cash_rows,
        "stops": stop_rows,
        "cost": cost_rows,
        "concentration": concentration_rows,
        "bootstrap": bootstrap_rows,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
