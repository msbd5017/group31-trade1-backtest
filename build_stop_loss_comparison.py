# -*- coding: utf-8 -*-
"""Rebuild results/stop_loss_comparison.csv from results/summary.csv.

The comparison file is derived, not primary evidence: it pairs every stop-loss
run with its same strategy/cost/window baseline and records the differences.
Default mode checks the existing file byte for byte; --write regenerates it.
"""

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
SUMMARY = ROOT / "results" / "summary.csv"
OUTPUT = ROOT / "results" / "stop_loss_comparison.csv"

STOP_ROWS = 192
BASELINE_ROWS = 64
WINDOWS = {"full", "development", "validation", "holdout"}
STRATEGIES = {
    "buy_and_hold_SPY",
    "equal_weight_monthly",
    "tsmom_12m",
    "inverse_volatility",
}
COSTS = {0.0, 5.0, 10.0, 25.0}
THRESHOLDS = {0.10, 0.15, 0.20}
KEYS = ["strategy", "cost_bps", "window"]


def build() -> tuple[pd.DataFrame, bytes]:
    if not SUMMARY.is_file():
        raise SystemExit(f"缺少 {SUMMARY.relative_to(ROOT).as_posix()}。")
    summary = pd.read_csv(SUMMARY)

    stop = summary[summary["stop_threshold"].notna()].copy()
    base = summary[summary["stop_threshold"].isna()].copy()
    problems = []
    if len(stop) != STOP_ROWS:
        problems.append(f"止损行数应为 {STOP_ROWS}，实际 {len(stop)}")
    if len(base) != BASELINE_ROWS:
        problems.append(f"基线行数应为 {BASELINE_ROWS}，实际 {len(base)}")
    if set(stop["window"].unique()) != WINDOWS:
        problems.append(f"窗口集合异常：{sorted(stop['window'].unique())}")
    if set(stop["strategy"].unique()) != STRATEGIES:
        problems.append(f"策略集合异常：{sorted(stop['strategy'].unique())}")
    if set(stop["cost_bps"].unique()) != COSTS:
        problems.append(f"成本集合异常：{sorted(stop['cost_bps'].unique())}")
    if {round(float(value), 6) for value in stop["stop_threshold"].unique()} != THRESHOLDS:
        problems.append("止损阈值集合异常")
    if base.duplicated(KEYS).any():
        problems.append("基线存在重复的策略/成本/窗口组合")
    if problems:
        raise SystemExit("；".join(problems) + "。")

    base = base[
        KEYS
        + [
            "cagr",
            "sharpe",
            "max_drawdown",
            "annual_turnover",
        ]
    ].rename(
        columns={
            "cagr": "baseline_cagr",
            "sharpe": "baseline_sharpe",
            "max_drawdown": "baseline_max_drawdown",
            "annual_turnover": "baseline_annual_turnover",
        }
    )
    merged = stop.merge(base, on=KEYS, how="left", validate="many_to_one")
    if len(merged) != STOP_ROWS:
        raise SystemExit(f"合并后行数为 {len(merged)}，应为 {STOP_ROWS}。")
    baseline_columns = [
        "baseline_cagr",
        "baseline_sharpe",
        "baseline_max_drawdown",
        "baseline_annual_turnover",
    ]
    if merged[baseline_columns].isna().any().any():
        raise SystemExit("有止损行找不到对应基线。")

    merged["cagr_change"] = merged["cagr"] - merged["baseline_cagr"]
    merged["sharpe_change"] = merged["sharpe"] - merged["baseline_sharpe"]
    merged["mdd_improvement"] = merged["max_drawdown"] - merged["baseline_max_drawdown"]
    merged["turnover_change"] = merged["annual_turnover"] - merged["baseline_annual_turnover"]

    blob = merged.to_csv(index=False, lineterminator="\n").encode("utf-8")
    return merged, blob


def digest_of(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def write_atomic(path: Path, blob: bytes) -> None:
    handle = tempfile.NamedTemporaryFile(
        "wb", dir=path.parent, prefix=path.name + ".", suffix=".tmp", delete=False
    )
    try:
        with handle:
            handle.write(blob)
        os.replace(handle.name, path)
    except BaseException:
        Path(handle.name).unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="核对现有文件，默认模式")
    mode.add_argument("--write", action="store_true", help="原子重建并覆盖现有文件")
    args = parser.parse_args()

    frame, blob = build()
    expected = digest_of(blob)
    print(f"行数      {len(frame)}")
    print(f"列数      {len(frame.columns)}")
    print(f"重建摘要  {expected}")

    if args.write:
        write_atomic(OUTPUT, blob)
        print(f"已写入    {OUTPUT.relative_to(ROOT).as_posix()}")
        return 0

    if not OUTPUT.is_file():
        print(f"不一致  缺少 {OUTPUT.relative_to(ROOT).as_posix()}")
        return 1
    saved = OUTPUT.read_bytes()
    if saved == blob:
        print(f"一致     {OUTPUT.relative_to(ROOT).as_posix()}  {digest_of(saved)}")
        return 0
    print(f"不一致  {OUTPUT.relative_to(ROOT).as_posix()}")
    print(f"  现有摘要  {digest_of(saved)}  字节数 {len(saved)}")
    print(f"  重建摘要  {expected}  字节数 {len(blob)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
