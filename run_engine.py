# -*- coding: utf-8 -*-
"""用三份规则策略和两个买入持有基准跑一遍引擎。

在项目目录执行：

    python run_engine.py
"""

import os

import pandas as pd

from engine import DEFAULT_COST_BPS, buy_and_hold, evaluate, run_backtest, verify_contract
from prices import load_adj_close
from strategies import equal_weight, inverse_volatility, time_series_momentum

EVAL_START = "2014-01-01"
EVAL_END = "2025-12-31"


def _line(name: str, perf) -> str:
    return (
        f"{name:<22} {perf.cagr:>8.2%} {perf.volatility:>8.2%} {perf.sharpe:>8.2f} "
        f"{perf.max_drawdown:>8.2%} {perf.max_drawdown_date.date()!s:>12} "
        f"{perf.annual_turnover:>8.2f} {perf.avg_cash:>8.2%} {perf.n_rebalances:>8d}"
    )


def _report(prices, outputs, start, end) -> None:
    print(
        f"\n{pd_date(start)} ~ {pd_date(end)}，单边成本 {DEFAULT_COST_BPS:.0f} bp，"
        "持仓随价格漂移，只在再平衡日交易"
    )
    header = (
        f"{'strategy':<22} {'CAGR':>8} {'Vol':>8} {'Sharpe':>8} "
        f"{'MDD':>8} {'MDD date':>12} {'Turnover':>8} {'Cash':>8} {'Rebal':>8}"
    )
    print(header)
    for output in outputs:
        result = run_backtest(prices, output, cost_bps=DEFAULT_COST_BPS)
        perf = evaluate(result, start=start, end=end)
        print(_line(output.name, perf))


def pd_date(value) -> str:
    return pd.Timestamp(value).date().isoformat()


def main() -> None:
    verify_contract()
    root = os.path.dirname(os.path.abspath(__file__))
    prices = load_adj_close(os.path.join(root, "data"))
    print(
        f"对齐后 {len(prices)} 个交易日，"
        f"{prices.index[0].date()} ~ {prices.index[-1].date()}，列 = {list(prices.columns)}"
    )
    outputs = [
        buy_and_hold(prices, "SPY"),
        buy_and_hold(prices, "QQQ"),
        equal_weight(prices),
        time_series_momentum(prices, lookback=252, skip=0),
        inverse_volatility(prices, vol_window=63),
    ]
    _report(prices, outputs, prices.index[0], prices.index[-1])
    _report(prices, outputs, EVAL_START, EVAL_END)
    print("\n引擎约定检查通过：漂移后再平衡，成本从收盘净值扣除。")


if __name__ == "__main__":
    main()
