# -*- coding: utf-8 -*-
"""策略自检。绩效数字来自 engine，不在这里另写一套回测。

检查三件事：权重约束、决策日之外目标不变、截断到某个月末后
过去的权重不因未来价格而改变。然后用引擎看 2014–2025 的数量级。
"""

import os

import pandas as pd

from engine import DEFAULT_COST_BPS, evaluate, run_backtest
from prices import load_adj_close
from strategies import equal_weight, inverse_volatility, time_series_momentum

EVAL_START = "2014-01-01"


def assert_no_lookahead(builder, prices: pd.DataFrame, cut: pd.Timestamp) -> None:
    """在真实月末截断后，截断日及之前的目标权重应与全样本一致。"""
    full = builder(prices)
    part = builder(prices.loc[:cut])
    pd.testing.assert_frame_equal(
        part.weights,
        full.weights.loc[:cut],
        check_exact=False,
        atol=1e-12,
        rtol=1e-12,
    )
    pd.testing.assert_series_equal(
        part.rebalance.astype(bool),
        full.rebalance.loc[:cut].astype(bool),
        check_names=False,
    )


def check_output(prices: pd.DataFrame, output) -> None:
    if not output.weights.index.equals(prices.index):
        raise AssertionError(f"{output.name} 的日期索引与价格不一致。")
    if list(output.weights.columns) != list(prices.columns):
        raise AssertionError(f"{output.name} 的列与价格不一致。")
    values = output.weights.to_numpy(dtype=float)
    if (values < -1e-12).any():
        raise AssertionError(f"{output.name} 有负权重。")
    if (values.sum(axis=1) > 1 + 1e-8).any():
        raise AssertionError(f"{output.name} 权重和超过 1。")
    changed = output.weights.diff().abs().sum(axis=1).fillna(0.0) > 1e-10
    if bool((changed & ~output.rebalance).any()):
        raise AssertionError(f"{output.name} 在非再平衡日改变了目标。")


def main() -> None:
    root = os.path.dirname(os.path.abspath(__file__))
    prices = load_adj_close(os.path.join(root, "data"))
    print(
        f"对齐后 {len(prices)} 个交易日，"
        f"{prices.index[0].date()} ~ {prices.index[-1].date()}，列 = {list(prices.columns)}"
    )

    built = [
        equal_weight(prices),
        time_series_momentum(prices, lookback=252, skip=0),
        inverse_volatility(prices, vol_window=63),
    ]
    cut = prices.index[prices.index <= "2018-12-31"][-1]
    print(f"前视检查截断日: {cut.date()}")

    rows = []
    for output in built:
        check_output(prices, output)
        if output.name == "equal_weight_monthly":
            assert_no_lookahead(equal_weight, prices, cut)
        elif output.name == "tsmom_12m":
            assert_no_lookahead(lambda px: time_series_momentum(px, 252, 0), prices, cut)
        else:
            assert_no_lookahead(lambda px: inverse_volatility(px, 63), prices, cut)

        window = output.weights.loc[output.weights.index >= EVAL_START]
        result = run_backtest(prices, output, cost_bps=DEFAULT_COST_BPS)
        perf = evaluate(result, start=EVAL_START)
        rows.append((output, perf))
        print(f"\n{output.name}  {output.params}")
        print(window.mean().map(lambda x: f"{x:.3f}").to_string())

    print(f"\n引擎绩效（{EVAL_START} 起，净值重新归一，单边成本 {DEFAULT_COST_BPS:.0f} bp）")
    print(f"{'strategy':<24} {'CAGR':>8} {'Vol':>8} {'Sharpe':>8} {'MDD':>8} {'Turnover':>10} {'Cash':>8} {'Rebal':>6}")
    for output, perf in rows:
        print(
            f"{output.name:<24} "
            f"{perf.cagr:>8.2%} {perf.volatility:>8.2%} {perf.sharpe:>8.2f} "
            f"{perf.max_drawdown:>8.2%} {perf.annual_turnover:>10.2f} {perf.avg_cash:>8.2%} "
            f"{perf.n_rebalances:>6d}"
        )
    print("\n前视检查、权重约束、非决策日目标不变：通过。")


if __name__ == "__main__":
    main()
