# -*- coding: utf-8 -*-
"""12 个月时序动量，只做多。

Moskowitz, Ooi, Pedersen (2012) 的时序动量看资产自身过去一段时间的收益符号，
不和横截面上的其他资产比排名。原论文可做空；本项目只做多，所以：

    过去 lookback 个交易日收益 > 0  →  该资产权重 = 1/N
    否则                              →  该资产权重 = 0（现金）

每只资产的多空判断只用自己的价格。N 固定为列数，因此只有全部资产
动量都为正时才满仓；有资产动量为负时，空出来的权重留现金。
信号在月末收盘计算，持有到下一次月末。
"""

import pandas as pd

from .common import blank_weights, finalize, month_end_mask, validate_prices


def time_series_momentum(prices: pd.DataFrame, lookback: int = 252, skip: int = 0):
    """12 个月时序动量。lookback=252 约等于 12 个交易月，skip 默认 0。

    形成期收益是 P[t-skip] / P[t-skip-lookback] - 1。skip>0 时丢掉
    最近 skip 个交易日，用来避开短期反转；proposal 的基准设定是 skip=0。
    调用方应在评估起点之前提供至少 lookback+skip 个交易日，
    否则这段的权重为 0。
    """
    if lookback < 1:
        raise ValueError("lookback 必须是正整数。")
    if skip < 0:
        raise ValueError("skip 不能为负。")

    px = validate_prices(prices)
    n = px.shape[1]
    recent = px.shift(skip)
    past = px.shift(skip + lookback)
    momentum = recent / past - 1.0

    eligible = month_end_mask(px.index) & momentum.notna().all(axis=1)
    signal = momentum.loc[eligible] > 0
    decision = signal.astype(float) / n

    weights, rebalance = blank_weights(px)
    if len(decision) > 0:
        weights.loc[decision.index] = decision.to_numpy(dtype=float)
        rebalance.loc[decision.index] = True

    return finalize(
        "tsmom_12m",
        {
            "lookback": int(lookback),
            "skip": int(skip),
            "rebalance": "month_end",
            "long_only": True,
            "weight_if_positive": "1/n",
            "n_assets": n,
        },
        weights,
        rebalance,
    )
