# -*- coding: utf-8 -*-
"""波动率倒数加权。

每只资产的权重正比于其过去一段时间日收益标准差的倒数：

    w_i = (1 / σ_i) / Σ_j (1 / σ_j)

波动越低，权重越高。权重非负且合计为 1，没有现金仓，也不使用
1/σ²（那是不相关资产上的风险平价）。σ 的年化系数在归一化时会约掉，
因此这里用日收益的样本标准差即可。
信号在月末收盘计算，持有到下一次月末。
"""

import pandas as pd

from .common import blank_weights, finalize, month_end_mask, validate_prices


def inverse_volatility(prices: pd.DataFrame, vol_window: int = 63):
    """波动率倒数加权。vol_window=63 约等于 3 个月交易日。

    六只资产的波动率都可计算之后，才在月末给出第一组权重。
    在此之前权重为 0。调用方应在评估起点之前留下 vol_window 个交易日。
    """
    if vol_window < 2:
        raise ValueError("vol_window 至少为 2。")

    px = validate_prices(prices)
    n = px.shape[1]
    vol = px.pct_change().rolling(vol_window, min_periods=vol_window).std(ddof=1)
    eligible = month_end_mask(px.index) & vol.notna().all(axis=1) & (vol > 0).all(axis=1)

    weights, rebalance = blank_weights(px)
    if bool(eligible.any()):
        inv = 1.0 / vol.loc[eligible]
        decision = inv.div(inv.sum(axis=1), axis=0)
        weights.loc[decision.index] = decision.to_numpy(dtype=float)
        rebalance.loc[decision.index] = True

    return finalize(
        "inverse_volatility",
        {
            "vol_window": int(vol_window),
            "vol": "std of daily simple returns, ddof=1",
            "rebalance": "month_end",
            "weight": "normalized 1/sigma",
            "n_assets": n,
        },
        weights,
        rebalance,
    )
