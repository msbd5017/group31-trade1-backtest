# -*- coding: utf-8 -*-
"""等权 + 月度再平衡（1/N）。

DeMiguel, Garlappi, Uppal (2009) 用 1/N 作为分散化的参照组合：
N 个资产各占 1/N，每个月末交易回这个目标。资产之间不再做择时。
"""

import pandas as pd

from .common import blank_weights, finalize, month_end_mask, validate_prices


def equal_weight(prices: pd.DataFrame):
    """从样本第一天建仓为 1/N，之后每个月末再平衡到 1/N。

    两次月末之间目标权重数值不变。引擎仍要在 rebalance 为 True 的
    日期把漂移后的持仓交易回 1/N。
    """
    px = validate_prices(prices)
    weights, rebalance = blank_weights(px)
    decision = month_end_mask(px.index)
    decision.iloc[0] = True
    n = px.shape[1]
    weights.loc[decision] = 1.0 / n
    rebalance.loc[decision] = True
    return finalize(
        "equal_weight_monthly",
        {"rebalance": "month_end", "weight": "1/N", "n_assets": n},
        weights,
        rebalance,
    )
