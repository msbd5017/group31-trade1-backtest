# -*- coding: utf-8 -*-
"""策略与回测引擎之间的约定。

策略只做一件事：在每个交易日收盘，根据截至当日的价格，给出目标权重。
回测引擎负责持仓漂移、换手、交易成本和绩效，不要写进策略函数。

权重矩阵
- 索引与价格相同，列与价格相同，顺序保持不变。
- 数值是该日收盘时确定的目标权重，范围 [0, 1]，一行合计不超过 1。
- 一行中未分配的部分是现金，现金收益按 0 处理。
- 在两次决策之间，目标权重保持不变（前向填充）。持仓随收益漂移
  是引擎的事，策略不把漂移写进权重。

再平衡标记
- rebalance 为 True 的日期，表示当日收盘形成交易信号。
- 引擎按 execution_lag 延迟执行，不使用信号之后的持仓赚取执行前收益。
- 等权策略的目标经常不变，但每月仍要再平衡，用来把漂移后的持仓
  拉回 1/N。引擎必须使用这列标记，不能只在权重数值变化时才交易。
- 标记为 False 时不形成交易信号。

时点
- t 日的权重和标记只使用 prices.loc[:t]。
- 月末再平衡日取价格索引里每个自然月的最后一个交易日。这用的是
  交易日历，不用未来价格。
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass
class StrategyOutput:
    """一个策略在整段价格上的目标权重。"""

    name: str
    params: dict
    weights: pd.DataFrame
    rebalance: pd.Series


def validate_prices(prices: pd.DataFrame) -> pd.DataFrame:
    """要求调用方先把面板对齐：正的复权收盘价、无缺失、日期不重复。"""
    if not isinstance(prices, pd.DataFrame) or prices.empty:
        raise ValueError("prices 必须是非空的 DataFrame。")
    px = prices.copy()
    px.index = pd.DatetimeIndex(px.index)
    if px.index.has_duplicates:
        raise ValueError("prices 的日期有重复，请先对齐。")
    if not px.index.is_monotonic_increasing:
        px = px.sort_index()
    if not np.isfinite(px.to_numpy(dtype=float)).all() or (px.to_numpy(dtype=float) <= 0).any():
        raise ValueError("prices 必须是正的有限复权价，且不能有缺失。请先按共同交易日对齐。")
    px.columns = [str(c) for c in px.columns]
    return px


def month_end_mask(index: pd.DatetimeIndex) -> pd.Series:
    """每个自然月最后一个已出现的交易日为 True。"""
    idx = pd.DatetimeIndex(index)
    months = idx.to_period("M")
    is_end = np.empty(len(idx), dtype=bool)
    if len(idx) == 0:
        return pd.Series(is_end, index=index)
    is_end[-1] = True
    if len(idx) > 1:
        is_end[:-1] = months[:-1].to_numpy() != months[1:].to_numpy()
    return pd.Series(is_end, index=idx)


def blank_weights(prices: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    """决策日写入权重，其余为 NaN，之后再前向填充。"""
    weights = pd.DataFrame(np.nan, index=prices.index, columns=prices.columns, dtype=float)
    rebalance = pd.Series(False, index=prices.index)
    return weights, rebalance


def finalize(name: str, params: dict, weights: pd.DataFrame, rebalance: pd.Series) -> StrategyOutput:
    """前向填充目标权重，并检查只做多、不满杠杆、非决策日目标不变。"""
    filled = weights.ffill().fillna(0.0)
    flag = rebalance.astype(bool).reindex(filled.index).fillna(False)
    values = filled.to_numpy(dtype=float)
    if (values < -1e-10).any():
        raise ValueError(f"{name} 出现了负权重。")
    row_sum = values.sum(axis=1)
    if (row_sum > 1 + 1e-8).any():
        raise ValueError(f"{name} 的权重之和超过 1。")
    changed = filled.diff().abs().sum(axis=1).fillna(0.0) > 1e-10
    if bool((changed & ~flag).any()):
        raise ValueError(f"{name} 在非再平衡日改变了目标权重。")
    return StrategyOutput(name=name, params=dict(params), weights=filled, rebalance=flag)
