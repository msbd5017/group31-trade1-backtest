# -*- coding: utf-8 -*-
"""三份互相独立的规则策略。每份都返回 StrategyOutput，不计算绩效。"""

from .common import StrategyOutput
from .equal_weight import equal_weight
from .inverse_volatility import inverse_volatility
from .time_series_momentum import time_series_momentum

__all__ = [
    "StrategyOutput",
    "equal_weight",
    "time_series_momentum",
    "inverse_volatility",
]
