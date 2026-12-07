# -*- coding: utf-8 -*-
"""回测引擎。策略只提供 StrategyOutput，绩效在这里计算。"""

from .backtest import (
    DEFAULT_COST_BPS,
    DEFAULT_EXECUTION_LAG,
    TRADING_DAYS,
    BacktestResult,
    Performance,
    buy_and_hold,
    evaluate,
    run_backtest,
    verify_contract,
    window_nav,
)

__all__ = [
    "DEFAULT_COST_BPS",
    "DEFAULT_EXECUTION_LAG",
    "TRADING_DAYS",
    "BacktestResult",
    "Performance",
    "buy_and_hold",
    "evaluate",
    "run_backtest",
    "verify_contract",
    "window_nav",
]
