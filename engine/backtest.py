# -*- coding: utf-8 -*-
"""漂移感知的组合回测引擎。

策略给出每个交易日收盘的目标权重和交易信号，引擎按 execution_lag 延迟执行。
引擎做四件事：

1. 用昨日收盘后的持仓赚取今日收益。t 日的权重只使用截至 t 日的价格，
   正式实验在下一交易日收盘执行，新仓位从再下一交易日开始赚取收益。
2. 持仓在两个再平衡日之间随价格漂移。漂移不计入换手。
3. 只在 rebalance 为 True 的日期，把漂移后的权重交易到当日目标。
   等权目标经常是常数 1/N，月末仍要交易，不能只在权重数值变化时才交易。
4. 单边成本按换手从当日收盘净值里扣除。换手 = Σ|目标权重 - 漂移权重|，
   现金进出只计资产那一腿。

现金权重 = 1 - 资产权重之和，现金日收益按 0。不允许权重为负或一行合计超过 1。
成本是乘法：收盘净值乘以 (1 - 换手 × 单边费率)。这和 project2 里
「把换手成本从日收益里减掉、且不处理漂移」不是同一个引擎。
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd

from strategies.common import StrategyOutput, blank_weights, finalize, validate_prices

DEFAULT_COST_BPS = 5.0
DEFAULT_EXECUTION_LAG = 1
TRADING_DAYS = 252


@dataclass
class BacktestResult:
    """一整段价格上的回测路径。净值从 1 起步，已扣成本。"""

    name: str
    params: dict
    cost_bps: float
    execution_lag: int
    trading_days: int
    stop_loss: dict | None
    nav: pd.Series
    net_returns: pd.Series
    holdings: pd.DataFrame
    targets: pd.DataFrame
    turnover: pd.Series
    rebalance: pd.Series
    risk_events: pd.Series


@dataclass
class Performance:
    """一个评估窗口上的绩效。窗口开始前的净值重新定为 1。"""

    start: pd.Timestamp
    end: pd.Timestamp
    n_days: int
    total_return: float
    cagr: float
    volatility: float
    sharpe: float
    max_drawdown: float
    max_drawdown_date: pd.Timestamp
    annual_turnover: float
    avg_cash: float
    n_rebalances: int
    n_stop_losses: int
    n_reentries: int
    calmar: float

    def to_dict(self) -> dict:
        return {
            "start": self.start.date().isoformat(),
            "end": self.end.date().isoformat(),
            "n_days": self.n_days,
            "total_return": self.total_return,
            "cagr": self.cagr,
            "volatility": self.volatility,
            "sharpe": self.sharpe,
            "max_drawdown": self.max_drawdown,
            "max_drawdown_date": self.max_drawdown_date.date().isoformat(),
            "annual_turnover": self.annual_turnover,
            "avg_cash": self.avg_cash,
            "n_rebalances": self.n_rebalances,
            "n_stop_losses": self.n_stop_losses,
            "n_reentries": self.n_reentries,
            "calmar": self.calmar,
        }


def buy_and_hold(prices: pd.DataFrame, asset: str) -> StrategyOutput:
    """第一天收盘买入并一直持有。只在建仓日交易一次。"""
    px = validate_prices(prices)
    if asset not in px.columns:
        raise ValueError(f"价格里没有 {asset}。")
    weights, rebalance = blank_weights(px)
    weights.iloc[0, weights.columns.get_loc(asset)] = 1.0
    rebalance.iloc[0] = True
    return finalize(
        f"buy_and_hold_{asset}",
        {"asset": asset, "rebalance": "inception"},
        weights,
        rebalance,
    )


def run_backtest(
    prices: pd.DataFrame,
    output: StrategyOutput,
    cost_bps: float = DEFAULT_COST_BPS,
    execution_lag: int = DEFAULT_EXECUTION_LAG,
    trading_days: int = TRADING_DAYS,
    stop_loss: dict | None = None,
) -> BacktestResult:
    """沿价格路径模拟持仓、漂移、延迟执行、止损和成本。"""
    if cost_bps < 0:
        raise ValueError("cost_bps 不能为负。")
    if execution_lag < 0:
        raise ValueError("execution_lag 不能为负。")
    if trading_days < 1:
        raise ValueError("trading_days 必须是正整数。")
    stop_threshold, cooldown_sessions = _stop_loss_settings(stop_loss, execution_lag)

    px = validate_prices(prices)
    signal_targets, signal_flags = _aligned_targets(px, output)
    targets, flags = _execution_schedule(signal_targets, signal_flags, execution_lag)
    asset_returns = px.pct_change().to_numpy(dtype=float)
    target_values = targets.to_numpy(dtype=float)
    signal_values = signal_targets.to_numpy(dtype=float)

    n_days, n_assets = asset_returns.shape
    held = np.zeros(n_assets, dtype=float)
    nav = np.empty(n_days, dtype=float)
    book = np.empty((n_days, n_assets), dtype=float)
    turnover = np.zeros(n_days, dtype=float)
    risk_events = np.full(n_days, "", dtype=object)
    forced_liquidation = np.zeros(n_days, dtype=bool)
    forced_reentry = np.zeros(n_days, dtype=bool)
    reentry_targets = np.zeros((n_days, n_assets), dtype=float)
    level = 1.0
    peak = 1.0
    cost_rate = cost_bps / 1e4
    cash_mode = False
    cooldown_remaining = 0

    for i in range(n_days):
        if i == 0:
            gross_factor = 1.0
            drifted = held.copy()
        else:
            day_ret = asset_returns[i]
            if not np.isfinite(day_ret).all():
                raise ValueError(f"{px.index[i].date()} 的收益率不是有限值。")
            gross = float(held @ day_ret)
            gross_factor = 1.0 + gross
            growth = held * (1.0 + day_ret)
            drifted = growth / gross_factor if gross_factor > 0.0 else np.zeros(n_assets)
        traded = 0.0
        liquidated = False
        reentered = False
        if cash_mode:
            if forced_reentry[i]:
                target = reentry_targets[i]
                traded = float(np.abs(target - drifted).sum())
                held = target.copy()
                reentered = True
            else:
                traded = float(np.abs(drifted).sum())
                held = np.zeros(n_assets, dtype=float)
        elif forced_liquidation[i]:
            traded = float(np.abs(drifted).sum())
            held = np.zeros(n_assets, dtype=float)
            liquidated = True
        elif flags[i]:
            target = target_values[i]
            traded = float(np.abs(target - drifted).sum())
            held = target.copy()
        else:
            held = drifted
        cost_factor = 1.0 - traded * cost_rate
        if cost_factor <= 0.0:
            raise ValueError(f"{px.index[i].date()} 的交易成本吃掉了全部净值。")
        level *= gross_factor * cost_factor
        nav[i] = level
        book[i] = held
        turnover[i] = traded

        if liquidated:
            cash_mode = True
            cooldown_remaining = cooldown_sessions
            risk_events[i] = "stop_liquidation"
        elif reentered:
            cash_mode = False
            peak = level
            risk_events[i] = "stop_reentry"
        elif cash_mode:
            cooldown_remaining -= 1
            if cooldown_remaining < 0:
                raise RuntimeError("止损冷静期计数错误。")
            if cooldown_remaining == 0 and i + 1 < n_days:
                forced_reentry[i + 1] = True
                reentry_targets[i + 1] = signal_values[i]
        else:
            peak = max(peak, level)
            if (
                stop_threshold is not None
                and level / peak - 1.0 <= -stop_threshold
                and i + 1 < n_days
            ):
                forced_liquidation[i + 1] = True

    net = np.empty(n_days, dtype=float)
    net[0] = nav[0] / 1.0 - 1.0
    if n_days > 1:
        previous = nav[:-1]
        if np.any(previous == 0.0):
            raise ValueError("净值在某个交易日变成 0，无法计算下一日收益。")
        net[1:] = nav[1:] / previous - 1.0

    index = px.index
    return BacktestResult(
        name=output.name,
        params=dict(output.params),
        cost_bps=float(cost_bps),
        execution_lag=int(execution_lag),
        trading_days=int(trading_days),
        stop_loss=dict(stop_loss) if stop_loss is not None else None,
        nav=pd.Series(nav, index=index, name="nav"),
        net_returns=pd.Series(net, index=index, name="net_return"),
        holdings=pd.DataFrame(book, index=index, columns=px.columns),
        targets=targets,
        turnover=pd.Series(turnover, index=index, name="turnover"),
        rebalance=pd.Series(flags, index=index, name="rebalance"),
        risk_events=pd.Series(risk_events, index=index, name="risk_event"),
    )


def evaluate(result: BacktestResult, start=None, end=None) -> Performance:
    """把净值在评估窗口起点重新定为 1，再计算收益、风险和换手。

    起点之前的持仓仍然保留。这样 2014 年第一天赚到的是 2013 年末
    已经建立的仓位，而不是从空仓重新建仓。
    """
    daily = _slice(result.net_returns, start, end)
    if daily.empty:
        raise ValueError("评估窗口内没有交易日。")
    traded = _slice(result.turnover, start, end)
    flags = _slice(result.rebalance, start, end)
    events = _slice(result.risk_events, start, end)
    holdings = result.holdings.loc[daily.index]

    growth = (1.0 + daily).cumprod()
    path = np.concatenate(([1.0], growth.to_numpy(dtype=float)))
    drawdown = path / np.maximum.accumulate(path) - 1.0
    trough = int(np.argmin(drawdown))
    drawdown_date = daily.index[0] if trough == 0 else daily.index[trough - 1]

    values = daily.to_numpy(dtype=float)
    total = float(path[-1] - 1.0)
    years = len(daily) / result.trading_days
    if years <= 0 or total <= -1.0:
        cagr = float("nan")
    else:
        cagr = float((1.0 + total) ** (1.0 / years) - 1.0)
    deviation = float(values.std(ddof=1)) if len(values) > 1 else float("nan")
    volatility = float(deviation * np.sqrt(result.trading_days))
    sharpe = (
        float(values.mean() / deviation * np.sqrt(result.trading_days))
        if deviation > 0.0
        else float("nan")
    )
    max_drawdown = float(drawdown[trough])
    calmar = float(cagr / abs(max_drawdown)) if max_drawdown < 0.0 else float("nan")
    cash = 1.0 - holdings.sum(axis=1)
    return Performance(
        start=pd.Timestamp(daily.index[0]),
        end=pd.Timestamp(daily.index[-1]),
        n_days=int(len(daily)),
        total_return=total,
        cagr=cagr,
        volatility=volatility,
        sharpe=sharpe,
        max_drawdown=max_drawdown,
        max_drawdown_date=pd.Timestamp(drawdown_date),
        annual_turnover=float(traded.sum() / years),
        avg_cash=float(cash.clip(lower=0.0).mean()),
        n_rebalances=int(flags.sum()),
        n_stop_losses=int((events == "stop_liquidation").sum()),
        n_reentries=int((events == "stop_reentry").sum()),
        calmar=calmar,
    )


def window_nav(result: BacktestResult, start=None, end=None) -> pd.Series:
    """评估窗口内的净值。窗口开始前一个收盘价对应的净值定为 1。"""
    daily = _slice(result.net_returns, start, end)
    if daily.empty:
        raise ValueError("评估窗口内没有交易日。")
    nav = (1.0 + daily).cumprod()
    nav.name = result.name
    return nav


def verify_contract() -> None:
    """用手算的三天路径核对漂移、成本和「目标不变也要再平衡」。"""
    index = pd.to_datetime(["2020-01-02", "2020-01-03", "2020-01-06"])
    prices = pd.DataFrame({"A": [100.0, 110.0, 110.0], "B": [100.0, 100.0, 90.0]}, index=index)
    weights = pd.DataFrame(0.5, index=index, columns=["A", "B"])
    rebalance = pd.Series([True, False, True], index=index)
    output = StrategyOutput(name="toy", params={}, weights=weights, rebalance=rebalance)
    result = run_backtest(prices, output, cost_bps=5.0, execution_lag=0)

    if abs(result.nav.iloc[0] - 0.9995) > 1e-12:
        raise AssertionError("建仓日的 5 bp 成本没有从净值扣除。")
    if abs(result.nav.iloc[1] - 1.049475) > 1e-12:
        raise AssertionError("第二天的净值没有按昨日持仓吃到当日收益。")
    if abs(result.turnover.iloc[2] - 0.1) > 1e-12:
        raise AssertionError("目标权重没变时，引擎没有把漂移仓位交易回去。")
    if abs(result.nav.iloc[2] - 0.999450025) > 1e-12:
        raise AssertionError("再平衡成本没有乘在当日收盘净值上。")
    if abs(result.turnover.iloc[1]) > 1e-12:
        raise AssertionError("非再平衡日产生了换手。")

    lag_index = pd.to_datetime(["2020-01-02", "2020-01-03", "2020-01-06"])
    lag_prices = pd.DataFrame({"A": [100.0, 110.0, 121.0]}, index=lag_index)
    lag_weights = pd.DataFrame({"A": [1.0, 1.0, 1.0]}, index=lag_index)
    lag_flags = pd.Series([True, False, False], index=lag_index)
    lagged = run_backtest(
        lag_prices,
        StrategyOutput("lagged", {}, lag_weights, lag_flags),
        cost_bps=5.0,
        execution_lag=1,
    )
    if lagged.holdings.iloc[0, 0] != 0.0 or lagged.holdings.iloc[1, 0] != 1.0:
        raise AssertionError("延迟一日执行没有按预期建仓。")
    if abs(lagged.nav.iloc[0] - 1.0) > 1e-12 or abs(lagged.nav.iloc[1] - 0.9995) > 1e-12:
        raise AssertionError("信号日错误地获得了收益或扣除了尚未发生的交易成本。")
    if abs(lagged.nav.iloc[2] - 1.09945) > 1e-12:
        raise AssertionError("延迟建仓后的下一日收益不正确。")

    stop_index = pd.bdate_range("2020-01-02", periods=8)
    stop_prices = pd.DataFrame(
        {"A": [100.0, 100.0, 100.0, 89.0, 89.0, 89.0, 89.0, 89.0]},
        index=stop_index,
    )
    stop_weights = pd.DataFrame(1.0, index=stop_index, columns=["A"])
    stop_flags = pd.Series([True, False, False, False, False, False, False, False], index=stop_index)
    stopped = run_backtest(
        stop_prices,
        StrategyOutput("stopped", {}, stop_weights, stop_flags),
        cost_bps=5.0,
        execution_lag=1,
        stop_loss={"threshold": 0.10, "cooldown_sessions": 2},
    )
    if stopped.risk_events.iloc[4] != "stop_liquidation":
        raise AssertionError("回撤触发后没有在下一交易日清仓。")
    if stopped.holdings.iloc[4:7].to_numpy().any():
        raise AssertionError("止损冷静期内持仓不是全现金。")
    if stopped.risk_events.iloc[7] != "stop_reentry" or stopped.holdings.iloc[7, 0] != 1.0:
        raise AssertionError("冷静期后的再入场日期或权重不正确。")
    if abs(stopped.nav.iloc[4] - 0.8891102225) > 1e-12:
        raise AssertionError("止损清仓成本或净值不正确。")

    cash_weights = pd.DataFrame(0.0, index=index, columns=["A", "B"])
    cash_flag = pd.Series([True, False, False], index=index)
    cash = run_backtest(
        prices,
        StrategyOutput("cash", {}, cash_weights, cash_flag),
        cost_bps=5.0,
        execution_lag=0,
    )
    if abs(cash.nav.iloc[-1] - 1.0) > 1e-12 or abs(cash.turnover.sum()) > 1e-12:
        raise AssertionError("全现金组合的净值或换手不为 0。")

    bad = weights.copy()
    bad.iloc[2] = [0.8, 0.8]
    try:
        run_backtest(
            prices,
            StrategyOutput("bad", {}, bad, rebalance),
            cost_bps=0.0,
            execution_lag=0,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("权重之和超过 1 时引擎应当拒绝。")

    # 上面的三天不够跨月。换一段跨月价格，确认等权在目标仍为 1/2 时会交易。
    month_index = pd.bdate_range("2020-01-01", periods=45)
    month_prices = pd.DataFrame(
        {
            "A": 100.0 * (1.01 ** np.arange(len(month_index))),
            "B": 100.0 * (0.99 ** np.arange(len(month_index))),
        },
        index=month_index,
    )
    from strategies import equal_weight

    booked = run_backtest(month_prices, equal_weight(month_prices), cost_bps=5.0, execution_lag=0)
    later = booked.rebalance.copy()
    later.iloc[0] = False
    if not bool((booked.turnover.loc[later] > 1e-8).any()):
        raise AssertionError("等权月末再平衡没有产生换手。")


def _aligned_targets(prices: pd.DataFrame, output: StrategyOutput) -> tuple[pd.DataFrame, np.ndarray]:
    if not isinstance(output, StrategyOutput):
        raise TypeError("output 必须是 StrategyOutput。")
    if not output.weights.index.equals(prices.index):
        raise ValueError("价格与权重的日期不一致。")
    if list(output.weights.columns) != list(prices.columns):
        raise ValueError("价格与权重的列不一致。")
    if not output.rebalance.index.equals(prices.index):
        raise ValueError("再平衡标记的日期与价格不一致。")
    if output.rebalance.isna().any():
        raise ValueError(f"{output.name} 的再平衡标记有缺失。")

    targets = output.weights.astype(float).copy()
    values = targets.to_numpy(dtype=float)
    if not np.isfinite(values).all():
        raise ValueError(f"{output.name} 的权重不是有限值。")
    if (values < -1e-10).any():
        raise ValueError(f"{output.name} 出现了负权重。")
    if (values.sum(axis=1) > 1.0 + 1e-8).any():
        raise ValueError(f"{output.name} 的权重之和超过 1。")

    flags = output.rebalance.astype(bool).to_numpy(dtype=bool)
    changed = targets.diff().abs().sum(axis=1).fillna(0.0) > 1e-10
    if bool((changed.to_numpy(dtype=bool) & ~flags).any()):
        raise ValueError(f"{output.name} 在非再平衡日改变了目标权重。")
    return targets, flags


def _stop_loss_settings(stop_loss: dict | None, execution_lag: int) -> tuple[float | None, int | None]:
    if stop_loss is None:
        return None, None
    if execution_lag != 1:
        raise ValueError("止损覆盖层要求 execution_lag=1，避免同收盘触发并成交。")
    threshold = float(stop_loss["threshold"])
    cooldown = int(stop_loss["cooldown_sessions"])
    if not 0.0 < threshold < 1.0:
        raise ValueError("止损阈值必须在 0 和 1 之间。")
    if cooldown < 1:
        raise ValueError("止损冷静期至少为一个交易日。")
    return threshold, cooldown


def _execution_schedule(
    targets: pd.DataFrame,
    signal_flags: np.ndarray,
    lag: int,
) -> tuple[pd.DataFrame, np.ndarray]:
    scheduled = targets.shift(lag).fillna(0.0)
    flags = np.zeros(len(targets), dtype=bool)
    if lag == 0:
        flags[:] = signal_flags
    elif lag < len(targets):
        flags[lag:] = signal_flags[:-lag]
    return scheduled, flags


def _slice(series: pd.Series, start, end) -> pd.Series:
    left = series.index[0] if start is None else pd.Timestamp(start)
    right = series.index[-1] if end is None else pd.Timestamp(end)
    if left > right:
        raise ValueError("评估窗口的起点晚于终点。")
    return series.loc[(series.index >= left) & (series.index <= right)]
