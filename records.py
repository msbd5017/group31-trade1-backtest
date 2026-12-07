# -*- coding: utf-8 -*-
"""Build, reproduce, and hash deterministic backtest-run records."""

import hashlib
import json
import math
import platform
import re
from decimal import Decimal, ROUND_HALF_EVEN
from importlib.metadata import version
from pathlib import Path

import numpy as np
import pandas as pd

from engine import (
    DEFAULT_COST_BPS,
    DEFAULT_EXECUTION_LAG,
    TRADING_DAYS,
    buy_and_hold,
    evaluate,
    run_backtest,
)
from prices import DEFAULT_TICKERS, load_adj_close
from strategies import equal_weight, inverse_volatility, time_series_momentum

SCHEMA = "msbd5017.backtest_run.v3"
METRIC_DECIMALS = 6
CODE_FILES = (
    "anchor_sepolia.py",
    "download_data.py",
    "engine/__init__.py",
    "engine/backtest.py",
    "experiment_config.json",
    "prices.py",
    "records.py",
    "requirements.txt",
    "run_experiments.py",
    "strategies/__init__.py",
    "strategies/common.py",
    "strategies/equal_weight.py",
    "strategies/inverse_volatility.py",
    "strategies/time_series_momentum.py",
    "test_audit.py",
    "verify_run.py",
)


def validate_run_id(identifier: str) -> str:
    if not isinstance(identifier, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", identifier) is None:
        raise ValueError("run_id 必须是安全的文件名标识。")
    return identifier


def canonical_bytes(payload: dict) -> bytes:
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return text.encode("utf-8")


def sha256_hex(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def digest_of(payload: dict) -> str:
    return sha256_hex(canonical_bytes(payload))


def write_run(directory: Path, payload: dict) -> tuple[Path, str]:
    identifier = validate_run_id(payload["run_id"])
    directory.mkdir(parents=True, exist_ok=True)
    blob = canonical_bytes(payload)
    digest = sha256_hex(blob)
    path = directory / f"{identifier}.json"
    path.write_bytes(blob)
    path.with_suffix(".sha256").write_text(digest + "\n", encoding="utf-8", newline="\n")
    return path, digest


def load_run(path: Path) -> tuple[dict, bytes]:
    blob = path.read_bytes()
    return json.loads(blob.decode("utf-8")), blob


def daily_frame(result, start: str, end: str, include_targets: bool = False) -> pd.DataFrame:
    daily = result.net_returns.loc[start:end]
    if daily.empty:
        raise ValueError("导出窗口内没有交易日。")
    nav = (1.0 + daily).cumprod()
    path = np.concatenate(([1.0], nav.to_numpy(dtype=float)))
    drawdown = path / np.maximum.accumulate(path) - 1.0
    frame = pd.DataFrame(
        {
            "net_return": daily,
            "nav": nav,
            "drawdown": drawdown[1:],
            "turnover": result.turnover.loc[daily.index],
            "rebalance": result.rebalance.loc[daily.index].astype(int),
            "risk_event": result.risk_events.loc[daily.index],
            "cash": 1.0 - result.holdings.loc[daily.index].sum(axis=1),
        },
        index=daily.index,
    )
    frame = frame.join(result.holdings.loc[daily.index].add_prefix("weight_"))
    if include_targets:
        frame = frame.rename(columns={"rebalance": "scheduled_rebalance"})
        frame = frame.join(result.targets.loc[daily.index].add_prefix("scheduled_target_"))
    frame.index.name = "Date"
    return frame


def _csv_bytes(frame: pd.DataFrame) -> bytes:
    return frame.to_csv(
        float_format="%.10f", date_format="%Y-%m-%d", lineterminator="\n"
    ).encode("utf-8")


def make_run(
    prices,
    output,
    data_dir: Path,
    project_root: Path,
    tickers: list[str],
    windows: dict,
    primary_window: str = "full",
    run_id: str | None = None,
    cost_bps: float = DEFAULT_COST_BPS,
    execution_lag: int = DEFAULT_EXECUTION_LAG,
    trading_days: int = TRADING_DAYS,
    stop_loss: dict | None = None,
) -> tuple[dict, dict[str, bytes]]:
    identifier = validate_run_id(run_id or output.name)
    result = run_backtest(
        prices,
        output,
        cost_bps=cost_bps,
        execution_lag=execution_lag,
        trading_days=trading_days,
        stop_loss=stop_loss,
    )
    if primary_window not in windows:
        raise ValueError(f"未知主评估窗口：{primary_window}")
    evaluation_windows = {}
    metrics = {}
    for name, window in windows.items():
        perf = evaluate(result, start=window["start"], end=window["end"])
        evaluation_windows[name] = {
            "start": str(window["start"]),
            "end": str(window["end"]),
            "role": str(window["role"]),
            "first_session": perf.start.date().isoformat(),
            "last_session": perf.end.date().isoformat(),
        }
        metrics[name] = _performance_dict(perf)
    primary = windows[primary_window]
    frames = [
        (f"results/daily/{identifier}.csv", "primary_window", daily_frame(result, primary["start"], primary["end"])),
        (f"results/logs/{identifier}.csv", "full_price_panel", daily_frame(
            result, prices.index[0].date().isoformat(), prices.index[-1].date().isoformat(), include_targets=True
        )),
    ]
    artifacts = []
    artifact_bytes = {}
    for relative_path, scope, frame in frames:
        blob = _csv_bytes(frame)
        artifact_bytes[relative_path] = blob
        artifacts.append({
            "path": relative_path,
            "scope": scope,
            "sha256": sha256_hex(blob),
            "rows": len(frame),
            "columns": ["Date", *frame.columns.tolist()],
            "start": frame.index[0].date().isoformat(),
            "end": frame.index[-1].date().isoformat(),
            "format": "csv; utf-8; LF; YYYY-MM-DD; floats 10 d.p.; NAV rebased before first row",
        })
    payload = {
        "schema": SCHEMA,
        "canonical": "sha256(utf-8 json; sort_keys; separators comma-colon; metrics 6 d.p. strings)",
        "run_id": identifier,
        "strategy": output.name,
        "params": _json_safe(output.params),
        "cost_bps": _metric(cost_bps, decimals=4),
        "execution_lag": int(execution_lag),
        "stop_loss": _json_safe(stop_loss),
        "execution": {
            "signal": "close_t",
            "trade": "close_t_plus_execution_lag",
            "new_position_return_start": "next_session_after_trade",
            "cash_daily_return": "0.000000",
            "stop_loss": "post_cost_close_drawdown; liquidate_next_close; fixed_cash_cooldown; reenter_next_close; reset_peak_on_reentry",
        },
        "trading_days": int(trading_days),
        "evaluation": {
            "primary_window": primary_window,
            "windows": evaluation_windows,
        },
        "panel": {
            "columns": [str(column) for column in prices.columns],
            "rows": int(len(prices)),
            "start": prices.index[0].date().isoformat(),
            "end": prices.index[-1].date().isoformat(),
        },
        "data": {
            "tickers": list(tickers),
            "files": [f"{ticker}.csv" for ticker in tickers],
            "sha256": _fingerprint(data_dir, [f"{ticker}.csv" for ticker in tickers]),
            "hash_input": "raw file bytes, labeled by filename, in ticker order",
        },
        "code": {
            "files": list(CODE_FILES),
            "sha256": _fingerprint(project_root, CODE_FILES),
            "hash_input": "raw file bytes, labeled by relative path with forward slashes",
        },
        "environment": {
            "python": platform.python_version(),
            "numpy": version("numpy"),
            "pandas": version("pandas"),
        },
        "metrics": metrics,
        "artifacts": artifacts,
    }
    return payload, artifact_bytes


def reproduce_run(
    payload: dict, data_dir: Path, project_root: Path, with_artifacts: bool = False
) -> dict | tuple[dict, dict[str, bytes]]:
    if payload.get("schema") != SCHEMA:
        raise ValueError(f"不支持的记录格式：{payload.get('schema')}")
    tickers = list(payload["data"]["tickers"])
    prices = load_adj_close(str(data_dir), tickers)
    output = build_strategy(payload["strategy"], prices, payload["params"])
    windows = {
        name: {
            "start": window["start"],
            "end": window["end"],
            "role": window["role"],
        }
        for name, window in payload["evaluation"]["windows"].items()
    }
    stop_loss = payload["stop_loss"]
    if stop_loss is not None:
        stop_loss = {
            "threshold": float(stop_loss["threshold"]),
            "cooldown_sessions": int(stop_loss["cooldown_sessions"]),
        }
    rebuilt, artifacts = make_run(
        prices=prices,
        output=output,
        data_dir=data_dir,
        project_root=project_root,
        tickers=tickers,
        windows=windows,
        primary_window=payload["evaluation"]["primary_window"],
        run_id=payload["run_id"],
        cost_bps=float(payload["cost_bps"]),
        execution_lag=int(payload["execution_lag"]),
        trading_days=int(payload["trading_days"]),
        stop_loss=stop_loss,
    )
    if with_artifacts:
        return rebuilt, artifacts
    return rebuilt


def build_strategy(name: str, prices, params: dict):
    if name == "buy_and_hold_SPY":
        return buy_and_hold(prices, str(params["asset"]))
    if name == "equal_weight_monthly":
        return equal_weight(prices)
    if name == "tsmom_12m":
        return time_series_momentum(prices, lookback=int(params["lookback"]), skip=int(params["skip"]))
    if name == "inverse_volatility":
        return inverse_volatility(prices, vol_window=int(params["vol_window"]))
    raise ValueError(f"没有名为 {name} 的策略。")


def compare_runs(left: dict, right: dict) -> list[str]:
    if canonical_bytes(left) == canonical_bytes(right):
        return []
    return _diff(left, right, "")


def _performance_dict(perf) -> dict:
    return {
        "total_return": _metric(perf.total_return),
        "cagr": _metric(perf.cagr),
        "volatility": _metric(perf.volatility),
        "sharpe": _metric(perf.sharpe),
        "max_drawdown": _metric(perf.max_drawdown),
        "max_drawdown_date": perf.max_drawdown_date.date().isoformat(),
        "annual_turnover": _metric(perf.annual_turnover),
        "avg_cash": _metric(perf.avg_cash),
        "n_days": int(perf.n_days),
        "n_rebalances": int(perf.n_rebalances),
        "n_stop_losses": int(perf.n_stop_losses),
        "n_reentries": int(perf.n_reentries),
        "calmar": _metric(perf.calmar),
    }


def _fingerprint(root: Path, relative_names: list[str] | tuple[str, ...]) -> str:
    digest = hashlib.sha256()
    for name in relative_names:
        path = root / name
        blob = path.read_bytes()
        label = name.replace("\\", "/")
        digest.update(label.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(blob).to_bytes(8, "big"))
        digest.update(blob)
    return digest.hexdigest()


def _metric(value: float, decimals: int = METRIC_DECIMALS) -> str:
    number = float(value)
    if not math.isfinite(number):
        return "nan"
    quantum = Decimal("1").scaleb(-decimals)
    rounded = Decimal.from_float(number).quantize(quantum, rounding=ROUND_HALF_EVEN)
    return f"{rounded:.{decimals}f}"


def _json_safe(value):
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return _metric(value)
    if isinstance(value, str):
        return value
    raise TypeError(f"参数无法写入记录：{type(value).__name__}")


def _diff(left, right, prefix: str) -> list[str]:
    if isinstance(left, dict) and isinstance(right, dict):
        lines = []
        for key in sorted(set(left) | set(right)):
            child = f"{prefix}.{key}" if prefix else str(key)
            if key not in left:
                lines.append(f"{child}: 只出现在已保存记录中")
            elif key not in right:
                lines.append(f"{child}: 只出现在重算结果中")
            else:
                lines.extend(_diff(left[key], right[key], child))
        return lines
    if left != right:
        return [f"{prefix}: 保存值 {right!r}，重算值 {left!r}"]
    return []
