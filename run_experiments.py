# -*- coding: utf-8 -*-
"""Run the frozen experiment plan and save reproducible records and series."""

import json
from pathlib import Path

import pandas as pd

from prices import DEFAULT_TICKERS, load_adj_close
from records import build_strategy, make_run, write_run


def load_plan(root: Path) -> dict:
    return json.loads((root / "experiment_config.json").read_text(encoding="utf-8"))


def make_run_id(strategy: str, cost_bps: float, execution_lag: int, stop_loss: dict | None) -> str:
    cost = f"{cost_bps:.4f}".replace(".", "p")
    identifier = f"{strategy}__lag{execution_lag}__cost{cost}"
    if stop_loss is not None:
        threshold = f"{float(stop_loss['threshold']) * 100:.1f}".replace(".", "p")
        identifier += f"__stop{threshold}_cd{int(stop_loss['cooldown_sessions'])}"
    return identifier


def summary_rows(payload: dict) -> list[dict]:
    rows = []
    stop_loss = payload["stop_loss"]
    for window, metrics in payload["metrics"].items():
        row = {
            "run_id": payload["run_id"],
            "strategy": payload["strategy"],
            "cost_bps": float(payload["cost_bps"]),
            "execution_lag": int(payload["execution_lag"]),
            "stop_threshold": float(stop_loss["threshold"]) if stop_loss else None,
            "cooldown_sessions": int(stop_loss["cooldown_sessions"]) if stop_loss else None,
            "window": window,
            "start": payload["evaluation"]["windows"][window]["first_session"],
            "end": payload["evaluation"]["windows"][window]["last_session"],
        }
        row.update(metrics)
        rows.append(row)
    return rows


def main() -> None:
    root = Path(__file__).resolve().parent
    plan = load_plan(root)
    if any((root / "results" / "anchors").glob("*.anchor.json")):
        raise SystemExit("存在链上回执，不能覆盖已冻结的结果；请在新的实验目录中运行。")
    data_dir = root / "data"
    prices = load_adj_close(str(data_dir), DEFAULT_TICKERS)
    records_dir = root / "results" / "records"
    execution_lag = int(plan["execution_lag"])
    trading_days = int(plan["trading_days"])
    all_rows = []

    print(
        f"价格 {prices.index[0].date()} ~ {prices.index[-1].date()}，"
        f"执行延迟 {execution_lag} 个交易日"
    )
    for specification in plan["strategies"]:
        output = build_strategy(specification["name"], prices, specification["params"])
        for cost_bps in plan["cost_bps"]:
            for stop_loss in plan["stop_loss_variants"]:
                run_id = make_run_id(output.name, float(cost_bps), execution_lag, stop_loss)
                payload, artifacts = make_run(
                    prices=prices,
                    output=output,
                    data_dir=data_dir,
                    project_root=root,
                    tickers=list(DEFAULT_TICKERS),
                    windows=plan["windows"],
                    primary_window=plan["primary_window"],
                    run_id=run_id,
                    cost_bps=float(cost_bps),
                    execution_lag=execution_lag,
                    trading_days=trading_days,
                    stop_loss=stop_loss,
                )
                for relative_path, blob in artifacts.items():
                    artifact_path = root / relative_path
                    artifact_path.parent.mkdir(parents=True, exist_ok=True)
                    artifact_path.write_bytes(blob)
                _, digest = write_run(records_dir, payload)
                all_rows.extend(summary_rows(payload))
                metrics = payload["metrics"][plan["primary_window"]]
                print(
                    f"{run_id}: CAGR {metrics['cagr']}，Sharpe {metrics['sharpe']}，"
                    f"MDD {metrics['max_drawdown']}，止损 {metrics['n_stop_losses']} 次，"
                    f"SHA-256 {digest}"
                )

    summary = pd.DataFrame(all_rows)
    summary.to_csv(root / "results" / "summary.csv", index=False, lineterminator="\n")
    print(f"已保存 {len(all_rows) // len(plan['windows'])} 次运行和 {len(all_rows)} 个窗口结果。")


if __name__ == "__main__":
    main()
