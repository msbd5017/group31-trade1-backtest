import argparse
import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import records
from prices import DEFAULT_TICKERS, load_adj_close
from run_experiments import make_run_id, summary_rows
from audit_ext.common import EXT_ROOT, PROJECT_ROOT, InputFailure, parse_json, safe_path, sha256_file
from audit_ext.provenance import report_provenance
from audit_ext.schema import MODELS


METRICS = ("cagr", "volatility", "sharpe", "max_drawdown", "annual_turnover", "avg_cash", "calmar")


def paired_rows(rows):
    indexed = {(row["strategy"], row["cost_bps"], row["window"], row["execution_lag"]): row for row in rows}
    if len(indexed) != len(rows):
        raise InputFailure("LAG_DUPLICATE_RESULT", "Duplicate strategy/cost/window/lag result")
    pairs = []
    for strategy, cost, window in sorted({key[:3] for key in indexed}):
        left, right = indexed[(strategy, cost, window, 1)], indexed[(strategy, cost, window, 2)]
        row = {"strategy": strategy, "cost_bps": cost, "window": window, "start": left["start"], "end": left["end"]}
        for metric in METRICS:
            row[f"{metric}_lag1"], row[f"{metric}_lag2"] = left[metric], right[metric]
            row[f"{metric}_delta_lag2_minus_lag1"] = (
                "nan" if "nan" in (left[metric], right[metric]) else
                f"{Decimal(right[metric]) - Decimal(left[metric]):.6f}")
        pairs.append(row)
    return pairs


def write_csv(path, rows):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def run_experiment(output):
    requested = Path(output)
    relative = requested.relative_to(EXT_ROOT).as_posix() if requested.is_absolute() else requested.as_posix()
    target = safe_path(EXT_ROOT, relative)
    if not target.is_relative_to(EXT_ROOT / "evidence") or target == EXT_ROOT / "evidence" or target.exists():
        raise InputFailure("LAG_OUTPUT_REFUSED", "Choose a new directory inside audit_ext/evidence")
    source_plan = parse_json((PROJECT_ROOT / "experiment_config.json").read_bytes())
    plan = {"schema": "msbd5017.execution_lag_experiment.v1", "lags": [1, 2], "stop_loss": None,
            "strategies": source_plan["strategies"], "cost_bps": source_plan["cost_bps"],
            "windows": source_plan["windows"], "primary_window": source_plan["primary_window"],
            "trading_days": source_plan["trading_days"],
            "analysis": "Paired lag2-minus-lag1 differences for every strategy/cost/window; report all declared runs",
            "interpretation": "Post-hoc descriptive sensitivity on previously examined frozen data; not preregistered, not a new unseen holdout, no profitability claim"}
    prices = load_adj_close(str(PROJECT_ROOT / "data"), DEFAULT_TICKERS)
    target.mkdir(parents=True, exist_ok=False)
    with safe_path(target, "plan.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(plan, stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write("\n")
    rows, run_ids = [], []
    for specification in plan["strategies"]:
        strategy = records.build_strategy(specification["name"], prices, specification["params"])
        for cost in plan["cost_bps"]:
            for lag in plan["lags"]:
                identifier = make_run_id(specification["name"], cost, lag, None)
                payload, artifacts = records.make_run(prices, strategy, PROJECT_ROOT / "data", PROJECT_ROOT,
                    list(DEFAULT_TICKERS), plan["windows"], plan["primary_window"], identifier,
                    cost, lag, plan["trading_days"], None)
                MODELS["record"].model_validate(payload, strict=True)
                for relative, blob in artifacts.items():
                    path = safe_path(target, relative)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("xb") as stream:
                        stream.write(blob)
                record_path = safe_path(target, f"results/records/{identifier}.json")
                record_path.parent.mkdir(parents=True, exist_ok=True)
                blob = records.canonical_bytes(payload)
                with record_path.open("xb") as stream:
                    stream.write(blob)
                with record_path.with_suffix(".sha256").open("x", encoding="ascii", newline="\n") as stream:
                    stream.write(records.sha256_hex(blob) + "\n")
                rows.extend(summary_rows(payload))
                run_ids.append(identifier)
    pairs = paired_rows(rows)
    write_csv(safe_path(target, "summary.csv"), rows)
    write_csv(safe_path(target, "paired_comparison.csv"), pairs)
    inventory = [{"path": path.relative_to(target).as_posix(), "sha256": sha256_file(path)}
                 for path in sorted(target.rglob("*")) if path.is_file()]
    report = {"schema": "msbd5017.execution_lag_evidence.v1", "n_runs": len(run_ids), "n_window_results": len(rows),
              "n_pairs": len(pairs), "run_ids": run_ids, "files": inventory,
              "plan_sha256": sha256_file(target / "plan.json"), "provenance": report_provenance(module="audit_ext.execution_lag"),
              "interpretation": plan["interpretation"], "chain_state": "not_registered",
              "comparison_units": "CAGR/volatility/drawdown/cash are ratios; Sharpe/Calmar dimensionless; deltas are lag2 minus lag1"}
    with safe_path(target, "experiment.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write("\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Isolated post-hoc lag1 versus lag2 sensitivity experiment; no stops, no network.")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        report = run_experiment(args.output)
    except (InputFailure, ValueError) as exc:
        print(f"FAIL {getattr(exc, 'code', 'LAG_INPUT_INVALID')}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({key: report[key] for key in ("n_runs", "n_window_results", "n_pairs", "interpretation")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
