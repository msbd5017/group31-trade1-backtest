import sys

sys.dont_write_bytecode = True

import argparse
import csv
import io
import json
from pathlib import Path

from audit_ext.audit import audit_package
from audit_ext.common import (
    EXT_ROOT, PROJECT_ROOT, InputFailure, compare_snapshots, exit_code, finding,
    parse_json, protected_snapshot, safe_path, summarize,
)


def output_path(value, suffix):
    evidence = safe_path(EXT_ROOT, "evidence")
    path = Path(value)
    if path.is_absolute():
        try:
            relative = path.relative_to(EXT_ROOT).as_posix()
        except ValueError as exc:
            raise InputFailure("OUTPUT_PATH_REFUSED", "Absolute output is outside the extension") from exc
    else:
        relative = value
    target = safe_path(EXT_ROOT, relative)
    if not target.is_relative_to(evidence) or target.suffix.lower() != suffix:
        raise InputFailure("OUTPUT_PATH_REFUSED", f"Output must be a {suffix} file inside audit_ext/evidence")
    if target.exists():
        raise InputFailure("OUTPUT_ALREADY_EXISTS", "Evidence outputs are create-only; select a new filename")
    return target


def csv_text(rows):
    fields = ["channel", "object", "field", "status", "passed", "code", "required",
              "max_abs_error", "allowed_threshold", "first_failure"]
    fields += sorted({key for row in rows for key in row} - set(fields))
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        cells = {}
        for key, value in row.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                value = "'" + value
            cells[key] = value
        writer.writerow(cells)
    return stream.getvalue()


def write_outputs(report, json_path=None, csv_path=None):
    outputs = []
    if json_path:
        outputs.append((output_path(json_path, ".json"), json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False) + "\n"))
    if csv_path:
        outputs.append((output_path(csv_path, ".csv"), csv_text(report["findings"])))
    for path, text in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(text)


def print_summary(report):
    summary = report["summary"]
    print(f"Overall: {summary['overall_status']}")
    print(f"Required checks: {summary['required_checks_status']}")
    for name, channel in summary["channels"].items():
        counts = ", ".join(f"{status}={count}" for status, count in channel["counts"].items() if count)
        print(f"  {name}: {counts}")
    failed = [row for row in report["findings"] if row["status"] in {"fail", "error"}]
    for row in failed[:12]:
        print(f"  {row['status'].upper()} {row['channel']} {row['object']} {row['field']}: {row['code']}")
    if len(failed) > 12:
        print(f"  Additional failures: {len(failed) - 12}; use --stdout json or evidence output for all findings")
    print("Offline only. Chain registration and independent-machine execution are not verified.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline audit of the frozen 64-run batch; no network, keys, or original-file writes.",
        epilog="A complete matrix contrast requires external commitments and --trust-source. Without them, authenticity remains unverified.",
    )
    parser.add_argument("mode", choices=["original", "compare", "matrix", "all", "protection"])
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT, help="Read-only package root")
    parser.add_argument("--candidate", type=Path, help="Regenerated package root for compare mode")
    parser.add_argument("--expected-manifest", help="Caller-trusted external manifest SHA-256")
    parser.add_argument("--expected-root", help="Caller-trusted external Merkle root")
    parser.add_argument("--trust-source", type=Path, help="Caller-selected source file outside both packages containing the supplied commitments")
    parser.add_argument("--baseline", type=Path, default=EXT_ROOT / "evidence/protection_before.json", help="Protection baseline for protection mode")
    parser.add_argument("--json", dest="json_path", help="Create-only JSON evidence path relative to audit_ext, inside evidence/")
    parser.add_argument("--csv", dest="csv_path", help="Create-only CSV findings path relative to audit_ext, inside evidence/")
    parser.add_argument("--stdout", choices=["summary", "json"], default="summary")
    args = parser.parse_args(argv)
    if (args.mode == "compare") != (args.candidate is not None):
        parser.error("--candidate is required for compare mode and disallowed in other modes")
    if args.trust_source and not (args.expected_manifest or args.expected_root):
        parser.error("--trust-source requires at least one explicit expected commitment")
    try:
        if args.json_path:
            output_path(args.json_path, ".json")
        if args.csv_path:
            output_path(args.csv_path, ".csv")
    except InputFailure as exc:
        parser.error(f"{exc.code}: {exc}")
    before = None
    try:
        if not args.root.is_dir():
            raise InputFailure("PACKAGE_ROOT_MISSING", "Package root must be an existing directory")
        before = protected_snapshot(args.root)
        if args.mode == "protection":
            baseline = parse_json(args.baseline.read_bytes())
            if Path(baseline["root"]).resolve() != args.root.resolve():
                raise InputFailure("PROTECTION_ROOT_MISMATCH", "Baseline root does not match the audited root")
            row = compare_snapshots(baseline, before)
            report = {"schema": "msbd5017.audit_ext.protection_report.v1", "findings": [row], "snapshot": before}
        elif args.mode == "matrix":
            from audit_ext.tamper_matrix import run_matrix
            report = run_matrix(args.root, args.expected_manifest, args.expected_root, args.trust_source)
        else:
            report = audit_package(args.root, args.candidate, args.expected_manifest, args.expected_root, args.trust_source)
            if args.mode == "all":
                from audit_ext.tamper_matrix import run_matrix
                matrix = run_matrix(args.root, args.expected_manifest, args.expected_root, args.trust_source)
                report["tamper_matrix"] = matrix
                report["findings"].extend(matrix["findings"])
            else:
                report["findings"].append(finding("tamper_matrix", "matrix", "execution", "not_run", "MATRIX_NOT_REQUESTED", required=False))
    except InputFailure as exc:
        report = {"schema": "msbd5017.audit_ext.report.v1", "findings": [finding("execution", str(args.root), "audit", "fail", exc.code, detail=str(exc))]}
    except Exception as exc:
        report = {"schema": "msbd5017.audit_ext.report.v1", "findings": [finding("execution", str(args.root), "audit", "error", "AUDIT_EXECUTION_ERROR", error_type=type(exc).__name__)]}
    if before is not None:
        try:
            report["findings"].append(compare_snapshots(before, protected_snapshot(args.root)))
        except Exception as exc:
            report["findings"].append(finding("protection", str(args.root), "snapshot", "error", "PROTECTION_CHECK_ERROR", error_type=type(exc).__name__))
    report["summary"] = summarize(report["findings"])
    try:
        from audit_ext.provenance import report_provenance
        report["provenance"] = report_provenance(argv)
        write_outputs(report, args.json_path, args.csv_path)
    except Exception as exc:
        report["findings"].append(finding("evidence", "output", "write", "error", "EVIDENCE_WRITE_ERROR", error_type=type(exc).__name__))
        report["summary"] = summarize(report["findings"])
    if args.stdout == "json":
        print(json.dumps(report, ensure_ascii=True, allow_nan=False))
    else:
        print_summary(report)
    return exit_code(report["findings"])


if __name__ == "__main__":
    sys.exit(main())
