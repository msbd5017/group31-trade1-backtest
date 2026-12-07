import copy
import csv
import io
import math
import re
from datetime import date
from pathlib import Path

import numpy as np

import records
import verify_run
from audit_ext.common import EXT_ROOT, InputFailure, finding, parse_json, safe_path, validate_identifier
from audit_ext.schema import validate_document

POLICY = parse_json((EXT_ROOT / "precision_policy.json").read_bytes())
RTOL = POLICY["legacy"]["rtol"]
ATOL = POLICY["legacy"]["atol"]
CONTEXT_FIELDS = ("schema", "canonical", "run_id", "strategy", "params", "cost_bps", "execution_lag",
                  "stop_loss", "execution", "trading_days", "evaluation", "panel", "data", "code")


def _result(channel, object_id, field, ok, pass_code, fail_code, **details):
    return finding(channel, object_id, field, "pass" if ok else "fail", pass_code if ok else fail_code, **details)


def compare_values(saved, rebuilt, object_id, prefix="metrics", channel="numeric_replay"):
    rows = []
    if isinstance(saved, dict) and isinstance(rebuilt, dict):
        for key in sorted(saved.keys() | rebuilt.keys()):
            field = f"{prefix}.{key}"
            if key not in saved or key not in rebuilt:
                rows.append(finding(channel, object_id, field, "fail", "FIELD_SET_MISMATCH"))
            else:
                rows.extend(compare_values(saved[key], rebuilt[key], object_id, field, channel))
    else:
        equal = type(saved) is type(rebuilt) and saved == rebuilt
        rows.append(_result(channel, object_id, prefix, equal, "EXACT_MATCH", "EXACT_MISMATCH",
                            first_failure=None if equal else {"saved": saved, "rebuilt": rebuilt}))
    return rows


def _raw_csv(blob):
    try:
        lines = list(csv.reader(io.StringIO(blob.decode("utf-8"), newline=""), strict=True))
    except (UnicodeDecodeError, csv.Error) as exc:
        raise InputFailure("CSV_PARSE_FAILED", str(exc)) from exc
    if not lines or not lines[0] or lines[0][0] != "Date":
        raise InputFailure("CSV_HEADER_INVALID", "The first column must be Date")
    header = lines[0]
    if len(header) != len(set(header)):
        raise InputFailure("CSV_DUPLICATE_COLUMN", "Duplicate CSV column")
    if len(lines) < 2 or any(len(row) != len(header) for row in lines[1:]):
        raise InputFailure("CSV_ROW_SHAPE_INVALID", "Empty data or inconsistent row width")
    return header, lines[1:]


def _kind(column):
    strict = POLICY["strict"]
    if column == "Date":
        return "date"
    if column in strict["integer_flags"]:
        return "flag"
    if column == strict["event_column"]:
        return "event"
    if column in strict["float_columns"] or any(column.startswith(prefix) for prefix in strict["float_prefixes"]):
        return "float"
    return "unknown"


def validate_csv(blob, object_id, expected_columns=None):
    output = []
    try:
        columns, data = _raw_csv(blob)
    except InputFailure as exc:
        return [finding("validity", object_id, "csv", "fail", exc.code, detail=str(exc))]
    if expected_columns is not None:
        output.append(_result("validity", object_id, "columns", columns == expected_columns,
                              "COLUMNS_VALID", "COMMITTED_COLUMNS_MISMATCH"))
    for index, column in enumerate(columns):
        kind = _kind(column)
        bad = None
        previous = None
        for position, row in enumerate(data):
            token = row[index]
            valid = False
            if kind == "float":
                try:
                    valid = bool(token) and math.isfinite(float(token))
                except ValueError:
                    valid = False
            elif kind == "flag":
                valid = token in POLICY["strict"]["integer_flag_values"]
            elif kind == "event":
                valid = token in POLICY["strict"]["event_values"]
            elif kind == "date":
                try:
                    parsed = date.fromisoformat(token)
                    valid = parsed.isoformat() == token and (previous is None or parsed > previous)
                    previous = parsed
                except ValueError:
                    valid = False
            if not valid:
                bad = {"position": position, "date": row[0], "value": token}
                break
        code = {"float": "NONFINITE_OR_MISSING_SEQUENCE", "flag": "INVALID_INTEGER_FLAG",
                "event": "INVALID_EVENT", "date": "INVALID_DATE_SEQUENCE", "unknown": "UNKNOWN_COLUMN"}[kind]
        output.append(_result("validity", object_id, column, bad is None, "FIELD_VALID", code, first_failure=bad))
    return output


def compare_csv(saved_blob, rebuilt_blob, object_id, expected_columns=None):
    output = []
    if saved_blob == rebuilt_blob:
        output.append(finding("legacy_replay", object_id, "csv", "pass", "V1_BYTES_EQUAL"))
    else:
        legacy = verify_run._frame_differences(io.BytesIO(saved_blob), rebuilt_blob, object_id)
        output.append(_result("legacy_replay", object_id, "csv", not legacy, "V1_FRAME_EQUAL", "V1_FRAME_DIFFERENT"))
    output.extend(validate_csv(saved_blob, f"{object_id}:saved", expected_columns))
    output.extend(validate_csv(rebuilt_blob, f"{object_id}:rebuilt", expected_columns))
    try:
        left_columns, left = _raw_csv(saved_blob)
        right_columns, right = _raw_csv(rebuilt_blob)
    except InputFailure as exc:
        output.append(finding("numeric_replay", object_id, "csv", "not_run", "CSV_COMPARISON_BLOCKED", detail=exc.code))
        return output
    if left_columns != right_columns:
        output.append(finding("numeric_replay", object_id, "columns", "fail", "COLUMN_ORDER_MISMATCH"))
        return output
    left_dates, right_dates = [row[0] for row in left], [row[0] for row in right]
    if left_dates != right_dates:
        position = next((i for i, pair in enumerate(zip(left_dates, right_dates)) if pair[0] != pair[1]), min(len(left), len(right)))
        output.append(finding("numeric_replay", object_id, "Date", "fail", "DATE_INDEX_MISMATCH",
                              first_failure={"position": position, "date": left_dates[position] if position < len(left) else right_dates[position],
                                             "saved": left_dates[position] if position < len(left) else None,
                                             "rebuilt": right_dates[position] if position < len(right) else None}))
        return output
    output.append(finding("numeric_replay", object_id, "Date", "pass", "DATES_EQUAL"))
    for index, column in enumerate(left_columns[1:], 1):
        kind = _kind(column)
        if kind == "float":
            try:
                a = np.array([float(row[index]) for row in left])
                b = np.array([float(row[index]) for row in right])
            except ValueError:
                output.append(finding("numeric_replay", object_id, column, "not_run", "INVALID_NUMERIC_INPUT"))
                continue
            finite = np.isfinite(a) & np.isfinite(b)
            errors = np.full(len(a), np.nan)
            thresholds = ATOL + RTOL * np.abs(b)
            with np.errstate(invalid="ignore", over="ignore"):
                errors[finite] = np.abs(a[finite] - b[finite])
            acceptable = finite & (errors <= thresholds)
            first = int(np.flatnonzero(~acceptable)[0]) if not acceptable.all() else None
            max_index = int(np.nanargmax(errors)) if finite.any() else None
            max_error = float(errors[max_index]) if max_index is not None and math.isfinite(float(errors[max_index])) else None
            details = {
                "max_abs_error": max_error,
                "max_abs_error_overflowed": bool(max_index is not None and not math.isfinite(float(errors[max_index]))),
                "allowed_threshold": float(thresholds[max_index]) if max_index is not None else None,
                "max_error_location": {"position": max_index, "date": left_dates[max_index]} if max_index is not None else None,
                "first_failure": None if first is None else {
                    "position": first, "date": left_dates[first], "saved": left[first][index], "rebuilt": right[first][index],
                    "allowed_threshold": float(thresholds[first]) if math.isfinite(float(thresholds[first])) else None,
                },
            }
            code = "NONFINITE_SEQUENCE_PAIR" if not finite.all() else "FLOAT_OUTSIDE_TOLERANCE"
            output.append(_result("numeric_replay", object_id, column, bool(acceptable.all()), "FLOAT_WITHIN_TOLERANCE", code, **details))
        else:
            mismatch = next((i for i, (a, b) in enumerate(zip(left, right)) if a[index] != b[index]), None)
            detail = None if mismatch is None else {"position": mismatch, "date": left_dates[mismatch],
                                                   "saved": left[mismatch][index], "rebuilt": right[mismatch][index]}
            output.append(_result("numeric_replay", object_id, column, mismatch is None,
                                  "EXACT_MATCH", "EXACT_MISMATCH", first_failure=detail))
    return output


def load_record(root, run_id):
    validate_identifier(run_id)
    path = safe_path(root, f"results/records/{run_id}.json")
    try:
        blob = path.read_bytes()
    except FileNotFoundError as exc:
        raise InputFailure("RECORD_MISSING", str(path)) from exc
    payload = parse_json(blob)
    if not isinstance(payload, dict) or payload.get("schema") != records.SCHEMA or payload.get("run_id") != run_id:
        raise InputFailure("RECORD_IDENTITY_INVALID", "Record schema or run identity does not match")
    if not isinstance(payload.get("data"), dict) or not isinstance(payload["data"].get("tickers"), list) or not payload["data"]["tickers"]:
        raise InputFailure("TICKERS_INVALID", "A nonempty ticker list is required")
    for ticker in payload["data"]["tickers"]:
        if not isinstance(ticker, str) or re.fullmatch(r"[A-Z][A-Z0-9.-]*", ticker) is None:
            raise InputFailure("TICKER_PATH_UNSAFE", "Invalid ticker token")
        safe_path(root, f"data/{ticker}.csv")
    if payload["data"]["files"] != [f"{ticker}.csv" for ticker in payload["data"]["tickers"]]:
        raise InputFailure("DATA_SCOPE_MISMATCH", "Data files must follow the declared ticker order")
    if payload["code"]["files"] != list(records.CODE_FILES):
        raise InputFailure("CODE_SCOPE_MISMATCH", "Code fingerprint scope differs from v1")
    for name in payload["code"]["files"]:
        safe_path(root, name)
    artifacts = payload.get("artifacts")
    expected = [f"results/daily/{run_id}.csv", f"results/logs/{run_id}.csv"]
    if not isinstance(artifacts, list) or len(artifacts) != 2:
        raise InputFailure("ARTIFACT_SET_INVALID", "Exactly two artifacts are required")
    for item in artifacts:
        if not isinstance(item, dict):
            raise InputFailure("ARTIFACT_SET_INVALID", "Invalid artifact object")
        safe_path(root, item.get("path"))
    if [item["path"] for item in artifacts] != expected:
        raise InputFailure("ARTIFACT_SET_INVALID", "Artifacts must belong to this run in daily/log order")
    return payload, blob


def record_integrity(root, run_id, payload, blob):
    rows, artifacts = [], {}
    sidecar = safe_path(root, f"results/records/{run_id}.sha256")
    published = None
    if sidecar.is_file():
        try:
            published = sidecar.read_text(encoding="utf-8").strip()
        except UnicodeError:
            rows.append(finding("integrity", run_id, "record.sidecar", "fail", "SIDECAR_INVALID_UTF8"))
    ok = published == records.sha256_hex(blob)
    rows.append(_result("integrity", run_id, "record.sidecar", ok, "RECORD_HASH_MATCH", "RECORD_HASH_MISMATCH"))
    rows.append(_result("serialization", run_id, "record.canonical", blob == records.canonical_bytes(payload),
                        "CANONICAL_MATCH", "NONCANONICAL_RECORD"))
    for item in payload["artifacts"]:
        path = safe_path(root, item["path"])
        if not path.is_file():
            rows.append(finding("integrity", run_id, item["path"], "fail", "ARTIFACT_MISSING"))
            continue
        raw = path.read_bytes()
        artifacts[item["path"]] = raw
        rows.append(_result("integrity", run_id, item["path"], records.sha256_hex(raw) == item.get("sha256"),
                            "ARTIFACT_HASH_MATCH", "ARTIFACT_HASH_MISMATCH"))
        try:
            columns, data = _raw_csv(raw)
            metadata = {"columns": columns, "rows": len(data), "start": data[0][0], "end": data[-1][0]}
            for field, actual in metadata.items():
                rows.append(_result("relationships", run_id, f"{item['path']}.{field}", actual == item[field],
                                    "REPLAY_ARTIFACT_METADATA_MATCH", "REPLAY_ARTIFACT_METADATA_MISMATCH"))
        except InputFailure as exc:
            rows.append(finding("validity", run_id, item["path"], "fail", exc.code))
    return rows, artifacts


def compare_records(saved, rebuilt, saved_blobs, rebuilt_blobs, object_id, cross_directory=False):
    rows = []
    fields = CONTEXT_FIELDS if cross_directory else (*CONTEXT_FIELDS, "environment")
    context = compare_values({key: saved.get(key) for key in fields}, {key: rebuilt.get(key) for key in fields},
                             object_id, "context", "context")
    rows.extend(context)
    if any(row["status"] != "pass" for row in context):
        rows.append(finding("numeric_replay", object_id, "run", "not_run", "CONTEXT_MISMATCH_BLOCKS_COMPARISON"))
        return rows
    rows.extend(compare_values(saved["metrics"], rebuilt["metrics"], object_id))
    comparable = copy.deepcopy(rebuilt)
    for item, original in zip(comparable["artifacts"], saved["artifacts"]):
        item["sha256"] = original["sha256"]
    if cross_directory:
        comparable["environment"] = saved["environment"]
    rows.append(_result("legacy_replay", object_id, "record", not records.compare_runs(comparable, saved),
                        "V1_RECORD_EQUAL", "V1_RECORD_DIFFERENT", environment_saved=saved["environment"],
                        environment_rebuilt=rebuilt["environment"]))
    for original, regenerated in zip(saved["artifacts"], rebuilt["artifacts"]):
        rows.extend(compare_values({key: value for key, value in original.items() if key != "sha256"},
                                   {key: value for key, value in regenerated.items() if key != "sha256"},
                                   object_id, f"artifact.{original['scope']}", "context"))
        relative = original["path"]
        if relative not in saved_blobs or relative not in rebuilt_blobs:
            rows.append(finding("numeric_replay", object_id, relative, "not_run", "ARTIFACT_COMPARISON_BLOCKED"))
        else:
            rows.extend(compare_csv(saved_blobs[relative], rebuilt_blobs[relative], relative, original["columns"]))
    return rows


def replay_run(root, run_id, candidate_root=None):
    root = Path(root)
    rows = []
    try:
        validate_identifier(run_id)
        inputs = [("saved", root)]
        if candidate_root is not None:
            inputs.append(("candidate", Path(candidate_root)))
        for label, base in inputs:
            raw, checks = validate_document(safe_path(base, f"results/records/{run_id}.json"), "record")
            for check in checks:
                check["object"] = f"{label}:{check['object']}"
            rows.extend(checks)
            if raw is None:
                rows.append(finding("numeric_replay", run_id, "run", "not_run", "INVALID_RECORD_BLOCKS_REPLAY"))
                return rows
        saved, blob = load_record(root, run_id)
        integrity, saved_blobs = record_integrity(root, run_id, saved, blob)
        rows.extend(integrity)
        if candidate_root is None:
            rebuilt, rebuilt_blobs = records.reproduce_run(saved, root / "data", root, with_artifacts=True)
        else:
            candidate_root = Path(candidate_root)
            rebuilt, candidate_blob = load_record(candidate_root, run_id)
            candidate_rows, rebuilt_blobs = record_integrity(candidate_root, run_id, rebuilt, candidate_blob)
            for row in candidate_rows:
                row["object"] = f"candidate:{row['object']}"
            rows.extend(candidate_rows)
            for label, base, record in (("saved", root, saved), ("candidate", candidate_root, rebuilt)):
                for kind, directory, names in (("data", base / "data", record["data"]["files"]),
                                               ("code", base, record["code"]["files"])):
                    for name in names:
                        safe_path(directory, name)
                    digest = records._fingerprint(directory, names)
                    rows.append(_result("context", run_id, f"{label}.{kind}.sha256", digest == record[kind]["sha256"],
                                        "INPUT_FINGERPRINT_MATCH", "INPUT_FINGERPRINT_MISMATCH"))
            if any(row["channel"] == "context" and row["status"] != "pass" for row in rows):
                rows.append(finding("numeric_replay", run_id, "run", "not_run", "INPUT_MISMATCH_BLOCKS_COMPARISON"))
                return rows
        rows.extend(compare_records(saved, rebuilt, saved_blobs, rebuilt_blobs, run_id, candidate_root is not None))
    except InputFailure as exc:
        rows.append(finding("validity", run_id, "record", "fail", exc.code, detail=str(exc)))
    except Exception as exc:
        rows.append(finding("numeric_replay", run_id, "execution", "error", "REPLAY_EXECUTION_ERROR", error_type=type(exc).__name__))
    return rows
