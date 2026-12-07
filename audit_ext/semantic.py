"""Local semantic v2 commitments, distinct from frozen v1 byte integrity."""

import argparse
import copy
import csv
import hashlib
import io
import json
import re
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, localcontext
from pathlib import Path

import merkle
import records
from audit_ext.common import (
    EXT_ROOT, InputFailure, finding, parse_json, safe_path, sha256_file,
    validate_identifier, verdict,
)

SCHEMA = "msbd5017.semantic_run.v2"
LABEL = "msbd5017.merkle.v2"
COUNT = 64
EVIDENCE_ROOT = EXT_ROOT / "evidence"
POLICY = parse_json((EXT_ROOT / "semantic_policy.json").read_bytes())
CONTEXT_FIELDS = tuple(POLICY["context_fields"])
METRIC_FLOATS = tuple(POLICY["metrics"]["float_fields"])
METRIC_INTS = tuple(POLICY["metrics"]["integer_fields"])
TREE_HASH = "sha256(left || right), leaves in manifest order, no sorting"


def canonical_bytes(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


POLICY_BYTES = canonical_bytes(POLICY)
POLICY_SHA256 = digest(POLICY_BYTES)


def _require(ok, code, message):
    if not ok:
        raise InputFailure(code, message)


def _keys(value, keys, field):
    _require(type(value) is dict and set(value) == set(keys), "FIELD_SET_INVALID", field)


def _integer(value, minimum, field):
    _require(type(value) is int and value >= minimum, "INTEGER_INVALID", field)


def _date(value):
    _require(type(value) is str, "DATE_INVALID", "Date must be text")
    try:
        _require(date.fromisoformat(value).isoformat() == value, "DATE_INVALID", value)
    except ValueError as exc:
        raise InputFailure("DATE_INVALID", value) from exc
    return value


def _span(section, field):
    first, last = _date(section["start"]), _date(section["end"])
    _require(first <= last, "DATE_SPAN_INVALID", field)


def normalize_decimal(token, places=6):
    """Round decimal TEXT, without a binary floating conversion."""
    _require(type(token) is str and re.fullmatch(
        r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", token
    ) is not None, "DECIMAL_TOKEN_INVALID", "Expected finite decimal text")
    try:
        number = Decimal(token)
        _require(number.is_finite(), "NONFINITE_SEQUENCE", token)
        # Enough precision for long finite decimal tokens and large integer parts.
        with localcontext() as context:
            context.prec = max(28, len(number.as_tuple().digits), number.adjusted() + places + 3)
            rounded = number.quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_EVEN)
        if rounded.is_zero():
            rounded = rounded.copy_abs()
        return f"{rounded:.{places}f}"
    except (InvalidOperation, ValueError, OverflowError) as exc:
        raise InputFailure("DECIMAL_TOKEN_INVALID", "Decimal cannot be quantized") from exc


def _fixed(token, places):
    _require(type(token) is str and re.fullmatch(
        rf"-?(?:0|[1-9][0-9]*)\.[0-9]{{{places}}}", token
    ) is not None, "FIXED_TEXT_INVALID", f"Expected {places}-place decimal text")
    return normalize_decimal(token, places)


def _params(value):
    # v1 _json_safe has already converted floats to six-place text. No inference
    # from integer-looking strings, booleans or arbitrary numeric values here.
    if type(value) is dict:
        _require(all(type(key) is str for key in value), "CONTEXT_TYPE_INVALID", "Non-text key")
        return {key: _params(item) for key, item in value.items()}
    if type(value) is list:
        return [_params(item) for item in value]
    if type(value) is str:
        if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]{6}", value):
            return value[1:] if value.startswith("-") and Decimal(value).is_zero() else value
        return value
    _require(value is None or type(value) in (bool, int), "CONTEXT_TYPE_INVALID",
             "Context types are preserved; JSON floats are not fixed decimal text")
    return value


def _context(payload):
    _require(all(key in payload for key in CONTEXT_FIELDS), "CONTEXT_MISSING", "Missing context field")
    context = {key: copy.deepcopy(payload[key]) for key in CONTEXT_FIELDS}
    validate_identifier(context["run_id"])
    safe_path(EVIDENCE_ROOT, f"records/{context['run_id']}.json")
    _require(type(context["strategy"]) is str and bool(context["strategy"]), "STRATEGY_INVALID", "strategy")
    _require(type(context["params"]) is dict, "CONTEXT_TYPE_INVALID", "params")
    context["params"] = _params(context["params"])
    context["cost_bps"] = _fixed(context["cost_bps"], 4)
    _require(Decimal(context["cost_bps"]) >= 0, "COST_INVALID", "cost_bps")
    _integer(context["execution_lag"], 0, "execution_lag")
    _integer(context["trading_days"], 1, "trading_days")
    stop = context["stop_loss"]
    if stop is not None:
        _keys(stop, ("threshold", "cooldown_sessions"), "stop_loss")
        stop["threshold"] = _fixed(stop["threshold"], 6)
        _require(0 < Decimal(stop["threshold"]) < 1, "STOP_LOSS_INVALID", "threshold")
        _integer(stop["cooldown_sessions"], 1, "cooldown_sessions")
        _require(context["execution_lag"] == 1, "STOP_LOSS_INVALID", "Stop loss requires lag one")
    execution = context["execution"]
    _keys(execution, ("signal", "trade", "new_position_return_start", "cash_daily_return", "stop_loss"), "execution")
    _require(all(type(item) is str for item in execution.values()), "CONTEXT_TYPE_INVALID", "execution")
    execution["cash_daily_return"] = _fixed(execution["cash_daily_return"], 6)
    panel = context["panel"]
    _keys(panel, ("columns", "rows", "start", "end"), "panel")
    _span(panel, "panel")
    _integer(panel["rows"], 1, "panel.rows")
    tickers = panel["columns"]
    _require(type(tickers) is list and bool(tickers) and all(
        type(item) is str and re.fullmatch(r"[A-Z][A-Z0-9.-]*", item) for item in tickers
    ) and len(set(tickers)) == len(tickers), "TICKERS_INVALID", "panel.columns")
    evaluation = context["evaluation"]
    _keys(evaluation, ("primary_window", "windows"), "evaluation")
    windows = evaluation["windows"]
    _require(type(windows) is dict and bool(windows) and all(type(key) is str and key for key in windows),
             "WINDOWS_INVALID", "evaluation.windows")
    _require(type(evaluation["primary_window"]) is str and evaluation["primary_window"] in windows,
             "PRIMARY_WINDOW_MISSING", "evaluation.primary_window")
    for name, window in windows.items():
        _keys(window, ("start", "end", "role", "first_session", "last_session"), name)
        _span(window, name)
        _require(type(window["role"]) is str and bool(window["role"]), "WINDOWS_INVALID", name)
        _require(window["start"] <= _date(window["first_session"]) <= _date(window["last_session"]) <= window["end"],
                 "WINDOWS_INVALID", name)
    for kind in ("data", "code"):
        section = context[kind]
        keys = ("files", "sha256", "hash_input", "tickers") if kind == "data" else ("files", "sha256", "hash_input")
        _keys(section, keys, kind)
        _require(type(section["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", section["sha256"]) is not None,
                 "FINGERPRINT_INVALID", kind)
        expected = [ticker + ".csv" for ticker in tickers] if kind == "data" else list(records.CODE_FILES)
        _require(type(section["files"]) is list and section["files"] == expected,
                 "FINGERPRINT_SCOPE_INVALID", kind)
        if kind == "data":
            _require(section["tickers"] == tickers and type(section["tickers"]) is list,
                     "DATA_SCOPE_INVALID", "data.tickers")
        framing = ("raw file bytes, labeled by filename, in ticker order" if kind == "data" else
                   "raw file bytes, labeled by relative path with forward slashes")
        _require(section["hash_input"] == framing, "FINGERPRINT_SCOPE_INVALID", kind)
        for name in section["files"]:
            safe_path(EVIDENCE_ROOT, ("data/" if kind == "data" else "") + name)
    return context


def normalize_metrics(metrics, evaluation, semantic_input=False):
    _require(type(metrics) is dict and set(metrics) == set(evaluation["windows"]),
             "METRIC_WINDOWS_INVALID", "Metric windows must match evaluation windows")
    result = {}
    for name, values in metrics.items():
        _keys(values, (*METRIC_FLOATS, *METRIC_INTS, "max_drawdown_date"), f"metrics.{name}")
        normalized = {}
        for key in METRIC_FLOATS:
            value = values[key]
            if (semantic_input and value is None) or (not semantic_input and value == "nan"):
                normalized[key] = None
            else:
                normalized[key] = _fixed(value, 6)
        for key in METRIC_INTS:
            _integer(values[key], 1 if key == "n_days" else 0, f"metrics.{name}.{key}")
            normalized[key] = values[key]
        normalized["max_drawdown_date"] = _date(values["max_drawdown_date"])
        result[name] = normalized
    return result


def _float_column(column):
    policy = POLICY["sequence"]
    return column in policy["float_columns"] or any(column.startswith(prefix) for prefix in policy["float_prefixes"])


def normalize_csv(blob, metadata):
    """Validate actual CSV metadata, preserve categorical tokens, normalize floats."""
    from audit_ext.replay import validate_csv  # Lazy: no schema import at module startup.

    _require(type(metadata) is dict and all(key in metadata for key in ("rows", "columns", "start", "end")),
             "CSV_METADATA_INVALID", "Missing committed CSV metadata")
    _integer(metadata["rows"], 1, "artifact.rows")
    columns = metadata["columns"]
    _require(type(columns) is list and bool(columns) and all(type(item) is str for item in columns),
             "CSV_METADATA_INVALID", "artifact.columns")
    _span(metadata, "artifact")
    checks = validate_csv(blob, "semantic_sequence", expected_columns=columns)
    bad = next((row for row in checks if row["status"] != "pass"), None)
    if bad is not None:
        raise InputFailure(bad["code"], f"Invalid sequence field: {bad['field']}")
    rows = list(csv.reader(io.StringIO(blob.decode("utf-8"), newline=""), strict=True))
    actual = {"columns": rows[0], "rows": len(rows) - 1, "start": rows[1][0], "end": rows[-1][0]}
    _require(all(type(metadata[key]) is type(value) and metadata[key] == value for key, value in actual.items()),
             "CSV_METADATA_MISMATCH", "Actual columns/rows/start/end differ from committed metadata")
    text = io.StringIO(newline="")
    writer = csv.writer(text, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(columns)
    for row in rows[1:]:
        writer.writerow([normalize_decimal(token) if _float_column(column) else token
                         for column, token in zip(columns, row)])
    return text.getvalue().encode("utf-8")


def _normalized_record(payload, artifact_blobs, semantic_input=False):
    _require(type(payload) is dict, "RECORD_INVALID", "Expected a record object")
    if semantic_input:
        _keys(payload, ("schema", "policy_sha256", *CONTEXT_FIELDS, "metrics", "artifacts"), "semantic record")
        _require(payload["schema"] == SCHEMA and payload["policy_sha256"] == POLICY_SHA256,
                 "SEMANTIC_POLICY_MISMATCH", "Unsupported semantic schema or policy")
    else:
        _require(payload.get("schema") == records.SCHEMA, "RECORD_SCHEMA_INVALID", "Expected frozen v3 source record")
    context = _context(payload)
    _require("metrics" in payload and "artifacts" in payload, "RECORD_FIELD_MISSING", "metrics/artifacts")
    metrics = normalize_metrics(payload["metrics"], context["evaluation"], semantic_input)
    items = payload["artifacts"]
    _require(type(items) is list and len(items) == 2, "ARTIFACT_SET_INVALID", "Exactly daily and full log required")
    run_id = context["run_id"]
    normalized_items, normalized_blobs = [], {}
    primary = context["evaluation"]["primary_window"]
    window = context["evaluation"]["windows"][primary]
    for index, item in enumerate(items):
        is_log = index == 1
        kind = "logs" if is_log else "daily"
        original_path = f"results/{kind}/{run_id}.csv"
        normalized_path = f"sequences/{kind}/{run_id}.csv"
        path = normalized_path if semantic_input else original_path
        _require(type(item) is dict and item.get("path") == path, "ARTIFACT_PATH_INVALID", path)
        safe_path(EVIDENCE_ROOT, path)
        scope = "full_price_panel" if is_log else "primary_window"
        expected_columns = ["Date", "net_return", "nav", "drawdown", "turnover",
                            "scheduled_rebalance" if is_log else "rebalance", "risk_event", "cash"]
        expected_columns += ["weight_" + ticker for ticker in context["panel"]["columns"]]
        if is_log:
            expected_columns += ["scheduled_target_" + ticker for ticker in context["panel"]["columns"]]
        expected_metadata = ({key: context["panel"][key] for key in ("rows", "start", "end")} if is_log else
                             {"rows": metrics[primary]["n_days"], "start": window["first_session"], "end": window["last_session"]})
        _require(item.get("scope") == scope and item.get("columns") == expected_columns and all(
            type(item.get(key)) is type(value) and item.get(key) == value for key, value in expected_metadata.items()
        ), "ARTIFACT_CONTEXT_MISMATCH", path)
        _require(path in artifact_blobs, "ARTIFACT_MISSING", path)
        blob = normalize_csv(artifact_blobs[path], item)
        metadata = {"path": normalized_path, "scope": scope, "columns": expected_columns,
                    **expected_metadata, "normalization_policy": POLICY["sequence"]["schema"], "sequence_sha256": digest(blob)}
        normalized_items.append(metadata)
        normalized_blobs[normalized_path] = blob
    result = {"schema": SCHEMA, "policy_sha256": POLICY_SHA256, **context,
              "metrics": metrics, "artifacts": normalized_items}
    return result, normalized_blobs


def normalize_record(payload, artifact_blobs):
    """Project a checked v1 record and both raw CSVs onto the semantic scope."""
    return _normalized_record(payload, artifact_blobs)


def _unlinked_absolute(path):
    path = Path(path).absolute()
    _require(not any(part in (".", "..") for part in path.parts), "UNSAFE_PATH", "Traversal is refused")
    for component in (*reversed(path.parents), path):
        _require(not component.is_symlink() and not getattr(component, "is_junction", lambda: False)(),
                 "UNSAFE_PATH", f"Linked path refused: {component}")
    return path.resolve()


def _output_path(output):
    evidence = _unlinked_absolute(EVIDENCE_ROOT)
    target = _unlinked_absolute(output)
    _require(evidence.is_dir() and target != evidence and target.is_relative_to(evidence),
             "OUTPUT_SCOPE_REFUSED", "Output must be a new directory under audit_ext/evidence")
    safe_path(evidence, target.relative_to(evidence).as_posix())
    _require(not target.exists(), "OUTPUT_EXISTS", "The entire output directory is create-only")
    _require(target.parent.is_dir(), "OUTPUT_PARENT_MISSING", "Output parent must already exist")
    return target


def _tree(leaves):
    _require(bool(leaves) and not (len(leaves) & (len(leaves) - 1)), "LEAF_COUNT_INVALID", "Perfect binary tree required")
    levels = merkle.build_levels(leaves)
    return {"schema": "msbd5017.merkle_tree.v2", "label": LABEL, "hash": TREE_HASH,
            "leaf_count": len(leaves), "depth": len(levels) - 1, "leaves": leaves,
            "levels": levels, "root": levels[-1][0]}


def _proof(tree, leaf):
    return {"schema": "msbd5017.merkle_proof.v2", "run_id": leaf["run_id"],
            "leaf": leaf["sha256"], "index": leaf["index"], "root": tree["root"],
            "proof": merkle.proof_for(tree["levels"], leaf["index"])}


def _manifest(tree):
    return {"schema": "msbd5017.semantic_manifest.v2", "record_schema": SCHEMA, "label": LABEL,
            "policy_sha256": POLICY_SHA256, "n_records": tree["leaf_count"],
            "records": tree["leaves"], "root": tree["root"]}


def _write_package(output, normalized, provenance):
    """Private writer; public build fixes the leaf count to 64."""
    output = _output_path(output)
    leaves = [{"index": index, "run_id": payload["run_id"], "sha256": digest(canonical_bytes(payload))}
              for index, (payload, _) in enumerate(normalized)]
    tree = _tree(leaves)
    _require(len({leaf["run_id"] for leaf in leaves}) == len(leaves), "DUPLICATE_RUN_ID", "Unique runs required")
    # Exclusive mkdir is the final create-only gate; no existing package is edited.
    output.mkdir(exist_ok=False)
    for relative in ("records", "sequences/daily", "sequences/logs", "proofs"):
        safe_path(output, relative).mkdir(parents=True, exist_ok=False)

    def write(relative, blob):
        with safe_path(output, relative).open("xb") as stream:
            stream.write(blob)

    write("semantic_policy.json", POLICY_BYTES)
    for leaf, (payload, blobs) in zip(leaves, normalized):
        write(f"records/{leaf['run_id']}.json", canonical_bytes(payload))
        write(f"records/{leaf['run_id']}.sha256", (leaf["sha256"] + "\n").encode("ascii"))
        for relative, blob in blobs.items():
            write(relative, blob)
        write(f"proofs/{leaf['run_id']}.proof.json", canonical_bytes(_proof(tree, leaf)))
    write("tree_v2.json", canonical_bytes(tree))
    write("semantic_manifest.json", canonical_bytes(_manifest(tree)))
    provenance_bytes = canonical_bytes(provenance)
    write("provenance_manifest.json", provenance_bytes)
    write("provenance_manifest.sha256", (digest(provenance_bytes) + "\n").encode("ascii"))
    return tree


def _verify_inputs(root, payload, shared_engine=False):
    # The shared records module is imported from this installation, never root.
    # Check every path before calling the frozen fingerprint/reproduction helpers.
    _require(payload["code"]["files"] == list(records.CODE_FILES), "CODE_SCOPE_MISMATCH", "CODE_FILES")
    for kind, base in (("code", root), ("data", safe_path(root, "data"))):
        names = payload[kind]["files"]
        for name in names:
            path = safe_path(base, name)
            _require(path.is_file(), "INPUT_FILE_MISSING", str(path))
        _require(records._fingerprint(base, names) == payload[kind]["sha256"],
                 "INPUT_FINGERPRINT_MISMATCH", kind)
    if shared_engine:
        trusted_root = _unlinked_absolute(Path(records.__file__).parent)
        for name in records.CODE_FILES:
            _require(safe_path(trusted_root, name).is_file(), "INPUT_FILE_MISSING", name)
        _require(records._fingerprint(trusted_root, records.CODE_FILES) == payload["code"]["sha256"],
                 "SHARED_ENGINE_FINGERPRINT_MISMATCH",
                 "Replay cannot label the installed shared engine with different candidate code bytes")


def build_batch(root, source, output):
    """Build exactly 64 checked published or original-shared-engine replay leaves."""
    _require(source in ("published", "replay"), "SOURCE_INVALID", "Choose published or replay")
    output = _output_path(output)
    root = _unlinked_absolute(root)
    from audit_ext.validate import validate_package
    from audit_ext.replay import load_record, record_integrity

    docs, checks = validate_package(root)
    _require(verdict(checks) == "pass", "SOURCE_PACKAGE_INVALID",
             "Source package must pass all required offline validation before semantic build")
    manifest = docs["manifest"]
    order = [entry["run_id"] for entry in manifest["records"]]
    _require(len(order) == COUNT and len(set(order)) == COUNT, "LEAF_COUNT_INVALID", "Expected 64 unique runs")
    normalized, provenance_records = [], []
    for run_id in order:
        saved, raw_record = load_record(root, run_id)
        integrity, saved_blobs = record_integrity(root, run_id, saved, raw_record)
        _require(verdict(integrity) == "pass", "SOURCE_INTEGRITY_FAILED", run_id)
        _verify_inputs(root, saved, shared_engine=source == "replay")
        generated, blobs = (records.reproduce_run(saved, safe_path(root, "data"), root, with_artifacts=True)
                            if source == "replay" else (saved, saved_blobs))
        _require(_context(saved) == _context(generated), "REPLAY_CONTEXT_MISMATCH", run_id)
        normalized.append(normalize_record(generated, blobs))
        provenance_records.append({
            "run_id": run_id, "v1_record_sha256": digest(raw_record), "environment": saved["environment"],
            "generation_record_sha256": digest(records.canonical_bytes(generated)),
            "generation_environment": generated["environment"],
            "source_raw_artifacts": [{"path": item["path"], "sha256": item["sha256"]} for item in saved["artifacts"]],
            "generation_raw_artifacts": [{"path": item["path"], "sha256": digest(blobs[item["path"]])} for item in generated["artifacts"]],
        })
    provenance = {
        "schema": "msbd5017.semantic_provenance.v2", "source": source, "source_package": str(root),
        "source_manifest": {"path": "results/manifest_v1.json", "sha256": sha256_file(safe_path(root, "results/manifest_v1.json"))},
        "source_merkle_root": docs["tree"]["root"],
        "source_tree_sha256": sha256_file(safe_path(root, "merkle/tree_v1.json")),
        "source_manifest_generator": manifest["generator"],
        "source_tree_generator_sha256": docs["tree"]["generator_sha256"],
        "generator": {"path": "audit_ext/semantic.py", "sha256": sha256_file(Path(__file__))},
        "generation_mode": "checked_published_artifacts" if source == "published" else "original_shared_engine_local_replay",
        "cross_machine": "not_verified", "broadcast": "none", "records": provenance_records,
    }
    from audit_ext.provenance import report_provenance
    provenance["implementation_provenance"] = report_provenance(module="audit_ext.semantic")
    tree = _write_package(output, normalized, provenance)
    report = check_package(output)
    _require(report["status"] == "pass", "BUILT_PACKAGE_INVALID", "New semantic package failed verification")
    return {"schema": "msbd5017.semantic_build_report.v2", "status": "pass", "output": str(output),
            "source": source, "generation_mode": provenance["generation_mode"], "label": LABEL,
            "root": tree["root"], "n_records": COUNT, "policy_sha256": POLICY_SHA256,
            "cross_machine": "not_verified", "broadcast": "none", "findings": report["findings"]}


def _check_package(output):
    root = _unlinked_absolute(output)
    _require(root.is_dir(), "PACKAGE_MISSING", str(root))

    def read(relative):
        path = safe_path(root, relative)
        _require(path.is_file(), "PACKAGE_FILE_MISSING", relative)
        return path.read_bytes()

    _require(read("semantic_policy.json") == POLICY_BYTES, "SEMANTIC_POLICY_MISMATCH", "semantic_policy.json")
    manifest = parse_json(read("semantic_manifest.json"))
    _require(type(manifest) is dict and type(manifest.get("records")) is list and len(manifest["records"]) == COUNT,
             "LEAF_COUNT_INVALID", "semantic_manifest.json")
    order = []
    for leaf in manifest["records"]:
        _keys(leaf, ("index", "run_id", "sha256"), "manifest leaf")
        order.append(validate_identifier(leaf["run_id"]))
    _require(len(set(order)) == COUNT, "DUPLICATE_RUN_ID", "semantic manifest")
    expected_files = {"semantic_policy.json", "semantic_manifest.json", "tree_v2.json",
                      "provenance_manifest.json", "provenance_manifest.sha256"}
    leaves = []
    for index, run_id in enumerate(order):
        record_path = f"records/{run_id}.json"
        raw = read(record_path)
        payload = parse_json(raw)
        _require(type(payload) is dict and payload.get("run_id") == run_id, "RECORD_IDENTITY_INVALID", run_id)
        blobs = {f"sequences/{kind}/{run_id}.csv": read(f"sequences/{kind}/{run_id}.csv") for kind in ("daily", "logs")}
        rebuilt, normalized_blobs = _normalized_record(payload, blobs, semantic_input=True)
        _require(blobs == normalized_blobs, "NONCANONICAL_SEQUENCE", run_id)
        _require(raw == canonical_bytes(rebuilt), "SEMANTIC_RECORD_MISMATCH", run_id)
        leaf_digest = digest(canonical_bytes(rebuilt))
        _require(read(f"records/{run_id}.sha256") == (leaf_digest + "\n").encode("ascii"), "RECORD_HASH_MISMATCH", run_id)
        leaves.append({"index": index, "run_id": run_id, "sha256": leaf_digest})
        expected_files.update((record_path, f"records/{run_id}.sha256", f"proofs/{run_id}.proof.json", *blobs))
    tree = _tree(leaves)
    _require(read("semantic_manifest.json") == canonical_bytes(_manifest(tree)), "SEMANTIC_MANIFEST_MISMATCH", "Recomputed leaves/root")
    _require(read("tree_v2.json") == canonical_bytes(tree), "TREE_MISMATCH", "Recomputed full binary tree")
    for leaf in leaves:
        proof = _proof(tree, leaf)
        _require(read(f"proofs/{leaf['run_id']}.proof.json") == canonical_bytes(proof), "PROOF_MISMATCH", leaf["run_id"])
        _require(merkle.root_from_proof(leaf["sha256"], leaf["index"], proof["proof"]) == tree["root"],
                 "PROOF_INCLUSION_FAILED", leaf["run_id"])
    # Provenance has its own byte-integrity boundary, not a semantic leaf link.
    provenance_raw = read("provenance_manifest.json")
    provenance = parse_json(provenance_raw)
    _require(type(provenance) is dict and provenance.get("schema") == "msbd5017.semantic_provenance.v2"
             and provenance.get("cross_machine") == "not_verified" and provenance.get("broadcast") == "none",
             "PROVENANCE_INVALID", "Provenance is local evidence only")
    _require(provenance_raw == canonical_bytes(provenance) and
             read("provenance_manifest.sha256") == (digest(provenance_raw) + "\n").encode("ascii"),
             "PROVENANCE_HASH_MISMATCH", "provenance_manifest.json")
    actual_files, directories = set(), set()

    def walk(directory):
        for entry in directory.iterdir():
            relative = entry.relative_to(root).as_posix()
            safe_path(root, relative)  # Refuse links before following a directory.
            if entry.is_dir():
                directories.add(relative)
                walk(entry)
            else:
                _require(entry.is_file(), "UNSAFE_PATH", relative)
                actual_files.add(relative)

    walk(root)
    _require(actual_files == expected_files and directories == {"records", "proofs", "sequences", "sequences/daily", "sequences/logs"},
             "PACKAGE_INVENTORY_MISMATCH", "Unexpected or missing package entries")
    return tree


def check_package(output):
    """Independently recompute normalized sequences, records, tree and disk proofs."""
    report = {"schema": "msbd5017.semantic_check_report.v2", "package": str(Path(output).absolute()),
              "status": "fail", "root": None, "n_records": 0, "record_hashes": {},
              "policy_sha256": POLICY_SHA256, "cross_machine": "not_verified", "broadcast": "none"}
    try:
        tree = _check_package(output)
        report.update(status="pass", root=tree["root"], n_records=tree["leaf_count"],
                      record_hashes={leaf["run_id"]: leaf["sha256"] for leaf in tree["leaves"]})
        row = finding("semantic", output, "package", "pass", "SEMANTIC_PACKAGE_RECOMPUTED")
    except InputFailure as exc:
        row = finding("semantic", output, "package", "fail", exc.code, message=str(exc))
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, UnicodeError) as exc:
        row = finding("semantic", output, "package", "fail", "PACKAGE_INPUT_INVALID", message=str(exc))
    except Exception as exc:
        report["status"] = "error"
        row = finding("semantic", output, "package", "error", "SEMANTIC_CHECK_RUNTIME_ERROR",
                      exception_type=type(exc).__name__, message=str(exc))
    report["findings"] = [row, finding("cross_machine", output, "execution", "not_verified",
                                       "INDEPENDENT_MACHINE_NOT_VERIFIED", required=False)]
    return report


def _concise(report):
    return {key: value for key, value in report.items() if key != "record_hashes"}


def compare_packages(left, right):
    # Always check BOTH independently, even when the first is corrupt.
    a, b = check_package(left), check_package(right)
    valid = a["status"] == b["status"] == "pass"
    mismatches = []
    if valid:
        for run_id in sorted(a["record_hashes"].keys() | b["record_hashes"].keys()):
            x, y = a["record_hashes"].get(run_id), b["record_hashes"].get(run_id)
            if x != y:
                mismatches.append({"run_id": run_id, "left_sha256": x, "right_sha256": y})
    equal = a["root"] == b["root"] if valid else None
    return {"schema": "msbd5017.semantic_compare_report.v2", "status": "pass" if valid and equal and not mismatches else "fail",
            "left": _concise(a), "right": _concise(b), "roots_equal": equal,
            "record_mismatches": mismatches, "comparison": "exact_quantized_semantic_scope_not_rtol_atol_equivalence",
            "cross_machine": "not_verified", "broadcast": "none"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("--root", type=Path, required=True)
    build.add_argument("--source", choices=("published", "replay"), required=True)
    build.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("check")
    check.add_argument("--root", type=Path, required=True)
    compare = sub.add_parser("compare")
    compare.add_argument("--left", type=Path, required=True)
    compare.add_argument("--right", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            report = build_batch(args.root, args.source, args.output)
        elif args.command == "check":
            report = _concise(check_package(args.root))
        else:
            report = compare_packages(args.left, args.right)
    except InputFailure as exc:
        report = {"status": "fail", "code": exc.code, "message": str(exc), "cross_machine": "not_verified", "broadcast": "none"}
    except Exception as exc:
        report = {"status": "error", "code": "SEMANTIC_RUNTIME_ERROR", "exception_type": type(exc).__name__,
                  "message": str(exc), "cross_machine": "not_verified", "broadcast": "none"}
    print(json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
    return 0 if report["status"] == "pass" else 2 if report["status"] == "error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
