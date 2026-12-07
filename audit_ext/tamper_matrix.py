"""Disposable offline experiments; each case replays one selected run, not the full batch."""

import copy
import csv
import io
import shutil
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

import manifest
import merkle
import records
from audit_ext import common
from audit_ext.audit import check_external
from audit_ext.common import InputFailure, finding, parse_json, safe_path, summarize, verdict
from audit_ext.replay import replay_run
from audit_ext.validate import validate_package

MANIFEST = "results/manifest_v1.json"
TREE = "merkle/tree_v1.json"
RECEIPTS = (
    "results/anchors/manifest_v1.anchor.json",
    "onchain/deployments/sepolia.json",
    "onchain/deployments/sepolia-merkle.json",
)
FIXED_FILES = (*records.CODE_FILES, "manifest.py", "merkle.py", "results/summary.csv",
               MANIFEST, "results/manifest_v1.sha256", TREE, *RECEIPTS)
FILE_GROUPS = (
    ("data", "*.csv"), ("results/records", "*.json"),
    ("results/records", "*.sha256"), ("results/daily", "*.csv"),
    ("results/logs", "*.csv"), ("merkle/proofs", "*.proof.json"),
)
LOCAL_CHANNELS = ("structure", "serialization", "integrity", "relationships", "merkle",
                  "context", "legacy_replay", "validity", "numeric_replay")
NAV_DELTA = Decimal("0.0000000004")


def _no_links(root, relative):
    return safe_path(root, relative)


def _whitelisted_files(root):
    """Enumerate only explicit files and nonrecursive, artifact-specific globs."""
    root = Path(root).resolve()
    names = set(FIXED_FILES)
    for directory, pattern in FILE_GROUPS:
        folder = _no_links(root, directory)
        names.update(path.relative_to(root).as_posix() for path in folder.glob(pattern))
    for name in sorted(names):
        path = _no_links(root, name)
        if not path.is_file():
            raise InputFailure("COPY_INPUT_MISSING", f"Required copy input is not a file: {name}")
    return sorted(names)


class _Scratch:
    """Every write/delete is checked against this d_tempdir-owned directory."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.parent = common.scratch_parent()
        self._guard_root()

    def _guard_root(self):
        if (self.root == self.parent or not self.root.is_relative_to(self.parent)
                or self.root.resolve() != self.root or not self.root.is_dir()):
            raise InputFailure("SCRATCH_OUTSIDE_TEMP", "Scratch must be a created directory inside the configured temporary parent")
        _no_links(self.parent, self.root.relative_to(self.parent).as_posix())

    def path(self, relative):
        self._guard_root()
        target = _no_links(self.root, relative)
        if not target.resolve().is_relative_to(self.root):
            raise InputFailure("SCRATCH_ESCAPE", "Write target escapes the created temporary copy")
        return target

    def write(self, relative, blob):
        target = self.path(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        self.path(relative).write_bytes(blob)

    def json(self, relative, payload, sidecar=False):
        blob = records.canonical_bytes(payload)
        self.write(relative, blob)
        if sidecar:
            self.write(str(Path(relative).with_suffix(".sha256")).replace("\\", "/"),
                       (records.sha256_hex(blob) + "\n").encode("ascii"))

    def read_json(self, relative):
        return parse_json(self.path(relative).read_bytes())

    def unlink(self, relative):
        self.path(relative).unlink()


@contextmanager
def _temporary_copy(source):
    with common.d_tempdir(prefix="msbd5017-matrix-") as directory:
        box = _Scratch(directory)
        _copy_package(source, box)
        yield box


def _copy_package(source, box):
    source = Path(source).resolve()
    if source == box.root:
        raise InputFailure("COPY_SOURCE_IS_DESTINATION", "Source and scratch must be distinct")
    for relative in _whitelisted_files(source):
        # copyfile copies bytes, never links or directories, and avoids unrelated files.
        target = box.path(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_no_links(source, relative), box.path(relative))


def _choose_run(box):
    entries = box.read_json(MANIFEST)["records"]
    identifiers = [common.validate_identifier(entry["run_id"]) for entry in entries]
    if len(identifiers) != 64 or len(set(identifiers)) != 64:
        raise InputFailure("MATRIX_REQUIRES_FULL_BATCH", "The matrix requires 64 distinct committed runs")
    candidates = []
    for identifier in sorted(identifiers):
        payload = box.read_json(f"results/records/{identifier}.json")
        if payload["strategy"] == "equal_weight_monthly" and payload["stop_loss"] is None:
            candidates.append((Decimal(payload["cost_bps"]), identifier))
    if not candidates:
        raise InputFailure("MATRIX_RUN_UNAVAILABLE", "A monthly equal-weight run without stop-loss is required")
    chosen = min(candidates)[1]
    return chosen, next(identifier for identifier in identifiers if identifier != chosen)


def _specs(run_id, other_id):
    daily = f"results/daily/{run_id}.csv"
    logs = f"results/logs/{run_id}.csv"
    proof = f"merkle/proofs/{run_id}.proof.json"

    def case(identifier, object_id, mutation, detect=(), must_pass=(), mode="replay", observe=()):
        return {"id": identifier, "object": object_id, "mutation": mutation,
                "expected_detection_channels": list(detect), "observed_channels": list(observe),
                "expected_pass_channels": list(must_pass), "mode": mode}

    return [
        case("baseline", "package", "No mutation; exact whitelisted byte copy.", must_pass=LOCAL_CHANNELS),
        case("candidate_nav_tolerance", daily,
             "Independently recompute the selected candidate run, then NAV +4e-10; update its own artifact digest, canonical record and sidecar only.",
             must_pass=LOCAL_CHANNELS, mode="compare"),
        case("committed_nav_tolerance", daily, "The same NAV +4e-10 in committed bytes; do not update any hash.",
             ("integrity",), ("numeric_replay", "validity")),
        *[case(f"log_{kind}", logs, description + " Update the log digest, canonical record and sidecar.",
               ("numeric_replay", "validity")) for kind, description in (
                   ("event", "Replace an empty event with the invalid raw token NA."),
                   ("date", "Duplicate a log date."),
                   ("column", "Swap net_return and nav columns, including their data."),
                   ("flag", "Replace an integer flag with the noninteger token 0.0000000004."))],
        case("incorrect_sibling", proof, "Change one sibling digest.", ("merkle",)),
        case("missing_proof", proof, "Remove the chosen run's proof file.", ("merkle",)),
        case("missing_proof_directory", "merkle/proofs", "Remove the complete proof directory.", ("merkle",)),
        case("truncated_proof", proof, "Remove the last sibling from the proof.", ("structure", "merkle")),
        case("proof_for_another_run", proof, f"Replace this proof with the proof for {other_id}.", ("merkle",)),
        case("proof_count_reduced", "merkle/proofs", "Remove two other proofs, leaving the chosen proof intact.", ("merkle",)),
        case("manifest_record_link", MANIFEST, "Change a record digest link; repair the manifest sidecar only.", ("relationships",)),
        case("tree_leaf_order", TREE, "Swap two leaves and reindex them; retain the original tree levels.", ("merkle",)),
        case("tree_source_link", TREE, "Change the source manifest digest link.", ("relationships",)),
        case("proof_run_id", proof, "Change only the proof run_id metadata to another run.", ("merkle",)),
        *[case(identifier, relative, "Change the local receipt's commitment link; no chain operation.",
               ("relationships",)) for identifier, relative in zip(
                   ("calldata_receipt_link", "digest_receipt_link", "merkle_receipt_link"), RECEIPTS)],
        case("replacement_local", "package",
             "Legitimate selected-run cost change with the same run_id; regenerate both artifacts, record, four summary windows, manifest, tree, all 64 proofs and all three SIMULATED local receipts.",
             observe=LOCAL_CHANNELS),
        case("replacement_fixed_commitment", "package",
             "Repeat the full self-consistent replacement and compare to caller-selected external commitments; receipt rewrites are SIMULATED, not chain evidence.",
             ("external_commitment",), observe=LOCAL_CHANNELS),
    ]


def _different_digest(digest):
    return ("1" if digest[0] == "0" else "0") + digest[1:]


def _csv_blob(rows):
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    return stream.getvalue().encode("utf-8")


def _mutate_csv(box, run_id, kind):
    is_nav = kind in {"candidate_nav_tolerance", "committed_nav_tolerance"}
    relative = f"results/{'daily' if is_nav else 'logs'}/{run_id}.csv"
    rows = list(csv.reader(io.StringIO(box.path(relative).read_text(encoding="utf-8"), newline="")))
    header = rows[0]
    details = {"artifact": relative, "data_row": 0}
    if is_nav:
        index = header.index("nav")
        before = rows[1][index]
        rows[1][index] = f"{Decimal(before) + NAV_DELTA:.10f}"
        details.update(field="nav", before=before, after=rows[1][index], delta=str(NAV_DELTA))
    elif kind == "log_event":
        index = header.index("risk_event")
        position = next(i for i in range(1, len(rows)) if rows[i][index] == "")
        rows[position][index] = "NA"
        details.update(field="risk_event", data_row=position - 1, before="", after="NA")
    elif kind == "log_date":
        details.update(field="Date", data_row=1, before=rows[2][0], after=rows[1][0])
        rows[2][0] = rows[1][0]
    elif kind == "log_column":
        left, right = header.index("net_return"), header.index("nav")
        for row in rows:
            row[left], row[right] = row[right], row[left]
        details.update(field="columns", swapped=["net_return", "nav"])
    elif kind == "log_flag":
        index = header.index("scheduled_rebalance")
        details.update(field="scheduled_rebalance", before=rows[1][index], after="0.0000000004")
        rows[1][index] = "0.0000000004"
    else:
        raise ValueError("Unknown CSV mutation")
    blob = _csv_blob(rows)
    box.write(relative, blob)
    repair = kind != "committed_nav_tolerance"
    if repair:
        record_path = f"results/records/{run_id}.json"
        payload = box.read_json(record_path)
        item = next(item for item in payload["artifacts"] if item["path"] == relative)
        item["sha256"] = records.sha256_hex(blob)
        box.json(record_path, payload, sidecar=True)
    details["own_record_commitments_updated"] = repair
    return details


def _update_summary(box, payload):
    relative = "results/summary.csv"
    reader = csv.DictReader(io.StringIO(box.path(relative).read_text(encoding="utf-8"), newline=""))
    columns, rows = reader.fieldnames, list(reader)
    metric_columns = set().union(*(metrics.keys() for metrics in payload["metrics"].values()))
    if not columns or not ({"run_id", "window", "cost_bps"} | metric_columns).issubset(columns):
        raise InputFailure("SUMMARY_COLUMNS_UNSUPPORTED", "Summary header lacks required run, cost or metric columns")
    seen = []
    for row in rows:
        if row["run_id"] != payload["run_id"]:
            continue
        window = row["window"]
        if window not in payload["metrics"]:
            raise InputFailure("SUMMARY_WINDOW_UNKNOWN", "Summary names an unknown evaluation window")
        seen.append(window)
        row["cost_bps"] = payload["cost_bps"]
        row.update({key: str(value) for key, value in payload["metrics"][window].items()})
    if len(seen) != 4 or set(seen) != set(payload["metrics"]):
        raise InputFailure("SUMMARY_WINDOW_SET", "Exactly four distinct summary windows must be updated")
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    box.write(relative, stream.getvalue().encode("utf-8"))
    return sorted(seen)


def _replace_package(box, run_id):
    box._guard_root()
    relative = f"results/records/{run_id}.json"
    original = box.read_json(relative)
    changed = copy.deepcopy(original)
    changed["cost_bps"] = f"{Decimal(original['cost_bps']) + Decimal('1'):.4f}"
    # reproduce_run delegates to the frozen make_run/engine; no frozen writer is used.
    rebuilt, artifacts = records.reproduce_run(changed, box.path("data"), box.root, with_artifacts=True)
    expected_paths = {f"results/daily/{run_id}.csv", f"results/logs/{run_id}.csv"}
    if (rebuilt["run_id"] != run_id or set(artifacts) != expected_paths
            or rebuilt["metrics"] == original["metrics"]):
        raise InputFailure("REPLACEMENT_NOT_CHANGED", "Replacement must retain run identity and genuinely change metrics")
    for name, blob in artifacts.items():
        box.write(name, blob)
    box.json(relative, rebuilt, sidecar=True)
    windows = _update_summary(box, rebuilt)
    box._guard_root()
    document = manifest.build_manifest(box.root)
    box.json(MANIFEST, document, sidecar=True)
    digest = records.sha256_hex(records.canonical_bytes(document))
    leaves = [{"index": index, "run_id": entry["run_id"], "sha256": entry["sha256"]}
              for index, entry in enumerate(document["records"])]
    if len(leaves) != 64:
        raise InputFailure("REPLACEMENT_BATCH_SIZE", "A replacement must retain all 64 records")
    levels = merkle.build_levels(leaves)
    tree = box.read_json(TREE)
    old_root = tree["root"]
    tree.update(source_manifest_sha256=digest, leaves=leaves, levels=levels,
                root=levels[-1][0], leaf_count=len(leaves), depth=len(levels) - 1,
                generator_sha256=records.sha256_hex(box.path("merkle.py").read_bytes()))
    if tree["root"] == old_root:
        raise InputFailure("REPLACEMENT_ROOT_UNCHANGED", "Replacement did not change the Merkle commitment")
    box.json(TREE, tree)
    for leaf in leaves:
        siblings = merkle.proof_for(levels, leaf["index"])
        if merkle.root_from_proof(leaf["sha256"], leaf["index"], siblings) != tree["root"]:
            raise RuntimeError("Generated proof does not reconstruct the replacement root")
        box.json(f"merkle/proofs/{leaf['run_id']}.proof.json", {
            "schema": "msbd5017.merkle_proof.v1", "run_id": leaf["run_id"],
            "leaf": leaf["sha256"], "index": leaf["index"], "proof": siblings, "root": tree["root"],
        })
    for index, name in enumerate(RECEIPTS):
        receipt = box.read_json(name)
        if index < 2:
            receipt["digest"] = digest
        else:
            receipt.update(root=tree["root"], source_manifest_sha256=digest,
                           leaf_count=len(leaves), depth=len(levels) - 1)
        box.json(name, receipt)
    return {"run_id": run_id, "old_cost_bps": original["cost_bps"], "new_cost_bps": rebuilt["cost_bps"],
            "summary_windows_updated": windows, "records_retained": len(leaves), "proofs_rebuilt": len(leaves),
            "simulated_local_receipt_rewrites": list(RECEIPTS), "chain_state": "not_verified",
            "receipt_notice": "SIMULATED local file rewrites only; no transaction, chain registration or confirmation."}


def _mutate(box, spec, run_id, other_id):
    kind, relative = spec["id"], spec["object"]
    if kind == "baseline":
        return {}
    if kind == "candidate_nav_tolerance":
        record_path = f"results/records/{run_id}.json"
        rebuilt, artifacts = records.reproduce_run(
            box.read_json(record_path), box.path("data"), box.root, with_artifacts=True)
        for name, blob in artifacts.items():
            box.write(name, blob)
        box.json(record_path, rebuilt, sidecar=True)
        return {**_mutate_csv(box, run_id, kind), "candidate_recomputed": True}
    if kind.endswith("nav_tolerance") or kind.startswith("log_"):
        return _mutate_csv(box, run_id, kind)
    if kind.startswith("replacement_"):
        return _replace_package(box, run_id)
    if kind in {"missing_proof", "missing_proof_directory", "proof_count_reduced"}:
        if kind == "missing_proof":
            removed = [relative]
        else:
            removed = [path.relative_to(box.root).as_posix() for path in sorted(box.path("merkle/proofs").glob("*.proof.json"))
                       if kind == "missing_proof_directory" or path.name != f"{run_id}.proof.json"]
            if kind == "proof_count_reduced":
                removed = removed[:2]
        for name in removed:
            box.unlink(name)
        if kind == "missing_proof_directory":
            box.path("merkle/proofs").rmdir()
        return {"removed_files": removed}
    if kind == "proof_for_another_run":
        box.write(relative, box.path(f"merkle/proofs/{other_id}.proof.json").read_bytes())
        return {"substituted_run_id": other_id}
    payload = box.read_json(relative)
    if kind == "incorrect_sibling":
        payload["proof"][0] = _different_digest(payload["proof"][0])
    elif kind == "truncated_proof":
        payload["proof"].pop()
    elif kind == "proof_run_id":
        payload["run_id"] = other_id
    elif kind == "manifest_record_link":
        entry = next(entry for entry in payload["records"] if entry["run_id"] == run_id)
        entry["sha256"] = _different_digest(entry["sha256"])
    elif kind == "tree_leaf_order":
        payload["leaves"][0], payload["leaves"][1] = payload["leaves"][1], payload["leaves"][0]
        for index, leaf in enumerate(payload["leaves"]):
            leaf["index"] = index
    elif kind == "tree_source_link":
        payload["source_manifest_sha256"] = _different_digest(payload["source_manifest_sha256"])
    elif kind in {"calldata_receipt_link", "digest_receipt_link", "merkle_receipt_link"}:
        key = "root" if kind == "merkle_receipt_link" else "digest"
        payload[key] = _different_digest(payload[key])
    else:
        raise ValueError("Unknown matrix case")
    box.json(relative, payload, sidecar=kind == "manifest_record_link")
    return {}


def _measured(rows):
    channels = {}
    for name in sorted({row["channel"] for row in rows}):
        selected = [row for row in rows if row["channel"] == name]
        status = next(status for status in ("error", "fail", "not_run", "not_verified", "pass")
                      if any(row["status"] == status for row in selected))
        channels[name] = {
            "status": status,
            "counts": {status: sum(row["status"] == status for row in selected) for status in sorted(common.STATUSES)},
            "diagnostics": [row for row in selected if row["status"] != "pass"],
        }
        if name == "external_commitment":
            # Retain source provenance even when a later replacement cannot run.
            channels[name]["commitment_evidence"] = selected
    return channels


def _assess(spec, rows):
    # Even an optional-channel execution error prevents credit for a detection.
    if any(row["status"] == "error" for row in rows):
        return "error", "CASE_EXECUTION_ERROR"
    channels = _measured(rows)
    for name in (*spec["expected_detection_channels"], *spec["expected_pass_channels"], *spec["observed_channels"]):
        if name not in channels or channels[name]["status"] in {"not_run", "not_verified"}:
            return "not_run", "CASE_MEASUREMENT_INCOMPLETE"
    for name in spec["observed_channels"]:
        if channels[name]["counts"]["not_run"] or channels[name]["counts"]["not_verified"]:
            return "not_run", "CASE_MEASUREMENT_INCOMPLETE"
    if not spec["expected_detection_channels"] and not spec["observed_channels"]:
        status = verdict(rows)
        if status != "pass":
            return ("not_run" if status == "incomplete" else status), "CASE_UNEXPECTED_LOCAL_RESULT"
    if any(channels[name]["status"] != "fail" for name in spec["expected_detection_channels"]):
        return "fail", "EXPECTED_DETECTION_NOT_OBSERVED"
    if any(channels[name]["status"] != "pass" for name in spec["expected_pass_channels"]):
        return "fail", "EXPECTED_PASS_NOT_OBSERVED"
    if spec["id"] == "replacement_fixed_commitment":
        external = [row for row in rows if row["channel"] == "external_commitment"]
        sources = [row for row in external if row["code"] == "EXTERNAL_SOURCE_RECORDED" and row["status"] == "pass"
                   and row.get("source") and row.get("source_sha256")]
        commitments = [row for row in external if row["field"] in {"manifest", "merkle_root"} and row["required"]]
        if len(sources) != 1 or not commitments or any(
                row["code"] != "EXTERNAL_COMMITMENT_MISMATCH" or row["status"] != "fail"
                or row.get("source") != sources[0]["source"]
                or row.get("source_sha256") != sources[0]["source_sha256"] for row in commitments):
            return "fail", "EXTERNAL_CONTRAST_NOT_ESTABLISHED"
    return "pass", "CASE_MEASUREMENTS_COMPLETE" if spec["observed_channels"] else "CASE_EXPECTATIONS_MET"


def _finish(spec, rows, run_id, details=None, attempted=True, forced=None):
    status, code = forced or _assess(spec, rows)
    channels = _measured(rows)
    actual = sorted(name for name, measurement in channels.items() if measurement["counts"]["fail"])
    result = {**spec, "case_result": status, "code": code, "actual_detection_channels": actual,
              "channel_statuses": channels, "mutation_details": details or {},
              "expectation_rule": "Detection channels must fail, expected-pass channels must pass, and observed channels must complete without a prescribed outcome. Case success is not package validity; errors never satisfy detection.",
              "package_validation_scope": "not_run" if not attempted else (
                  "Complete baseline package; candidate own records/artifacts only" if spec["mode"] == "compare"
                  else "Complete 64-record package, all 64 on-disk proofs, three local receipts"),
              "replay_scope": "not_run" if not attempted else (
                  "Selected-run cross-directory comparison only" if spec["mode"] == "compare"
                  else "Selected-run deterministic replay only; not full-batch replay"),
              "replay_ids": [run_id] if attempted else [], "chain_state": "not_verified",
              "numeric_evidence": [row for row in rows if row["channel"] == "numeric_replay"
                                   and row.get("max_abs_error") is not None and row["max_abs_error"] > 0]}
    row = finding("tamper_matrix", spec["id"], "case_result", status, code,
                  attack_object=spec["object"], mutation=spec["mutation"],
                  expected_detection_channels=spec["expected_detection_channels"],
                  expected_pass_channels=spec["expected_pass_channels"], observed_channels=spec["observed_channels"],
                  actual_detection_channels=actual,
                  channel_statuses={name: value["status"] for name, value in channels.items()},
                  detail=result["expectation_rule"],
                  first_failure=next((item for item in rows if item["status"] in {"error", "fail"}), None)
                  if status != "pass" else None)
    return result, row


def _execution_error(spec, exc, run_id, rows=(), attempted=False):
    error = finding("matrix_execution", spec["id"], "execution", "error", "MATRIX_EXECUTION_ERROR",
                    error_type=type(exc).__name__, error_message=str(exc),
                    detail="The case could not complete; this is not evidence of tampering.")
    return _finish(spec, [*rows, error], run_id, attempted=attempted)


def _execute_case(box, baseline, source, spec, run_id, other_id, pins):
    rows, attempted = [], False
    try:
        details = _mutate(box, spec, run_id, other_id)
        if spec["mode"] == "compare":
            _, local = validate_package(baseline.root)
            rows.extend(local)
            attempted = True
            rows.extend(replay_run(baseline.root, run_id, candidate_root=box.root))
            details["candidate_scope"] = "Selected run recomputed locally before mutation, not another-machine evidence. Derived candidate commitments are not asserted."
        else:
            _, local = validate_package(box.root)
            rows.extend(local)
            attempted = True
            rows.extend(replay_run(box.root, run_id))
        if spec["id"] in {"baseline", "replacement_fixed_commitment"}:
            rows.extend(check_external(box.root, **pins, other_roots=(source, baseline.root)))
        return _finish(spec, rows, run_id, details, attempted)
    except (Exception, SystemExit) as exc:
        return _execution_error(spec, exc, run_id, rows, attempted)


def run_matrix(root: Path, expected_manifest=None, expected_root=None, trust_source=None):
    """Return measured case outcomes; missing external pins make required scope incomplete."""
    cases, findings = [], []
    chosen, temporary_parent = None, None
    pins = {"expected_manifest": expected_manifest, "expected_root": expected_root, "trust_source": trust_source}
    has_pins = expected_manifest is not None or expected_root is not None
    specs = []

    def add(pair):
        case, row = pair
        cases.append(case)
        findings.append(row)

    try:
        temporary_parent = common.scratch_parent()
        source = Path(root).resolve()
        with _temporary_copy(source) as baseline:
            chosen, other = _choose_run(baseline)
            specs = _specs(chosen, other)
            add(_execute_case(baseline, baseline, source, specs[0], chosen, other, pins))
            for spec in specs[1:]:
                if cases[0]["case_result"] != "pass":
                    add(_finish(spec, [], chosen, attempted=False,
                                forced=("not_run", "BASELINE_NOT_PASSED")))
                    continue
                if spec["id"] == "replacement_fixed_commitment" and not has_pins:
                    rows = check_external(baseline.root, **pins, other_roots=(source,))
                    add(_finish(spec, rows, chosen, attempted=False,
                                forced=("not_run", "EXTERNAL_COMMITMENT_CONTRAST_NOT_RUN")))
                    continue
                try:
                    with _temporary_copy(baseline.root) as candidate:
                        pair = _execute_case(candidate, baseline, source, spec, chosen, other, pins)
                    add(pair)
                except (Exception, SystemExit) as exc:
                    add(_execution_error(spec, exc, chosen))
    except (Exception, SystemExit) as exc:
        setup = {"id": "matrix_setup", "object": "package", "mutation": "No mutation; matrix setup or cleanup failed.",
                 "expected_detection_channels": [], "expected_pass_channels": [], "observed_channels": [], "mode": "replay"}
        add(_execution_error(setup, exc, chosen))
    findings.append(finding("chain", "local_receipts", "registration", "not_verified",
                            "OFFLINE_CHAIN_NOT_VERIFIED", required=False,
                            detail="Local receipt consistency and simulated rewrites are not chain evidence."))
    return {"schema": "msbd5017.audit_ext.tamper_matrix.v1", "summary": summarize(findings),
            "findings": findings, "cases": cases,
            "scope": {"scratch_parent": str(temporary_parent) if temporary_parent is not None else None, "network": "not used", "chain_state": "not_verified",
                      "replay_ids": [chosen] if chosen else [], "full_batch_replay_per_case": False,
                      "external_pins_supplied": has_pins,
                      "receipt_notice": "Replacement receipts are SIMULATED local rewrites, never chain-confirmed."}}
