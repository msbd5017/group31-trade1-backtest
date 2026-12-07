import fnmatch
import re
from hashlib import sha256
from pathlib import Path

from audit_ext.common import EXT_ROOT, SECRET_PATTERNS, InputFailure, finding, parse_json, safe_path, sha256_file, summarize
from audit_ext.replay import POLICY, replay_run
from audit_ext.validate import validate_package


def check_external(root, expected_manifest=None, expected_root=None, trust_source=None, other_roots=()):
    root = Path(root).resolve()
    pins = {"manifest": expected_manifest, "merkle_root": expected_root}
    rows = []
    if not any(value is not None for value in pins.values()):
        return [finding("external_commitment", str(root), name, "not_verified", "NO_EXTERNAL_COMMITMENT", required=False)
                for name in pins]
    try:
        if trust_source is None:
            raise InputFailure("TRUST_SOURCE_REQUIRED", "A caller-selected external source file is required")
        source = Path(trust_source).resolve()
        if any(source.is_relative_to(Path(base).resolve()) for base in (root, *other_roots)):
            raise InputFailure("TRUST_SOURCE_INSIDE_PACKAGE", "The trust source must be outside every compared package")
        if any(fnmatch.fnmatch(part.lower(), pattern) for part in source.parts for pattern in SECRET_PATTERNS):
            raise InputFailure("SECRET_PATH_REFUSED", "Secret paths are outside the audit scope")
        source_blob = source.read_bytes()
        text = source_blob.decode("utf-8")
        source_hash = sha256(source_blob).hexdigest()
        for name, value in pins.items():
            if value is None:
                continue
            if not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
                raise InputFailure("INVALID_EXTERNAL_DIGEST", "External commitments must be 64 hexadecimal characters")
            if re.search(r"(?<![0-9a-fA-F])" + re.escape(value) + r"(?![0-9a-fA-F])", text, re.IGNORECASE) is None:
                raise InputFailure("COMMITMENT_NOT_IN_SOURCE", f"The supplied {name} is absent from the source")
    except InputFailure as exc:
        return [finding("external_commitment", str(root), "source", "fail", exc.code, detail=str(exc))]
    except (OSError, UnicodeError) as exc:
        return [finding("external_commitment", str(root), "source", "error", "TRUST_SOURCE_UNREADABLE", error_type=type(exc).__name__)]
    provenance = {"source": str(source), "source_sha256": source_hash,
                  "trust_basis": "Caller-selected external source; its authority is not established by this tool"}
    rows.append(finding("external_commitment", str(root), "source", "pass", "EXTERNAL_SOURCE_RECORDED", **provenance))
    for name, value in pins.items():
        if value is None:
            rows.append(finding("external_commitment", str(root), name, "not_verified", "NO_EXTERNAL_COMMITMENT", required=False))
            continue
        try:
            if name == "manifest":
                actual = sha256_file(safe_path(root, "results/manifest_v1.json"))
            else:
                tree = parse_json(safe_path(root, "merkle/tree_v1.json").read_bytes())
                actual = tree.get("root") if isinstance(tree, dict) else None
            ok = actual == value.lower()
            rows.append(finding("external_commitment", str(root), name, "pass" if ok else "fail",
                                "EXTERNAL_COMMITMENT_MATCH" if ok else "EXTERNAL_COMMITMENT_MISMATCH",
                                expected=value.lower(), actual=actual, **provenance))
        except (FileNotFoundError, InputFailure) as exc:
            rows.append(finding("external_commitment", str(root), name, "fail", "COMMITTED_OBJECT_UNAVAILABLE", error_type=type(exc).__name__))
        except OSError as exc:
            rows.append(finding("external_commitment", str(root), name, "error", "COMMITTED_OBJECT_READ_ERROR", error_type=type(exc).__name__))
    return rows


def audit_package(root, candidate_root=None, expected_manifest=None, expected_root=None, trust_source=None):
    root = Path(root).resolve()
    candidate = Path(candidate_root).resolve() if candidate_root is not None else None
    docs, rows = validate_package(root)
    rows.extend(check_external(root, expected_manifest, expected_root, trust_source,
                               (candidate,) if candidate is not None else ()))
    identifiers = sorted(docs["records"])
    if candidate is not None:
        if candidate == root:
            rows.append(finding("context", str(candidate), "candidate", "fail", "CANDIDATE_MUST_BE_DISTINCT"))
            identifiers = []
        else:
            directory = safe_path(candidate, "results/records")
            actual = {path.stem for path in directory.glob("*.json")} if directory.is_dir() else set()
            ok = actual == set(identifiers) and len(actual) == 64
            rows.append(finding("context", str(candidate), "run_set", "pass" if ok else "fail",
                                "CANDIDATE_RUN_SET_MATCH" if ok else "CANDIDATE_RUN_SET_MISMATCH",
                                missing=sorted(set(identifiers) - actual), extra=sorted(actual - set(identifiers))))
        rows.append(finding("scope", str(candidate), "generation_provenance", "not_verified",
                            "CANDIDATE_GENERATION_NOT_OBSERVED", required=False,
                            detail="Cross-directory comparison does not establish independent execution or another machine"))
    if len(identifiers) != 64:
        rows.append(finding("numeric_replay", str(root), "batch", "not_run", "COMPLETE_RECORD_SET_UNAVAILABLE"))
    for run_id in identifiers:
        rows.extend(replay_run(root, run_id, candidate))
    return {
        "schema": "msbd5017.audit_ext.report.v1",
        "mode": "compare" if candidate is not None else "original",
        "root": str(root), "candidate_root": str(candidate) if candidate is not None else None,
        "precision_policy": {"schema": POLICY["schema"], "sha256": sha256_file(EXT_ROOT / "precision_policy.json")},
        "scope": {"expected_records": 64, "expected_csv_files": 128, "expected_proofs": 64,
                  "expected_receipt_types": 3, "replay_runs_attempted": len(identifiers),
                  "network": "not used", "chain_state": "not_verified",
                  "candidate_scope": "Record, CSV and input/code checks only; no candidate chain or inclusion claim" if candidate else None},
        "summary": summarize(rows), "findings": rows,
    }
