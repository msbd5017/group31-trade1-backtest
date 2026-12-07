import argparse
import json
import shutil
import sys
from pathlib import Path

import records
from audit_ext.common import EXT_ROOT, PROJECT_ROOT, InputFailure, safe_path, summarize
from audit_ext.provenance import report_provenance
from audit_ext.replay import load_record
from audit_ext.validate import validate_package


def build_candidate(root, output):
    root = Path(root).resolve()
    requested = Path(output)
    relative = requested.relative_to(EXT_ROOT).as_posix() if requested.is_absolute() else requested.as_posix()
    target = safe_path(EXT_ROOT, relative)
    if not target.is_relative_to(EXT_ROOT / "evidence") or target == EXT_ROOT / "evidence" or target.exists():
        raise InputFailure("CANDIDATE_OUTPUT_REFUSED", "Choose a new directory inside audit_ext/evidence")
    docs, checks = validate_package(root)
    if summarize(checks)["required_checks_status"] != "pass":
        raise InputFailure("CANDIDATE_INPUT_INVALID", "The original package must pass local validation before generation")
    engine_hash = records._fingerprint(PROJECT_ROOT, records.CODE_FILES)
    if any(payload["code"]["sha256"] != engine_hash for payload in docs["records"].values()):
        raise InputFailure("CANDIDATE_ENGINE_MISMATCH", "Input records must name the locally imported frozen engine")
    names = set(records.CODE_FILES)
    names.update("data/" + name for record in docs["records"].values() for name in record["data"]["files"])
    target.mkdir(parents=True, exist_ok=False)
    for name in sorted(names):
        source = safe_path(root, name)
        destination = safe_path(target, name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    identifiers = sorted(docs["records"])
    for identifier in identifiers:
        saved, _ = load_record(root, identifier)
        rebuilt, artifacts = records.reproduce_run(saved, root / "data", PROJECT_ROOT, with_artifacts=True)
        for name, blob in artifacts.items():
            path = safe_path(target, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(blob)
        record_path = safe_path(target, f"results/records/{identifier}.json")
        record_path.parent.mkdir(parents=True, exist_ok=True)
        blob = records.canonical_bytes(rebuilt)
        with record_path.open("xb") as stream:
            stream.write(blob)
        with record_path.with_suffix(".sha256").open("x", encoding="ascii", newline="\n") as stream:
            stream.write(records.sha256_hex(blob) + "\n")
    report = {"schema": "msbd5017.audit_ext.candidate_generation.v1", "source_root": str(root),
              "candidate_root": str(target), "run_ids": identifiers, "n_records": len(identifiers),
              "scope": "Locally observed replay; own records/CSV/input fingerprints only, no candidate manifest/tree/chain claim",
              "provenance": report_provenance(module="audit_ext.candidate")}
    with safe_path(target, "generation.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write("\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Replay the frozen batch into a new isolated candidate directory; no network or frozen writes.")
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--output", required=True, help="New directory inside audit_ext/evidence")
    args = parser.parse_args(argv)
    try:
        report = build_candidate(args.root, args.output)
    except (InputFailure, ValueError) as exc:
        print(f"FAIL {getattr(exc, 'code', 'CANDIDATE_OUTPUT_REFUSED')}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({key: report[key] for key in ("candidate_root", "n_records", "scope")}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
