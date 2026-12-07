"""Read-only package validation; candidate Python files are hashed, never imported."""

import csv
import io
import math
import re
from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path

import manifest as manifest_module
import merkle as merkle_module
import records as records_module
from audit_ext.common import InputFailure, finding, safe_path, sha256_file, validate_identifier
from audit_ext.replay import validate_csv
from audit_ext.schema import validate_document

COUNT = 64
DEPTH = 6
MANIFEST = "results/manifest_v1.json"
SUMMARY = "results/summary.csv"
SUMMARY_COLUMNS = [
    "run_id", "strategy", "cost_bps", "execution_lag", "stop_threshold", "cooldown_sessions",
    "window", "start", "end", "total_return", "cagr", "volatility", "sharpe", "max_drawdown",
    "max_drawdown_date", "annual_turnover", "avg_cash", "n_days", "n_rebalances",
    "n_stop_losses", "n_reentries", "calmar",
]
SUMMARY_NUMBERS = {"cost_bps", "stop_threshold", "total_return", "cagr", "volatility", "sharpe",
                   "max_drawdown", "annual_turnover", "avg_cash", "calmar"}
TREE = "merkle/tree_v1.json"
TREE_HASH = "sha256(left || right), leaves in manifest order, no sorting"
CSV_FORMAT_DECLARATION = "csv; utf-8; LF; YYYY-MM-DD; floats 10 d.p.; NAV rebased before first row"
RECEIPTS = {
    "calldata_receipt": "results/anchors/manifest_v1.anchor.json",
    "digest_receipt": "onchain/deployments/sepolia.json",
    "merkle_receipt": "onchain/deployments/sepolia-merkle.json",
}


class _Validation:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.docs = {"records": {}, "manifest": None, "tree": None, "proofs": {}, "receipts": {}}
        self.rows = []
        self.hashes = {}
        self.fingerprints = {}
        self.csv_metadata = {}
        self.order = None
        self.actual_records = {}
        self.levels = None

    def check(self, channel, object_id, field, actual, expected, code):
        ok = actual == expected
        details = {} if ok else {"first_failure": {"actual": actual, "expected": expected}}
        self.rows.append(finding(channel, object_id, field, "pass" if ok else "fail",
                                 code + "_MATCH" if ok else code + "_MISMATCH", **details))
        return ok

    def attempt(self, channel, object_id, field, operation):
        try:
            return operation()
        except InputFailure as exc:
            self.rows.append(finding(channel, object_id, field, "fail", exc.code, message=str(exc)))
        except (FileNotFoundError, NotADirectoryError):
            self.rows.append(finding(channel, object_id, field, "fail", "MISSING_FILE"))
        except IsADirectoryError:
            self.rows.append(finding(channel, object_id, field, "fail", "EXPECTED_REGULAR_FILE"))
        except UnicodeError as exc:
            self.rows.append(finding(channel, object_id, field, "fail", "INVALID_UTF8", message=str(exc)))
        except Exception as exc:
            # A bug, permission problem or unavailable dependency is not evidence of tampering.
            self.rows.append(finding(channel, object_id, field, "error", "VALIDATION_RUNTIME_ERROR",
                                     exception_type=type(exc).__name__, message=str(exc)))
        return None

    def path(self, relative, directory=False):
        target = safe_path(self.root, relative)
        if directory:
            if not target.is_dir():
                raise InputFailure("MISSING_DIRECTORY", f"Missing directory: {relative}")
        elif not target.is_file():
            if target.exists():
                raise InputFailure("EXPECTED_REGULAR_FILE", f"Not a regular file: {relative}")
            raise InputFailure("MISSING_FILE", f"Missing file: {relative}")
        return target

    def digest(self, relative):
        if relative not in self.hashes:
            self.hashes[relative] = sha256_file(self.path(relative))
        return self.hashes[relative]

    def document(self, relative, kind):
        def load():
            raw, rows = validate_document(self.path(relative), kind)
            self.rows.extend(rows)
            return raw
        return self.attempt("structure", relative, kind, load)

    def inventory(self, directory, suffix, expected=None, sidecars=False, channel="relationships"):
        """Check directories explicitly, including files a suffix-only glob would hide."""
        def inspect():
            entries = sorted(self.path(directory, directory=True).iterdir(), key=lambda p: p.name)
            names = {entry.name for entry in entries}
            files = []
            for entry in entries:
                relative = directory + "/" + entry.name
                if self.attempt("structure", relative, "path", lambda p=relative: self.path(p)) is not None:
                    if entry.name.endswith(suffix):
                        files.append(entry.name)
            self.check(channel, directory, "count", len(files), COUNT, "FILE_COUNT")
            if expected is not None:
                wanted = {identifier + suffix for identifier in expected}
                if sidecars:
                    wanted.update(identifier + ".sha256" for identifier in expected)
            else:
                wanted = set(files)
                if sidecars:
                    wanted.update(name.removesuffix(suffix) + ".sha256" for name in files)
            self.check(channel, directory, "file_set", sorted(names), sorted(wanted), "FILE_SET")
            return files
        files = self.attempt("structure", directory, "directory", inspect)
        if files is None:
            self.rows.append(finding(channel, directory, "file_set", "fail", "FILE_SET_UNAVAILABLE"))
        return files or []

    def sidecar(self, relative):
        sidecar = relative.removesuffix(".json") + ".sha256"
        def verify():
            text = self.path(sidecar).read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[0-9a-f]{64}", text) is None:
                raise InputFailure("INVALID_SIDECAR_DIGEST", "Expected a lowercase SHA-256 digest")
            self.check("integrity", sidecar, "sha256", text, self.digest(relative), "SIDECAR_HASH")
        self.attempt("integrity", sidecar, "sha256", verify)

    def manifest_identity(self):
        saved = self.docs["manifest"]
        if saved is None:
            return
        identifiers = [entry["run_id"] for entry in saved["records"]]
        for identifier in identifiers:
            validate_identifier(identifier)
        self.check("relationships", MANIFEST, "n_records", saved["n_records"], COUNT, "MANIFEST_COUNT")
        self.check("relationships", MANIFEST, "records.length", len(identifiers), COUNT, "MANIFEST_COUNT")
        unique = self.check("relationships", MANIFEST, "records.run_id.unique",
                            len(set(identifiers)), len(identifiers), "DUPLICATE_RUN_ID")
        if unique and len(identifiers) == COUNT:
            self.order = identifiers
        self.check("relationships", MANIFEST, "records.order", identifiers, sorted(identifiers),
                   "MANIFEST_ORDER")

    def fingerprint(self, payload, kind, identifier):
        section = payload[kind]
        names = section["files"]
        prefix = "data/" if kind == "data" else ""
        key = (prefix, tuple(names))
        # A cached input tuple has already passed path validation in this call.
        if key not in self.fingerprints:
            for name in names:
                safe_path(self.root, name)
                safe_path(self.root, prefix + name)
        if kind == "code":
            expected = list(records_module.CODE_FILES)
        else:
            tickers = section["tickers"]
            for ticker in tickers:
                if "/" in ticker or "\\" in ticker:
                    raise InputFailure("UNSAFE_DATA_FILENAME", "Ticker labels must be filenames, not paths")
            self.check("relationships", identifier, "data.tickers.unique", len(set(tickers)),
                       len(tickers), "DUPLICATE_TICKER")
            expected = [ticker + ".csv" for ticker in tickers]
            self.check("relationships", identifier, "panel.columns", payload["panel"]["columns"],
                       tickers, "PANEL_TICKER_ORDER")
        if not self.check("relationships", identifier, kind + ".files", names, expected,
                          kind.upper() + "_FILE_LIST"):
            return
        if key not in self.fingerprints:
            for name in names:
                self.path(prefix + name)
            base = self.path("data", directory=True) if prefix else self.root
            self.fingerprints[key] = records_module._fingerprint(base, names)
        self.check("integrity", identifier, kind + ".sha256", section["sha256"],
                   self.fingerprints[key], kind.upper() + "_FINGERPRINT")

    def csv_info(self, relative):
        digest = self.digest(relative)
        if digest not in self.csv_metadata:
            blob = self.path(relative).read_bytes()
            try:
                text = blob.decode("utf-8")
                reader = csv.reader(io.StringIO(text, newline=""), strict=True)
                header = next(reader, [])
                if not header or header[0] != "Date" or len(header) != len(set(header)):
                    raise InputFailure("CSV_HEADER_INVALID", "Expected unique columns beginning with Date")
                rows, first, last = 0, None, None
                for number, row in enumerate(reader, 2):
                    if len(row) != len(header):
                        raise InputFailure("CSV_ROW_SHAPE_INVALID", f"Wrong column count at CSV row {number}")
                    try:
                        parsed = date.fromisoformat(row[0])
                    except ValueError as exc:
                        raise InputFailure("CSV_DATE_INVALID", f"Invalid date at CSV row {number}") from exc
                    if parsed.isoformat() != row[0] or (last is not None and row[0] <= last):
                        raise InputFailure("CSV_DATE_ORDER_INVALID", f"Noncanonical or unordered date at row {number}")
                    first = row[0] if first is None else first
                    last = row[0]
                    rows += 1
                if not rows:
                    raise InputFailure("CSV_EMPTY", "CSV contains no data rows")
            except csv.Error as exc:
                raise InputFailure("CSV_PARSE_FAILED", str(exc)) from exc
            # Check cells under the existing precision policy, not ten-place byte spelling.
            self.rows.extend(validate_csv(blob, relative))
            self.csv_metadata[digest] = {"columns": header, "rows": rows, "start": first, "end": last}
        return self.csv_metadata[digest]

    def artifact(self, payload, item, relative):
        identifier = payload["run_id"]
        self.check("integrity", relative, "sha256", self.digest(relative), item["sha256"], "ARTIFACT_HASH")
        info = self.csv_info(relative)
        for key, actual in info.items():
            self.check("relationships", relative, key, actual, item[key], "CSV_METADATA_" + key.upper())
        is_log = relative.startswith("results/logs/")
        columns = ["Date", "net_return", "nav", "drawdown", "turnover",
                   "scheduled_rebalance" if is_log else "rebalance", "risk_event", "cash"]
        columns += ["weight_" + ticker for ticker in payload["panel"]["columns"]]
        if is_log:
            columns += ["scheduled_target_" + ticker for ticker in payload["panel"]["columns"]]
        self.check("relationships", relative, "columns.spec", info["columns"], columns, "CSV_COLUMNS")
        self.check("relationships", relative, "scope", item["scope"],
                   "full_price_panel" if is_log else "primary_window", "ARTIFACT_SCOPE")
        self.check("relationships", relative, "format.declaration", item["format"],
                   CSV_FORMAT_DECLARATION, "ARTIFACT_FORMAT_DECLARATION")
        if is_log:
            expected = {key: payload["panel"][key] for key in ("rows", "start", "end")}
        else:
            primary = payload["evaluation"]["primary_window"]
            windows = payload["evaluation"]["windows"]
            if primary not in windows or primary not in payload["metrics"]:
                raise InputFailure("PRIMARY_WINDOW_MISSING", f"No primary evaluation/metrics window for {identifier}")
            expected = {"rows": payload["metrics"][primary]["n_days"],
                        "start": windows[primary]["first_session"], "end": windows[primary]["last_session"]}
        for key, value in expected.items():
            self.check("relationships", relative, key + ".record", info[key], value, "ARTIFACT_CONTEXT_" + key.upper())

    def record(self, filename):
        relative = "results/records/" + filename
        file_id = filename.removesuffix(".json")
        validate_identifier(file_id)
        digest = self.attempt("integrity", relative, "sha256", lambda: self.digest(relative))
        if digest is not None:
            self.actual_records[file_id] = digest
        self.sidecar(relative)
        payload = self.document(relative, "record")
        if payload is None:
            return
        identifier = validate_identifier(payload["run_id"])
        self.check("relationships", relative, "run_id", identifier, file_id, "RECORD_FILENAME")
        if identifier in self.docs["records"]:
            raise InputFailure("DUPLICATE_RUN_ID", f"Duplicate record ID: {identifier}")
        self.docs["records"][identifier] = payload
        for kind in ("data", "code"):
            self.attempt("integrity", identifier, kind, lambda k=kind: self.fingerprint(payload, k, identifier))
        wanted = {f"results/daily/{identifier}.csv", f"results/logs/{identifier}.csv"}
        paths = [item["path"] for item in payload["artifacts"]]
        for path in paths:
            safe_path(self.root, path)
        own = self.check("relationships", identifier, "artifacts.paths", sorted(paths), sorted(wanted),
                         "RECORD_ARTIFACT_PATHS")
        if own:
            for item in payload["artifacts"]:
                self.attempt("relationships", item["path"], "csv", lambda i=item: self.artifact(payload, i, i["path"]))

    def summary(self):
        try:
            text = self.path(SUMMARY).read_bytes().decode("utf-8")
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            if next(reader, []) != SUMMARY_COLUMNS:
                raise InputFailure("SUMMARY_HEADER_INVALID", "Summary must have the exact v1 ordered header")
            data = list(reader)
        except csv.Error as exc:
            raise InputFailure("SUMMARY_PARSE_FAILED", str(exc)) from exc
        for number, row in enumerate(data, 2):
            if len(row) != len(SUMMARY_COLUMNS):
                raise InputFailure("SUMMARY_ROW_SHAPE_INVALID", f"Wrong column count at summary row {number}")

        # Mirror frozen run_experiments.summary_rows; never execute candidate generators.
        expected = {}
        for identifier, payload in self.docs["records"].items():
            stop = payload["stop_loss"]
            for window, metrics in payload["metrics"].items():
                span = payload["evaluation"]["windows"][window]
                expected[identifier, window] = {
                    "run_id": identifier, "strategy": payload["strategy"], "cost_bps": payload["cost_bps"],
                    "execution_lag": str(payload["execution_lag"]),
                    "stop_threshold": stop["threshold"] if stop else "",
                    # pandas promotes this nullable integer column to float in the v1 CSV.
                    "cooldown_sessions": f"{stop['cooldown_sessions']}.0" if stop else "",
                    "window": window, "start": span["first_session"], "end": span["last_session"],
                    **{key: str(value) for key, value in metrics.items()},
                }
        pairs = [(row[0], row[6]) for row in data]
        self.check("relationships", SUMMARY, "rows.count", len(data), len(expected), "SUMMARY_ROW_COUNT")
        self.check("relationships", SUMMARY, "rows.unique", len(set(pairs)), len(pairs), "SUMMARY_DUPLICATE_ROW")
        self.check("relationships", SUMMARY, "rows.set", sorted(set(pairs)), sorted(expected), "SUMMARY_ROW_SET")

        def metric_number(token):
            try:
                value = float(token)
                if not math.isfinite(value):
                    raise ValueError("Nonfinite summary number")
                # Reuse the v1 binary-float, half-even six-place metric contract.
                # Normalize only signed zero; CSV metric spelling is not a byte contract.
                rounded = Decimal(records_module._metric(value))
                return abs(rounded) if rounded == 0 else rounded
            except (ValueError, OverflowError, InvalidOperation) as exc:
                raise InputFailure("SUMMARY_NUMBER_INVALID", "Expected a finite number roundable at v1 metric precision") from exc

        for number, (pair, row) in enumerate(zip(pairs, data), 2):
            if pair not in expected:
                continue  # The exact row-set check diagnoses unknown runs/windows.
            for column, token in zip(SUMMARY_COLUMNS, row):
                wanted = expected[pair][column]
                field = f"rows[{number}].{column}"
                if column in SUMMARY_NUMBERS and wanted != "":
                    def numeric_check(value=token, target=wanted, name=field):
                        if target == "nan":
                            self.check("relationships", SUMMARY, name, value, "nan", "SUMMARY_UNDEFINED_METRIC")
                            return
                        # The strict record is already rounded; do not lose digits by re-floating it.
                        recorded = Decimal(target)
                        recorded = abs(recorded) if recorded == 0 else recorded
                        self.check("relationships", SUMMARY, name, f"{metric_number(value):.6f}",
                                   f"{recorded:.6f}", "SUMMARY_NUMBER")
                    self.attempt("relationships", SUMMARY, field, numeric_check)
                else:
                    self.check("relationships", SUMMARY, field, token, wanted, "SUMMARY_FIELD")

    def manifest_links(self):
        saved = self.docs["manifest"]
        if saved is None:
            return
        for key, relative in (("summary", "results/summary.csv"), ("generator", "manifest.py")):
            def linked_file(k=key, name=relative):
                supplied = saved[k]["path"]
                safe_path(self.root, supplied)
                if self.check("relationships", MANIFEST, k + ".path", supplied, name, "MANIFEST_PATH"):
                    self.check("integrity", name, "sha256", self.digest(name), saved[k]["sha256"], "MANIFEST_LINK_HASH")
            self.attempt("relationships", MANIFEST, key, linked_file)
        for entry in saved["records"]:
            identifier = entry["run_id"]
            if identifier not in self.docs["records"]:
                self.rows.append(finding("relationships", identifier, "manifest.record", "fail", "MANIFEST_RECORD_MISSING"))
                continue
            record = self.docs["records"][identifier]
            expected = {"sha256": self.actual_records.get(identifier), "environment": record["environment"],
                        "code_fingerprint_sha256": record["code"]["sha256"],
                        "data_fingerprint_sha256": record["data"]["sha256"]}
            for key, value in expected.items():
                self.check("relationships", identifier, "manifest." + key, entry[key], value, "MANIFEST_RECORD_LINK")
            for kind in ("daily", "logs"):
                relative = f"results/{kind}/{identifier}.csv"
                def artifact_link(k=kind, p=relative, row=entry, run_id=identifier):
                    self.check("integrity", run_id, "manifest." + k + "_csv_sha256", row[k + "_csv_sha256"],
                               self.digest(p), "MANIFEST_ARTIFACT_HASH")
                self.attempt("integrity", identifier, "manifest." + kind, artifact_link)
            for key in ("environment", "code_fingerprint_sha256", "data_fingerprint_sha256"):
                self.check("relationships", identifier, "manifest.shared." + key, entry[key], saved[key], "MANIFEST_SHARED")
        # The legacy helper trusts paths, so all input boundaries must pass first.
        prerequisites = [row for row in self.rows if row["channel"] != "serialization"]
        if self.order is None or any(row["status"] != "pass" for row in prerequisites):
            self.rows.append(finding("relationships", MANIFEST, "legacy_rebuild", "not_run", "MANIFEST_PREREQUISITE_FAILED"))
            return
        try:
            rebuilt = manifest_module.build_manifest(self.root)
        except SystemExit as exc:
            raise InputFailure("MANIFEST_REBUILD_REJECTED", "Frozen manifest builder rejected the local inputs") from exc
        self.check("relationships", MANIFEST, "rebuilt", saved, rebuilt, "MANIFEST_RELATIONSHIPS")

    def tree(self):
        tree = self.docs["tree"]
        if self.order is not None and all(identifier in self.actual_records for identifier in self.order):
            leaves = [{"index": index, "run_id": identifier, "sha256": self.actual_records[identifier]}
                      for index, identifier in enumerate(self.order)]
            self.levels = merkle_module.build_levels(leaves)
        else:
            leaves = None
            self.rows.append(finding("merkle", TREE, "rebuild", "not_run", "MERKLE_INPUTS_INCOMPLETE"))
        if tree is None:
            return
        for key, expected in (("hash", TREE_HASH), ("label", merkle_module.LABEL),
                              ("leaf_count", COUNT), ("depth", DEPTH)):
            self.check("merkle", TREE, key, tree[key], expected, "TREE_" + key.upper())
        self.check("merkle", TREE, "leaves.length", len(tree["leaves"]), COUNT, "TREE_LEAF_COUNT")
        ids = [leaf["run_id"] for leaf in tree["leaves"]]
        self.check("merkle", TREE, "leaves.run_id.unique", len(set(ids)), len(ids), "TREE_DUPLICATE_RUN_ID")
        self.check("merkle", TREE, "levels.length", len(tree["levels"]), DEPTH + 1, "TREE_LEVEL_COUNT")
        self.attempt("relationships", TREE, "source_manifest_sha256", lambda: self.check(
            "relationships", TREE, "source_manifest_sha256", tree["source_manifest_sha256"],
            self.digest(MANIFEST), "TREE_SOURCE_MANIFEST"))
        self.attempt("integrity", TREE, "generator_sha256", lambda: self.check(
            "integrity", TREE, "generator_sha256", tree["generator_sha256"], self.digest("merkle.py"), "TREE_GENERATOR_HASH"))
        if leaves is not None:
            self.check("merkle", TREE, "leaves", tree["leaves"], leaves, "TREE_LEAVES")
            self.check("merkle", TREE, "levels", tree["levels"], self.levels, "TREE_LEVELS")
            self.check("merkle", TREE, "root", tree["root"], self.levels[-1][0], "TREE_ROOT")

    def proof(self, filename):
        relative = "merkle/proofs/" + filename
        identifier = validate_identifier(filename.removesuffix(".proof.json"))
        payload = self.document(relative, "proof")
        if payload is None:
            return
        self.check("merkle", relative, "run_id", payload["run_id"], identifier, "PROOF_FILENAME")
        if payload["run_id"] in self.docs["proofs"]:
            raise InputFailure("DUPLICATE_PROOF_RUN_ID", "More than one proof claims this run ID")
        self.docs["proofs"][payload["run_id"]] = payload
        length_ok = self.check("merkle", relative, "proof.length", len(payload["proof"]), DEPTH, "PROOF_LENGTH")
        if self.order is None or identifier not in self.order:
            self.rows.append(finding("merkle", relative, "run_id.manifest", "fail", "PROOF_ID_NOT_IN_MANIFEST"))
            return
        index = self.order.index(identifier)
        self.check("merkle", relative, "index", payload["index"], index, "PROOF_INDEX")
        actual = self.actual_records.get(identifier)
        if actual is None or self.levels is None:
            self.rows.append(finding("merkle", relative, "inclusion", "not_run", "MERKLE_INPUTS_INCOMPLETE"))
            return
        root = self.levels[-1][0]
        self.check("merkle", relative, "leaf", payload["leaf"], actual, "PROOF_LEAF")
        self.check("merkle", relative, "root", payload["root"], root, "PROOF_ROOT")
        if length_ok:
            computed = merkle_module.root_from_proof(actual, index, payload["proof"])
            self.check("merkle", relative, "inclusion", computed, root, "PROOF_INCLUSION")

    def receipt(self, kind, relative):
        payload = self.document(relative, kind)
        if payload is None:
            return
        self.docs["receipts"][kind] = payload
        self.check("relationships", relative, "chain_id", payload["chain_id"], 11155111, "RECEIPT_CHAIN_ID")
        if kind in {"digest_receipt", "merkle_receipt"}:
            # These generators deploy and register in separate transactions. Same block is valid.
            # This is local receipt consistency, not RPC/chain-order or finality evidence.
            deploy, register = payload["deploy"], payload["register"]
            self.check("relationships", relative, "register.block_number>=deploy.block_number",
                       register["block_number"] >= deploy["block_number"], True, "RECEIPT_LOCAL_BLOCK_ORDER")
            self.check("relationships", relative, "register.tx!=deploy.tx",
                       register["tx"].lower() != deploy["tx"].lower(), True, "RECEIPT_LOCAL_DISTINCT_TX")
        if kind == "calldata_receipt":
            safe_path(self.root, payload["manifest"])
            self.check("relationships", relative, "manifest", payload["manifest"], MANIFEST, "RECEIPT_MANIFEST_PATH")
            self.check("relationships", relative, "status", payload["status"], 1, "RECEIPT_LOCAL_STATUS")
        if kind in {"calldata_receipt", "digest_receipt"}:
            self.attempt("relationships", relative, "digest", lambda: self.check(
                "relationships", relative, "digest", payload["digest"], self.digest(MANIFEST), "RECEIPT_DIGEST"))
        if kind == "digest_receipt":
            self.check("relationships", relative, "label", payload["label"], "msbd5017.manifest.v1", "RECEIPT_LABEL")
            self.check("relationships", relative, "contract", payload["contract"], "DigestRegistry", "RECEIPT_CONTRACT")
        if kind == "merkle_receipt":
            for key, expected in (("leaf_count", COUNT), ("depth", DEPTH), ("label", merkle_module.LABEL),
                                  ("contract", "MerkleRegistry")):
                self.check("relationships", relative, key, payload[key], expected, "RECEIPT_" + key.upper())
            self.attempt("relationships", relative, "source_manifest_sha256", lambda: self.check(
                "relationships", relative, "source_manifest_sha256", payload["source_manifest_sha256"],
                self.digest(MANIFEST), "RECEIPT_SOURCE_MANIFEST"))
            if self.levels is not None:
                self.check("relationships", relative, "root", payload["root"], self.levels[-1][0], "RECEIPT_ROOT")
            else:
                self.rows.append(finding("relationships", relative, "root", "not_run", "MERKLE_INPUTS_INCOMPLETE"))
            if self.docs["tree"] is not None:
                for key in ("root", "leaf_count", "depth", "label", "source_manifest_sha256"):
                    self.check("relationships", relative, "tree." + key, payload[key], self.docs["tree"][key], "RECEIPT_TREE_LINK")

    def run(self):
        self.docs["manifest"] = self.document(MANIFEST, "manifest")
        self.sidecar(MANIFEST)
        self.attempt("relationships", MANIFEST, "identity", self.manifest_identity)
        record_files = self.inventory("results/records", ".json", self.order, sidecars=True)
        self.inventory("results/daily", ".csv", self.order)
        self.inventory("results/logs", ".csv", self.order)
        wanted = {identifier + ".json" for identifier in self.order or []}
        for filename in sorted(set(record_files) | wanted):
            self.attempt("relationships", filename, "record", lambda name=filename: self.record(name))
        self.check("relationships", "results/records", "valid_records", len(self.docs["records"]), COUNT, "VALID_RECORD_COUNT")
        self.attempt("relationships", SUMMARY, "summary", self.summary)
        self.attempt("relationships", MANIFEST, "links", self.manifest_links)
        self.docs["tree"] = self.document(TREE, "tree")
        self.attempt("merkle", TREE, "tree", self.tree)
        proof_files = self.inventory("merkle/proofs", ".proof.json", self.order, channel="merkle")
        wanted = {identifier + ".proof.json" for identifier in self.order or []}
        for filename in sorted(set(proof_files) | wanted):
            self.attempt("merkle", filename, "proof", lambda name=filename: self.proof(name))
        self.check("merkle", "merkle/proofs", "valid_proofs", len(self.docs["proofs"]), COUNT, "VALID_PROOF_COUNT")
        if self.order is not None:
            self.check("merkle", "merkle/proofs", "run_id_set", sorted(self.docs["proofs"]), sorted(self.order), "PROOF_COMPLETE_SET")
        for kind, relative in RECEIPTS.items():
            self.attempt("relationships", relative, kind, lambda k=kind, p=relative: self.receipt(k, p))
        self.rows.append(finding("chain", "local_receipts", "registration", "not_verified",
                                 "OFFLINE_CHAIN_NOT_VERIFIED", required=False,
                                 message="Local receipt consistency only; no RPC, chain registration or finality verification."))
        return self.docs, self.rows


def validate_package(root: Path) -> tuple[dict, list[dict]]:
    """Return schema-valid raw documents and independent findings, with per-call caches."""
    validation = _Validation(root)
    result = validation.attempt("structure", str(root), "package", validation.run)
    return result if result is not None else (validation.docs, validation.rows)
