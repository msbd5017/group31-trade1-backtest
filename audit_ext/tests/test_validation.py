"""Offline integration tests using one reversible, explicitly scoped D-drive copy."""

import copy
import csv
import io
import json
import shutil
import socket
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest import mock

import records
from audit_ext import validate
from audit_ext.common import PROJECT_ROOT, d_tempdir, parse_json, sha256_file


DIRECTORIES = ("data", "results/records", "results/daily", "results/logs", "merkle", "onchain/deployments")
FILES = tuple(dict.fromkeys((*records.CODE_FILES, "manifest.py", "merkle.py", "results/summary.csv",
                            "results/manifest_v1.json", "results/manifest_v1.sha256",
                            "results/anchors/manifest_v1.anchor.json")))


def copy_batch(destination):
    """Never copy the whole repository, audit bundle, dependencies or keys."""
    ignored = shutil.ignore_patterns(".git", "node_modules", "__pycache__", "audit_ext", "keys", ".env*",
                                     "*keystore*", "*.key", "*.pem", "*credentials*", "*secrets*", "*.zip")
    for relative in DIRECTORIES:
        shutil.copytree(PROJECT_ROOT / relative, destination / relative, ignore=ignored)
    for relative in FILES:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT_ROOT / relative, target)


class ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = d_tempdir(prefix="msbd5017-validation-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        copy_batch(cls.root)
        cls.source_hashes = {
            path.relative_to(cls.root).as_posix(): sha256_file(PROJECT_ROOT / path.relative_to(cls.root))
            for path in cls.root.rglob("*") if path.is_file()
        }
        manifest = parse_json((cls.root / validate.MANIFEST).read_bytes())
        cls.identifiers = [entry["run_id"] for entry in manifest["records"]]
        cls.first, cls.second = cls.identifiers[:2]
        cls.record = f"results/records/{cls.first}.json"
        cls.proof = f"merkle/proofs/{cls.first}.proof.json"
        cls.other_proof = f"merkle/proofs/{cls.second}.proof.json"
        cls.daily = f"results/daily/{cls.first}.csv"
        cls.logs = f"results/logs/{cls.first}.csv"
        cls.summary_data = list(csv.reader(io.StringIO((cls.root / validate.SUMMARY).read_text(encoding="utf-8"))))
        cls.summary_records = {}
        for identifier in cls.identifiers:
            payload, _ = validate.validate_document(cls.root / f"results/records/{identifier}.json", "record")
            if payload is None:
                raise AssertionError("Frozen fixture record must satisfy the strict schema")
            cls.summary_records[identifier] = payload

    @classmethod
    def tearDownClass(cls):
        after = {relative: sha256_file(PROJECT_ROOT / relative) for relative in cls.source_hashes}
        if after != cls.source_hashes:
            raise AssertionError("Frozen source files changed while running validation tests")

    @contextmanager
    def changed_bytes(self, relative, blob):
        path = self.root / relative
        original = path.read_bytes() if path.exists() else None
        try:
            if blob is None:
                path.unlink()
            else:
                path.write_bytes(blob)
            yield
        finally:
            if original is None:
                if path.exists():
                    path.unlink()
            else:
                path.write_bytes(original)

    @contextmanager
    def changed_json(self, relative, mutate):
        payload = parse_json((self.root / relative).read_bytes())
        mutate(payload)
        with self.changed_bytes(relative, records.canonical_bytes(payload)):
            yield

    @contextmanager
    def hidden_directory(self, relative):
        path = self.root / relative
        hidden = self.root / "hidden-validation-directory"
        path.rename(hidden)
        try:
            yield
        finally:
            hidden.rename(path)

    @staticmethod
    def csv_bytes(rows):
        stream = io.StringIO(newline="")
        csv.writer(stream, lineterminator="\n").writerows(rows)
        return stream.getvalue().encode("utf-8")

    def run_summary(self):
        validation = validate._Validation(self.root)
        validation.docs["records"] = self.summary_records
        validation.attempt("relationships", validate.SUMMARY, "summary", validation.summary)
        return validation.rows

    @contextmanager
    def rehashed_summary(self, blob):
        # Deliberately coherent local hash links; record leaves/root remain frozen.
        saved = parse_json((self.root / validate.MANIFEST).read_bytes())
        saved["summary"]["sha256"] = records.sha256_hex(blob)
        manifest_blob = records.canonical_bytes(saved)
        digest = records.sha256_hex(manifest_blob)
        with ExitStack() as stack:
            stack.enter_context(self.changed_bytes(validate.SUMMARY, blob))
            stack.enter_context(self.changed_bytes(validate.MANIFEST, manifest_blob))
            stack.enter_context(self.changed_bytes("results/manifest_v1.sha256", (digest + "\n").encode("utf-8")))
            stack.enter_context(self.changed_json(validate.TREE, lambda p: p.__setitem__("source_manifest_sha256", digest)))
            for kind, relative in validate.RECEIPTS.items():
                field = "source_manifest_sha256" if kind == "merkle_receipt" else "digest"
                stack.enter_context(self.changed_json(relative, lambda p, key=field: p.__setitem__(key, digest)))
            yield

    def run_validation(self, root=None):
        # Actual network transports and subprocesses must remain unreachable.
        with mock.patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")), \
                mock.patch.object(socket, "socket", side_effect=AssertionError("Network forbidden")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("Subprocess forbidden")):
            return validate.validate_package(self.root if root is None else root)

    def assert_failure(self, rows, code=None, channel=None, field=None):
        errors = [row for row in rows if row["status"] == "error"]
        self.assertEqual(errors, [], errors[:3])
        matches = [row for row in rows if row["status"] == "fail"
                   and (code is None or row["code"] == code)
                   and (channel is None or row["channel"] == channel)
                   and (field is None or row["field"] == field)]
        self.assertTrue(matches, f"No matching failure: {code}, {channel}, {field}")

    def test_clean_frozen_batch_is_read_only_and_offline(self):
        with mock.patch.object(Path, "write_bytes", side_effect=AssertionError("Write forbidden")), \
                mock.patch.object(Path, "write_text", side_effect=AssertionError("Write forbidden")):
            docs, rows = self.run_validation(PROJECT_ROOT)
        self.assertEqual(set(docs), {"records", "manifest", "tree", "proofs", "receipts"})
        self.assertEqual(len(docs["records"]), 64)
        self.assertEqual(len(docs["proofs"]), 64)
        self.assertEqual(set(docs["receipts"]), set(validate.RECEIPTS))
        self.assertTrue(rows)
        self.assertEqual([row for row in rows if row["required"] and row["status"] != "pass"], [])
        chain = [row for row in rows if row["channel"] == "chain"]
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["status"], "not_verified")
        self.assertEqual(chain[0]["code"], "OFFLINE_CHAIN_NOT_VERIFIED")
        self.assertFalse(chain[0]["required"])
        self.assertEqual(sum(row["field"] == "inclusion" and row["status"] == "pass" for row in rows), 64)

    def test_fingerprints_are_deduplicated_and_legacy_builder_is_read_only(self):
        with mock.patch.object(records, "_fingerprint", wraps=records._fingerprint) as fingerprint, \
                mock.patch.object(validate.manifest_module, "build_manifest",
                                  wraps=validate.manifest_module.build_manifest) as builder:
            _, rows = self.run_validation()
        self.assertEqual(fingerprint.call_count, 2)
        builder.assert_called_once_with(self.root.resolve())
        self.assertEqual([row for row in rows if row["required"] and row["status"] != "pass"], [])

    def test_missing_proof_directory_cannot_pass_vacuously(self):
        with self.hidden_directory("merkle/proofs"):
            docs, rows = self.run_validation()
        self.assertEqual(docs["proofs"], {})
        self.assert_failure(rows, "MISSING_DIRECTORY")
        self.assert_failure(rows, "VALID_PROOF_COUNT_MISMATCH", "merkle")
        self.assert_failure(rows, "PROOF_COMPLETE_SET_MISMATCH", "merkle")

    def test_missing_single_proof(self):
        with self.changed_bytes(self.proof, None):
            _, rows = self.run_validation()
        self.assert_failure(rows, "FILE_COUNT_MISMATCH", "merkle")
        self.assert_failure(rows, "PROOF_COMPLETE_SET_MISMATCH", "merkle")

    def test_extra_files_rejected_in_each_artifact_directory(self):
        extras = ["results/records/unexpected.txt", "results/daily/unexpected.csv",
                  "results/logs/unexpected.csv", "merkle/proofs/unexpected.txt"]
        # A single audit validates independent exact inventories for all four directories.
        from contextlib import ExitStack
        with ExitStack() as stack:
            for relative in extras:
                stack.enter_context(self.changed_bytes(relative, b"unexpected\n"))
            _, rows = self.run_validation()
        for relative in extras:
            directory = str(Path(relative).parent).replace("\\", "/")
            self.assertTrue(any(row["object"] == directory and row["code"] == "FILE_SET_MISMATCH"
                                and row["status"] == "fail" for row in rows), directory)
        self.assert_failure(rows)

    def test_missing_record_daily_and_log_are_not_hidden_by_globs(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            for relative in (self.record, self.daily, self.logs):
                stack.enter_context(self.changed_bytes(relative, None))
            _, rows = self.run_validation()
        self.assert_failure(rows, "VALID_RECORD_COUNT_MISMATCH")
        self.assert_failure(rows, "MISSING_FILE")
        self.assertEqual(sum(row["code"] == "FILE_COUNT_MISMATCH" for row in rows), 3)

    def test_wrong_proof_sibling_fails_actual_inclusion(self):
        with self.changed_json(self.proof, lambda p: p["proof"].__setitem__(0, "0" * 64)):
            _, rows = self.run_validation()
        self.assert_failure(rows, "PROOF_INCLUSION_MISMATCH", "merkle")

    def test_truncated_and_malformed_proofs_fail(self):
        for mutation in (lambda p: p["proof"].pop(), lambda p: p["proof"].__setitem__(0, "not-a-hash")):
            with self.subTest(mutation=mutation), self.changed_json(self.proof, mutation):
                _, rows = self.run_validation()
            self.assert_failure(rows)
            self.assertTrue(any(row["status"] == "fail" and row["channel"] in {"structure", "merkle"} for row in rows))

    def test_cross_record_proof_is_not_valid_for_its_filename(self):
        blob = (self.root / self.other_proof).read_bytes()
        with self.changed_bytes(self.proof, blob):
            _, rows = self.run_validation()
        self.assert_failure(rows, "PROOF_FILENAME_MISMATCH", "merkle")
        self.assert_failure(rows, "PROOF_COMPLETE_SET_MISMATCH", "merkle")

    def test_wrong_proof_index_leaf_and_root(self):
        def mutate(payload):
            payload["index"] = 1
            payload["leaf"] = "0" * 64
            payload["root"] = "1" * 64
        with self.changed_json(self.proof, mutate):
            _, rows = self.run_validation()
        for code in ("PROOF_INDEX_MISMATCH", "PROOF_LEAF_MISMATCH", "PROOF_ROOT_MISMATCH"):
            self.assert_failure(rows, code, "merkle")

    def test_tree_leaves_levels_and_links(self):
        def mutate(tree):
            tree["leaves"][0]["sha256"] = "0" * 64
            tree["levels"][0][0] = "0" * 64
            tree["root"] = "0" * 64
            tree["source_manifest_sha256"] = "1" * 64
            tree["generator_sha256"] = "2" * 64
        with self.changed_json(validate.TREE, mutate):
            _, rows = self.run_validation()
        for code in ("TREE_LEAVES_MISMATCH", "TREE_LEVELS_MISMATCH", "TREE_ROOT_MISMATCH",
                     "TREE_SOURCE_MANIFEST_MISMATCH", "TREE_GENERATOR_HASH_MISMATCH"):
            self.assert_failure(rows, code)

    def test_tree_declared_spec_is_enforced(self):
        def mutate(tree):
            tree["hash"] = "sha256(sorted children)"
            tree["label"] = "different.label"
            tree["depth"] = 5
            tree["leaf_count"] = 32
        with self.changed_json(validate.TREE, mutate):
            _, rows = self.run_validation()
        self.assert_failure(rows)
        self.assertTrue(any(row["status"] == "fail" and row["channel"] in {"structure", "merkle"} for row in rows))

    def test_manifest_record_and_summary_generator_links(self):
        def mutate(saved):
            saved["records"][0]["sha256"] = "0" * 64
            saved["summary"]["sha256"] = "0" * 64
            saved["generator"]["sha256"] = "0" * 64
        with self.changed_json(validate.MANIFEST, mutate):
            _, rows = self.run_validation()
        self.assert_failure(rows, "MANIFEST_RECORD_LINK_MISMATCH")
        self.assert_failure(rows, "MANIFEST_LINK_HASH_MISMATCH")

    def test_summary_exact_header_and_malformed_input_are_failures(self):
        missing_header = copy.deepcopy(self.summary_data)
        missing_header[0].pop()
        reordered_header = copy.deepcopy(self.summary_data)
        reordered_header[0][0], reordered_header[0][1] = reordered_header[0][1], reordered_header[0][0]
        extra_header = copy.deepcopy(self.summary_data)
        extra_header[0].append("unexpected")
        wrong_width = copy.deepcopy(self.summary_data)
        wrong_width[1].pop()
        extra_cell = copy.deepcopy(self.summary_data)
        extra_cell[1].append("unexpected")
        cases = ((b"not,a,summary\n", "SUMMARY_HEADER_INVALID"),
                 (self.csv_bytes(missing_header), "SUMMARY_HEADER_INVALID"),
                 (self.csv_bytes(reordered_header), "SUMMARY_HEADER_INVALID"),
                 (self.csv_bytes(extra_header), "SUMMARY_HEADER_INVALID"),
                 (self.csv_bytes(wrong_width), "SUMMARY_ROW_SHAPE_INVALID"),
                 (self.csv_bytes(extra_cell), "SUMMARY_ROW_SHAPE_INVALID"),
                 (self.csv_bytes(self.summary_data[:1]) + b'"unterminated', "SUMMARY_PARSE_FAILED"),
                 (b"\xff", "INVALID_UTF8"))
        for blob, code in cases:
            with self.subTest(code=code, blob=blob[:30]), self.changed_bytes(validate.SUMMARY, blob):
                rows = self.run_summary()
            self.assert_failure(rows, code)

    def test_summary_requires_full_unique_run_window_set(self):
        cases = []
        for column in ("run_id", "window"):
            data = copy.deepcopy(self.summary_data)
            data[1][data[0].index(column)] = "unknown"
            cases.append((column, data, "SUMMARY_ROW_SET_MISMATCH"))
        duplicate = copy.deepcopy(self.summary_data)
        duplicate[2] = duplicate[1][:]
        cases.append(("duplicate", duplicate, "SUMMARY_DUPLICATE_ROW_MISMATCH"))
        missing = copy.deepcopy(self.summary_data)
        missing.pop()
        cases.append(("missing", missing, "SUMMARY_ROW_SET_MISMATCH"))
        extra = copy.deepcopy(self.summary_data)
        extra.append(extra[1][:])
        extra[-1][0] = "unknown"
        cases.append(("extra", extra, "SUMMARY_ROW_SET_MISMATCH"))
        for name, data, code in cases:
            with self.subTest(case=name), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                rows = self.run_summary()
            self.assert_failure(rows, code)
            if name in {"missing", "extra"}:
                self.assert_failure(rows, "SUMMARY_ROW_COUNT_MISMATCH")
            if name == "duplicate":
                self.assert_failure(rows, "SUMMARY_ROW_SET_MISMATCH")

    def test_summary_all_metrics_config_dates_and_counts_match_records(self):
        mutations = {
            "strategy": "equal_weight_monthly", "cost_bps": "1.0", "execution_lag": "2",
            "start": "2014-01-03", "end": "2025-12-29", "max_drawdown_date": "2020-02-30",
            "n_days": "3017.0", "n_rebalances": "1", "n_stop_losses": "1", "n_reentries": "1",
            "total_return": "3.6", "cagr": "0.1", "volatility": "0.1", "sharpe": "0.1",
            "max_drawdown": "-0.1", "annual_turnover": "0.1", "avg_cash": "0.1", "calmar": "0.1",
            "stop_threshold": "0.2", "cooldown_sessions": "21.0",
        }
        for column, value in mutations.items():
            data = copy.deepcopy(self.summary_data)
            index = data[0].index(column)
            position = 5 if column in {"stop_threshold", "cooldown_sessions"} else 1
            data[position][index] = value
            with self.subTest(column=column), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                rows = self.run_summary()
            code = "SUMMARY_NUMBER_MISMATCH" if column in validate.SUMMARY_NUMBERS else "SUMMARY_FIELD_MISMATCH"
            self.assert_failure(rows, code, field=f"rows[{position + 1}].{column}")
        # Nullable config cells and counts retain the generator's exact representation.
        for position, column, value in ((1, "stop_threshold", "0"), (1, "cooldown_sessions", "0"),
                                        (5, "cooldown_sessions", "20"), (1, "execution_lag", "1.0")):
            data = copy.deepcopy(self.summary_data)
            data[position][data[0].index(column)] = value
            with self.subTest(column=column, value=value), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                rows = self.run_summary()
            self.assert_failure(rows, "SUMMARY_FIELD_MISMATCH")

    def test_summary_nonfinite_and_unroundable_numbers_are_input_failures(self):
        for token in ("", "nan", "NaN", "inf", "-inf", "1e309", "1e308", "bad"):
            data = copy.deepcopy(self.summary_data)
            data[1][data[0].index("sharpe")] = token
            with self.subTest(token=token), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                rows = self.run_summary()
            self.assert_failure(rows, "SUMMARY_NUMBER_INVALID", field="rows[2].sharpe")

    def test_summary_preserves_explicit_undefined_metric(self):
        fixtures = copy.deepcopy(self.summary_records)
        window = self.summary_data[1][6]
        fixtures[self.first]["metrics"][window]["sharpe"] = "nan"
        for token, expected in (("nan", True), ("NaN", False), ("", False), ("0", False)):
            data = copy.deepcopy(self.summary_data)
            data[1][data[0].index("sharpe")] = token
            with self.subTest(token=token), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                validation = validate._Validation(self.root)
                validation.docs["records"] = fixtures
                validation.attempt("relationships", validate.SUMMARY, "summary", validation.summary)
            failed = [row for row in validation.rows if row["required"] and row["status"] != "pass"]
            self.assertEqual(not failed, expected)
            if not expected:
                self.assert_failure(validation.rows, "SUMMARY_UNDEFINED_METRIC_MISMATCH")

    def test_summary_uses_v1_half_even_rounding_without_rerounding_records(self):
        cases = (("0.0078125", "0.007812", True), ("0.0234375", "0.023438", True),
                 ("10000000000000000.0", "10000000000000000.123456", False))
        for token, recorded, passes in cases:
            data = copy.deepcopy(self.summary_data)
            data[1][data[0].index("sharpe")] = token
            fixtures = dict(self.summary_records)
            fixtures[self.first] = copy.deepcopy(fixtures[self.first])
            fixtures[self.first]["metrics"][data[1][6]]["sharpe"] = recorded
            with self.subTest(token=token), self.changed_bytes(validate.SUMMARY, self.csv_bytes(data)):
                validation = validate._Validation(self.root)
                validation.docs["records"] = fixtures
                validation.attempt("relationships", validate.SUMMARY, "summary", validation.summary)
            if passes:
                self.assertEqual([row for row in validation.rows if row["required"] and row["status"] != "pass"], [])
            else:
                self.assert_failure(validation.rows, "SUMMARY_NUMBER_MISMATCH", field="rows[2].sharpe")

    def test_rehashed_bad_summary_fails_even_with_original_root_only_pin(self):
        from audit_ext.audit import check_external
        data = copy.deepcopy(self.summary_data)
        data[1][data[0].index("sharpe")] = "0.123456"
        blobs = (b"not,a,summary\n", self.csv_bytes(data))
        original_root = parse_json((self.root / validate.TREE).read_bytes())["root"]
        with d_tempdir(prefix="msbd5017-summary-pin-") as external:
            source = Path(external) / "root-pin.txt"
            source.write_text(original_root, encoding="utf-8")
            for blob in blobs:
                with self.subTest(blob=blob[:30]), self.rehashed_summary(blob):
                    # The frozen hash-only builder accepts this coherent rewrite.
                    self.assertEqual(validate.manifest_module.build_manifest(self.root),
                                     parse_json((self.root / validate.MANIFEST).read_bytes()))
                    _, rows = self.run_validation()
                    pins = check_external(self.root, expected_root=original_root, trust_source=source)
                self.assert_failure(rows)
                self.assertTrue(any(row["status"] == "fail" and row["code"].startswith("SUMMARY_") for row in rows))
                self.assertEqual([row for row in rows if row["channel"] in {"integrity", "merkle"}
                                  and row["required"] and row["status"] != "pass"], [])
                self.assertEqual([row for row in pins if row["required"] and row["status"] != "pass"], [])
                self.assertTrue(any(row["field"] == "merkle_root" and row["code"] == "EXTERNAL_COMMITMENT_MATCH"
                                    for row in pins))

    def test_summary_accepts_raw_floats_six_place_equivalence_and_signed_zero(self):
        data = copy.deepcopy(self.summary_data)
        for row in data[1:]:
            for column in validate.SUMMARY_NUMBERS:
                index = data[0].index(column)
                if row[index]:
                    row[index] = str(float(row[index]))
        data[1][data[0].index("sharpe")] = "0.8188211"
        data[1][data[0].index("annual_turnover")] = "-0"
        data[1][data[0].index("total_return")] = "3.567044e0"
        data[1:] = reversed(data[1:])  # Row order is not a v1 summary relationship contract.
        with self.rehashed_summary(self.csv_bytes(data)):
            _, rows = self.run_validation()
        self.assertEqual([row for row in rows if row["required"] and row["status"] != "pass"], [])
        self.assertTrue(any(row["field"] == "rows.count" and row["code"] == "SUMMARY_ROW_COUNT_MATCH"
                            for row in rows))

    def test_duplicate_manifest_ids_and_reordered_identity(self):
        mutations = (lambda p: p["records"].__setitem__(1, copy.deepcopy(p["records"][0])),
                     lambda p: p["records"].reverse())
        for mutate in mutations:
            with self.subTest(mutation=mutate), self.changed_json(validate.MANIFEST, mutate):
                _, rows = self.run_validation()
            self.assert_failure(rows)
            self.assertTrue(any(row["status"] == "fail" and row["channel"] in {"structure", "relationships"} for row in rows))

    def test_duplicate_record_id_is_rejected(self):
        relative = f"results/records/{self.second}.json"
        with self.changed_json(relative, lambda p: p.__setitem__("run_id", self.first)):
            _, rows = self.run_validation()
        self.assert_failure(rows, "RECORD_FILENAME_MISMATCH")
        self.assert_failure(rows, "DUPLICATE_RUN_ID")

    def test_receipt_local_links_without_claiming_chain_verification(self):
        from contextlib import ExitStack
        mutations = {
            "calldata_receipt": lambda p: p.__setitem__("digest", "0" * 64),
            "digest_receipt": lambda p: p.__setitem__("digest", "1" * 64),
            "merkle_receipt": lambda p: p.update(root="2" * 64, source_manifest_sha256="3" * 64),
        }
        with ExitStack() as stack:
            for kind, mutate in mutations.items():
                stack.enter_context(self.changed_json(validate.RECEIPTS[kind], mutate))
            _, rows = self.run_validation()
        self.assert_failure(rows, "RECEIPT_DIGEST_MISMATCH")
        self.assert_failure(rows, "RECEIPT_ROOT_MISMATCH")
        self.assert_failure(rows, "RECEIPT_SOURCE_MANIFEST_MISMATCH")
        self.assertEqual([row["status"] for row in rows if row["channel"] == "chain"], ["not_verified"])

    def test_receipt_chain_and_label_spec(self):
        relative = validate.RECEIPTS["digest_receipt"]
        with self.changed_json(relative, lambda p: p.update(chain_id=1, label="wrong.label")):
            _, rows = self.run_validation()
        self.assert_failure(rows)

    def run_receipt(self, kind):
        validation = validate._Validation(self.root)
        tree = parse_json((self.root / validate.TREE).read_bytes())
        validation.docs["tree"] = tree
        validation.levels = tree["levels"]
        relative = validate.RECEIPTS[kind]
        validation.attempt("relationships", relative, kind, lambda: validation.receipt(kind, relative))
        return validation.rows

    def test_registry_receipts_reject_registration_before_deployment(self):
        for kind in ("digest_receipt", "merkle_receipt"):
            relative = validate.RECEIPTS[kind]
            with self.subTest(kind=kind), self.changed_json(
                    relative, lambda p: p["register"].__setitem__("block_number", p["deploy"]["block_number"] - 1)):
                rows = self.run_receipt(kind)
            self.assert_failure(rows)
            # The schema owner may enforce the same rule structurally.
            self.assertTrue(any(row["status"] == "fail" and row["code"] in {
                "SCHEMA_VALIDATION_FAILED", "RECEIPT_LOCAL_BLOCK_ORDER_MISMATCH",
            } for row in rows))
            self.assertFalse(any(row["channel"] == "chain" and row["status"] == "pass" for row in rows))

    def test_registry_receipts_require_case_insensitively_distinct_transactions(self):
        for kind in ("digest_receipt", "merkle_receipt"):
            for mixed_case in (False, True):
                def mutate(payload):
                    tx = payload["deploy"]["tx"]
                    payload["register"]["tx"] = "0x" + tx[2:].upper() if mixed_case else tx
                with self.subTest(kind=kind, mixed_case=mixed_case), self.changed_json(validate.RECEIPTS[kind], mutate):
                    rows = self.run_receipt(kind)
                self.assert_failure(rows)
                self.assertTrue(any(row["status"] == "fail" and row["code"] in {
                    "SCHEMA_VALIDATION_FAILED", "RECEIPT_LOCAL_DISTINCT_TX_MISMATCH",
                } for row in rows))

    def test_registry_receipts_allow_separate_transactions_in_same_block(self):
        for kind in ("digest_receipt", "merkle_receipt"):
            with self.subTest(kind=kind), self.changed_json(
                    validate.RECEIPTS[kind], lambda p: p["register"].__setitem__("block_number", p["deploy"]["block_number"])):
                rows = self.run_receipt(kind)
            self.assertEqual([row for row in rows if row["required"] and row["status"] != "pass"], [])
            self.assertTrue(any(row["code"] == "RECEIPT_LOCAL_BLOCK_ORDER_MATCH" for row in rows))
            self.assertTrue(any(row["code"] == "RECEIPT_LOCAL_DISTINCT_TX_MATCH" for row in rows))
            self.assertFalse(any(row["channel"] == "chain" for row in rows))

    def test_receipt_whitespace_is_not_forced_canonical(self):
        relative = validate.RECEIPTS["calldata_receipt"]
        payload = parse_json((self.root / relative).read_bytes())
        with self.changed_bytes(relative, json.dumps(payload, indent=4).encode("utf-8") + b"\n\n"):
            _, rows = self.run_validation()
        self.assertEqual([row for row in rows if row["required"] and row["status"] != "pass"], [])

    def test_unsafe_artifact_path_never_reaches_legacy_helper(self):
        with self.changed_json(self.record, lambda p: p["artifacts"][0].__setitem__("path", "../outside.csv")), \
                mock.patch.object(validate.manifest_module, "build_manifest") as builder:
            _, rows = self.run_validation()
        builder.assert_not_called()
        self.assert_failure(rows)

    def test_unsafe_data_code_and_manifest_paths_are_refused(self):
        cases = ((self.record, lambda p: p["data"]["files"].__setitem__(0, "../SPY.csv")),
                 (self.record, lambda p: p["code"]["files"].__setitem__(0, "D:/outside.py")),
                 (validate.MANIFEST, lambda p: p["summary"].__setitem__("path", "../summary.csv")))
        for relative, mutate in cases:
            with self.subTest(relative=relative, mutation=mutate), self.changed_json(relative, mutate), \
                    mock.patch.object(validate.manifest_module, "build_manifest") as builder:
                _, rows = self.run_validation()
            builder.assert_not_called()
            self.assert_failure(rows)

    def test_code_file_and_ticker_order_must_match(self):
        def mutate(payload):
            payload["code"]["files"].pop()
            payload["data"]["files"].reverse()
        with self.changed_json(self.record, mutate):
            _, rows = self.run_validation()
        self.assert_failure(rows)
        # These are relationships, unless the structural model already rejects them.
        self.assertTrue(any(row["status"] == "fail" and row["channel"] in {"structure", "relationships"} for row in rows))

    def test_sidecar_and_csv_bytes_changes(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(self.changed_bytes(self.record.removesuffix(".json") + ".sha256", b"0" * 64 + b"\n"))
            stack.enter_context(self.changed_bytes("results/manifest_v1.sha256", b"1" * 64 + b"\n"))
            for relative in (self.daily, self.logs):
                blob = (self.root / relative).read_bytes().replace(b"0.0000000000", b"0.0000000001", 1)
                stack.enter_context(self.changed_bytes(relative, blob))
            _, rows = self.run_validation()
        self.assert_failure(rows, "SIDECAR_HASH_MISMATCH", "integrity")
        self.assert_failure(rows, "ARTIFACT_HASH_MISMATCH", "integrity")
        self.assert_failure(rows, "MANIFEST_ARTIFACT_HASH_MISMATCH", "integrity")

    def test_actual_record_bytes_drive_merkle_not_claimed_digests(self):
        payload = parse_json((self.root / self.record).read_bytes())
        payload["metrics"]["full"]["sharpe"] = "0.123456"
        with self.changed_bytes(self.record, records.canonical_bytes(payload)):
            _, rows = self.run_validation()
        self.assert_failure(rows, "SIDECAR_HASH_MISMATCH")
        self.assert_failure(rows, "TREE_ROOT_MISMATCH")
        self.assert_failure(rows, "PROOF_LEAF_MISMATCH")
        self.assert_failure(rows, "PROOF_INCLUSION_MISMATCH")

    def test_csv_metadata_columns_rowcount_and_dates(self):
        def mutate(payload):
            artifact = payload["artifacts"][0]
            artifact["rows"] += 1
            artifact["start"] = "2014-01-03"
            artifact["end"] = "2025-12-29"
            artifact["columns"][1] = "wrong_column"
        with self.changed_json(self.record, mutate):
            _, rows = self.run_validation()
        for field in ("COLUMNS", "ROWS", "START", "END"):
            self.assert_failure(rows, "CSV_METADATA_" + field + "_MISMATCH", "relationships")

    def test_malformed_csv_is_a_failure_not_runtime_error(self):
        with self.changed_bytes(self.logs, b"Date,value\n2005-01-03,1,extra\n"):
            _, rows = self.run_validation()
        self.assert_failure(rows, "CSV_ROW_SHAPE_INVALID")

    def test_csv_cells_use_precision_policy_content_checks(self):
        cases = (("net_return", "nan", "NONFINITE_OR_MISSING_SEQUENCE"),
                 ("nav", "inf", "NONFINITE_OR_MISSING_SEQUENCE"),
                 ("cash", "", "NONFINITE_OR_MISSING_SEQUENCE"),
                 ("weight_SPY", "bad", "NONFINITE_OR_MISSING_SEQUENCE"),
                 ("rebalance", "1.0", "INVALID_INTEGER_FLAG"),
                 ("rebalance", "2", "INVALID_INTEGER_FLAG"),
                 ("risk_event", "NA", "INVALID_EVENT"))
        original = list(csv.reader(io.StringIO((self.root / self.daily).read_text(encoding="utf-8"))))
        for column, token, code in cases:
            data = copy.deepcopy(original)
            data[1][data[0].index(column)] = token
            with self.subTest(column=column, token=token), self.changed_bytes(self.daily, self.csv_bytes(data)):
                validation = validate._Validation(self.root)
                validation.attempt("relationships", self.daily, "csv", lambda: validation.csv_info(self.daily))
            self.assert_failure(validation.rows, code, "validity", column)

    def test_csv_format_is_only_a_declaration_not_lexical_validation(self):
        data = list(csv.reader(io.StringIO((self.root / self.daily).read_text(encoding="utf-8"))))
        data[1][data[0].index("net_return")] = str(float(data[1][data[0].index("net_return")]) + 1e-12)
        data[1][data[0].index("weight_SPY")] = "1e0"
        data[1][data[0].index("cash")] = "-0"
        self.assertEqual(data[1][data[0].index("risk_event")], "")
        blob = self.csv_bytes(data).replace(b"\n", b"\r\n")
        payload = self.summary_records[self.first]
        item = copy.deepcopy(next(item for item in payload["artifacts"] if item["path"] == self.daily))
        item["sha256"] = records.sha256_hex(blob)
        with self.changed_bytes(self.daily, blob):
            validation = validate._Validation(self.root)
            validation.attempt("relationships", self.daily, "csv", lambda: validation.artifact(payload, item, self.daily))
        self.assertEqual([row for row in validation.rows if row["required"] and row["status"] != "pass"], [])
        self.assertTrue(any(row["field"] == "format.declaration" and row["code"] == "ARTIFACT_FORMAT_DECLARATION_MATCH"
                            for row in validation.rows))

    def test_data_and_code_are_hashed_not_executed(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(self.changed_bytes("prices.py", b"raise RuntimeError('must not execute candidate code')\n"))
            data = "data/SPY.csv"
            stack.enter_context(self.changed_bytes(data, (self.root / data).read_bytes() + b"\n"))
            _, rows = self.run_validation()
        self.assert_failure(rows, "DATA_FINGERPRINT_MISMATCH")
        self.assert_failure(rows, "CODE_FINGERPRINT_MISMATCH")

    def test_missing_receipt_and_malformed_json_fail(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(self.changed_bytes(validate.RECEIPTS["digest_receipt"], None))
            stack.enter_context(self.changed_bytes(self.proof, b"{bad json"))
            _, rows = self.run_validation()
        self.assert_failure(rows, "MISSING_FILE")
        self.assert_failure(rows, channel="structure")

    def test_duplicate_json_keys_and_noncanonical_record(self):
        original = (self.root / self.record).read_bytes()
        duplicate = original[:-1] + b',"run_id":"duplicate"}'
        with self.changed_bytes(self.record, duplicate):
            _, rows = self.run_validation()
        self.assert_failure(rows, "DUPLICATE_JSON_KEY", "serialization")
        with self.changed_bytes(self.record, original + b"\n"):
            docs, rows = self.run_validation()
        self.assertIn(self.first, docs["records"])
        self.assert_failure(rows, channel="serialization")

    def test_unexpected_runtime_exception_is_error_not_detected_tamper(self):
        with mock.patch.object(records, "_fingerprint", side_effect=RuntimeError("injected validator failure")):
            _, rows = self.run_validation()
        errors = [row for row in rows if row["status"] == "error"]
        self.assertTrue(errors)
        self.assertTrue(all(row["code"] == "VALIDATION_RUNTIME_ERROR" for row in errors))
        self.assertFalse(any(row["code"] in {"DATA_FINGERPRINT_MISMATCH", "CODE_FINGERPRINT_MISMATCH"} for row in rows))


if __name__ == "__main__":
    unittest.main()
