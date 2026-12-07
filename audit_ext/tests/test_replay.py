import copy
import csv
import io
import json
import shutil
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import records
import test_audit
from audit_ext.common import InputFailure, compare_snapshots, d_tempdir, parse_json, protected_snapshot, safe_path, verdict, scratch_parent
from audit_ext.replay import ATOL, POLICY, RTOL, compare_csv, compare_values, replay_run, validate_csv


def blob(column, values, dates=None):
    dates = dates or [f"2020-01-{i + 2:02d}" for i in range(len(values))]
    return (f"Date,{column}\n" + "".join(f"{day},{value}\n" for day, value in zip(dates, values))).encode()


def select(rows, channel, field=None):
    return [row for row in rows if row["channel"] == channel and (field is None or row["field"] == field)]


@contextmanager
def synthetic():
    case = test_audit.AuditTests("test_record_and_both_logs_replay")
    with patch.object(tempfile, "tempdir", str(scratch_parent())):
        try:
            case.setUp()
            yield case
        finally:
            case.doCleanups()


class PrecisionTests(unittest.TestCase):
    def test_policy_matches_frozen_constants(self):
        self.assertEqual((RTOL, ATOL), (1e-9, 1e-9))
        self.assertEqual(POLICY["legacy"]["float_reference"], "rebuilt")

    def test_zero_tolerance_boundary(self):
        for value, expected in (("0.0000000009", "pass"), ("0.0000000010", "pass"), ("0.0000000011", "fail")):
            with self.subTest(value=value):
                row = select(compare_csv(blob("nav", [value]), blob("nav", ["0.0"]), "case"), "numeric_replay", "nav")[0]
                self.assertEqual(row["status"], expected)
                self.assertEqual(row["allowed_threshold"], 1e-9)

    def test_relative_tolerance_and_reference(self):
        for saved, rebuilt, expected in (("0.000000002", "0.0", "fail"), ("3.000000002", "3.0", "pass"),
                                          ("1000000.0005", "1000000.0", "pass"), ("-3.000000002", "-3.0", "pass")):
            with self.subTest(rebuilt=rebuilt):
                row = select(compare_csv(blob("nav", [saved]), blob("nav", [rebuilt]), "case"), "numeric_replay", "nav")[0]
                self.assertEqual(row["status"], expected)
                self.assertEqual(row["allowed_threshold"], 1e-9 + 1e-9 * abs(float(rebuilt)))

    def test_first_failure_is_not_max_error_location(self):
        rows = compare_csv(blob("nav", ["0.000000002", "1000000.0005"]), blob("nav", ["0.0", "1000000.0"]), "case")
        row = select(rows, "numeric_replay", "nav")[0]
        self.assertEqual(row["first_failure"]["position"], 0)
        self.assertEqual(row["first_failure"]["date"], "2020-01-02")
        self.assertEqual(row["max_error_location"]["position"], 1)
        self.assertGreater(row["allowed_threshold"], row["first_failure"]["allowed_threshold"])

    def test_half_even_uses_original_formatter(self):
        self.assertEqual(records._metric(0.0078125), "0.007812")
        self.assertEqual(records._metric(0.0234375), "0.023438")
        self.assertEqual(records._metric(0.0000005), "0.000000")

    def test_metric_signed_zero_preserved(self):
        self.assertEqual(records._metric(-0.0), "-0.000000")
        self.assertEqual(verdict(compare_values("-0.000000", "0.000000", "metric")), "fail")

    def test_metric_nonfinite_preserved(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            self.assertEqual(records._metric(value), "nan")
        self.assertEqual(verdict(compare_values("nan", "nan", "metric")), "pass")

    def test_sequence_signed_zero_equal(self):
        rows = compare_csv(blob("nav", ["-0.0000000000"]), blob("nav", ["0.0000000000"]), "case")
        self.assertEqual(verdict(rows), "pass")

    def test_nonfinite_legacy_and_validity_separate(self):
        for value in ("nan", "inf", "-inf", ""):
            with self.subTest(value=value):
                rows = compare_csv(blob("nav", [value]), blob("nav", [value]), "case")
                self.assertEqual(verdict(select(rows, "legacy_replay")), "pass")
                self.assertEqual(verdict(select(rows, "validity")), "fail")
                json.dumps(rows, allow_nan=False)

    def test_different_bytes_paired_nan_and_infinity(self):
        for left, right in (("NaN", "nan"), ("+inf", "inf")):
            rows = compare_csv(blob("nav", [left]), blob("nav", [right]), "case")
            self.assertEqual(verdict(select(rows, "legacy_replay")), "pass")
            self.assertEqual(verdict(select(rows, "validity")), "fail")

    def test_missing_event_marker_not_empty(self):
        for marker in ("NA", "NaN", "null"):
            rows = compare_csv(blob("risk_event", [""]), blob("risk_event", [marker]), "case")
            self.assertEqual(verdict(select(rows, "legacy_replay")), "pass")
            self.assertEqual(verdict(select(rows, "validity")), "fail")
            self.assertEqual(verdict(select(rows, "numeric_replay")), "fail")

    def test_empty_events_valid(self):
        rows = compare_csv(blob("risk_event", [""]), blob("risk_event", [""]), "case")
        self.assertEqual(verdict(rows), "pass")

    def test_event_exact_equality(self):
        rows = compare_csv(blob("risk_event", ["stop_liquidation"]), blob("risk_event", ["stop_reentry"]), "case")
        self.assertEqual(verdict(select(rows, "validity")), "pass")
        self.assertEqual(verdict(select(rows, "numeric_replay")), "fail")

    def test_flags_never_tolerant(self):
        rows = compare_csv(blob("rebalance", ["0.0000000001"]), blob("rebalance", ["0.0000000000"]), "case")
        self.assertEqual(verdict(select(rows, "legacy_replay")), "pass")
        self.assertEqual(verdict(select(rows, "validity")), "fail")
        self.assertEqual(verdict(select(rows, "numeric_replay")), "fail")

    def test_dtype_inference_is_not_field_policy(self):
        rows = compare_csv(blob("nav", ["1"]), blob("nav", ["1.0"]), "case")
        self.assertEqual(verdict(select(rows, "legacy_replay")), "fail")
        self.assertEqual(verdict(select(rows, "numeric_replay")), "pass")

    def test_date_and_column_mismatch(self):
        for candidate, code in ((blob("nav", ["1.0"], ["2020-01-03"]), "DATE_INDEX_MISMATCH"),
                                (blob("cash", ["1.0"]), "COLUMN_ORDER_MISMATCH")):
            rows = compare_csv(blob("nav", ["1.0"]), candidate, "case")
            self.assertTrue(any(row["code"] == code for row in rows))

    def test_duplicate_invalid_dates(self):
        for dates in (["2020-01-02", "2020-01-02"], ["2020-02-30", "2020-03-02"], ["2020-01-03", "2020-01-02"]):
            self.assertEqual(verdict(validate_csv(blob("nav", ["1.0", "1.0"], dates), "case")), "fail")

    def test_missing_and_extra_metric_fields(self):
        rows = compare_values({"cagr": "1.000000"}, {"sharpe": "1.000000"}, "case")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["code"] == "FIELD_SET_MISMATCH" for row in rows))

    def test_malformed_csv_controlled_failure(self):
        for data in (b"", b"Date,nav,nav\n2020-01-02,1,1\n", b"Date,nav\n2020-01-02,1,2\n"):
            self.assertEqual(verdict(validate_csv(data, "case")), "fail")

    def test_duplicate_json_before_dict_conversion(self):
        with self.assertRaises(InputFailure) as caught:
            parse_json(b'{"outer":{"a":1,"a":2}}')
        self.assertEqual(caught.exception.code, "DUPLICATE_JSON_KEY")

    def test_unsafe_paths(self):
        for path in ("../outside", "D:/outside", "/outside", "results\\file", "results/.env", "file:stream",
                     "NUL.json", "COM1", "CONIN$", "a/*.json", "a/?b", "a/\nb"):
            with self.subTest(path=path), self.assertRaises(InputFailure):
                safe_path(scratch_parent(), path)

    def test_linked_inputs_are_rejected_before_reading(self):
        for method in ("is_symlink", "is_junction"):
            with self.subTest(method=method), patch.object(Path, method, return_value=True), self.assertRaises(InputFailure):
                safe_path(scratch_parent(), "aliased/record.json")

    def test_inventory_checks_add_missing_and_change(self):
        result = compare_snapshots({"root": "test", "files": {"a": "1", "b": "2"}}, {"files": {"a": "3", "c": "4"}})
        self.assertEqual((result["added"], result["missing"], result["changed"]), (["c"], ["b"], ["a"]))

    def test_snapshot_excludes_secret_ancestors_not_arbitrary_names(self):
        with d_tempdir() as directory:
            root = Path(directory)
            (root / ".env-files").mkdir()
            (root / ".env-files/token.txt").write_text("not a real secret", encoding="utf-8")
            (root / "nested/audit_ext").mkdir(parents=True)
            (root / "nested/audit_ext/keep.txt").write_text("protected", encoding="utf-8")
            with patch("audit_ext.common.sha256_file", return_value="digest") as digest:
                snapshot = protected_snapshot(root)
            self.assertEqual(list(snapshot["files"]), ["nested/audit_ext/keep.txt"])
            digest.assert_called_once_with(root / "nested/audit_ext/keep.txt")
            self.assertIn(".env-files/", snapshot["excluded_secret_paths"])

    def test_snapshot_rejects_linked_directory_before_traversal(self):
        with d_tempdir() as directory:
            root = Path(directory)
            (root / "link").mkdir()
            with patch.object(Path, "is_junction", return_value=True), \
                 patch("audit_ext.common.sha256_file", side_effect=AssertionError("Must not hash linked content")), \
                 self.assertRaises(InputFailure):
                protected_snapshot(root)


class ReplayModeTests(unittest.TestCase):
    def test_original_recompute(self):
        with synthetic() as case:
            self.assertEqual(verdict(replay_run(case.root, "audit_case")), "pass")

    def test_small_original_change_never_waives_hash(self):
        with synthetic() as case:
            relative = case.payload["artifacts"][0]["path"]
            (case.root / relative).write_bytes(case.perturbed_blob(relative, 4e-10))
            rows = replay_run(case.root, "audit_case")
            self.assertEqual(verdict(select(rows, "numeric_replay")), "pass")
            self.assertTrue(any(row["code"] == "ARTIFACT_HASH_MISMATCH" for row in rows))
            self.assertEqual(verdict(rows), "fail")

    def test_cross_directory_allows_candidate_hash_difference(self):
        with synthetic() as case, d_tempdir() as directory:
            candidate = Path(directory) / "candidate"
            shutil.copytree(case.root, candidate)
            changed = copy.deepcopy(case.payload)
            relative = changed["artifacts"][0]["path"]
            data = case.perturbed_blob(relative, 4e-10)
            (candidate / relative).write_bytes(data)
            changed["artifacts"][0]["sha256"] = records.sha256_hex(data)
            records.write_run(candidate / "results/records", changed)
            rows = replay_run(case.root, "audit_case", candidate)
            self.assertEqual(verdict(rows), "pass")
            self.assertNotEqual(changed["artifacts"][0]["sha256"], case.payload["artifacts"][0]["sha256"])

    def test_cross_directory_rejects_configuration_mismatch(self):
        with synthetic() as case, d_tempdir() as directory:
            candidate = Path(directory) / "candidate"
            shutil.copytree(case.root, candidate)
            changed = copy.deepcopy(case.payload)
            changed["cost_bps"] = "10.0000"
            records.write_run(candidate / "results/records", changed)
            rows = replay_run(case.root, "audit_case", candidate)
            self.assertTrue(any(row["code"] == "CONTEXT_MISMATCH_BLOCKS_COMPARISON" for row in rows))
            self.assertEqual(verdict(rows), "fail")

    def test_cross_directory_checks_actual_input_bytes(self):
        with synthetic() as case, d_tempdir() as directory:
            candidate = Path(directory) / "candidate"
            shutil.copytree(case.root, candidate)
            with (candidate / "data/SPY.csv").open("ab") as stream:
                stream.write(b"\n")
            rows = replay_run(case.root, "audit_case", candidate)
            self.assertTrue(any(row["code"] == "INPUT_FINGERPRINT_MISMATCH" for row in rows))
            self.assertEqual(verdict(rows), "fail")

    def test_execution_error_is_not_tamper_detection(self):
        with synthetic() as case, patch.object(records, "reproduce_run", side_effect=RuntimeError("synthetic")):
            rows = replay_run(case.root, "audit_case")
            self.assertEqual(verdict(rows), "error")
            self.assertEqual([row["code"] for row in rows if row["status"] == "error"], ["REPLAY_EXECUTION_ERROR"])
            self.assertTrue(select(rows, "integrity"))

    def test_malformed_sidecar_is_input_failure_not_execution_error(self):
        with synthetic() as case:
            case.path.with_suffix(".sha256").write_bytes(b"\xff")
            rows = replay_run(case.root, "audit_case")
            self.assertEqual(verdict(rows), "fail")
            self.assertTrue(any(row["code"] == "SIDECAR_INVALID_UTF8" for row in rows))

    def test_linked_sidecar_is_not_read(self):
        with synthetic() as case, patch.object(Path, "is_symlink", lambda path: path.suffix == ".sha256"), \
             patch.object(records, "reproduce_run") as engine:
            rows = replay_run(case.root, "audit_case")
            engine.assert_not_called()
            self.assertTrue(any(row["code"] == "UNSAFE_PATH" for row in rows))

    def test_invalid_type_blocks_engine_before_conversion(self):
        with synthetic() as case, patch.object(records, "reproduce_run") as engine:
            changed = copy.deepcopy(case.payload)
            changed["execution_lag"] = "1"
            records.write_run(case.root / "results/records", changed)
            rows = replay_run(case.root, "audit_case")
            engine.assert_not_called()
            self.assertTrue(any(row["code"] == "SCHEMA_VALIDATION_FAILED" for row in rows))
            self.assertTrue(any(row["code"] == "INVALID_RECORD_BLOCKS_REPLAY" for row in rows))


class ReplayBoundaryTests(unittest.TestCase):
    def test_original_code_link_is_rejected_before_engine_reads(self):
        with synthetic() as case, patch.object(Path, "is_symlink", lambda path: path.name == "requirements.txt"), \
                patch.object(records, "reproduce_run") as engine:
            rows = replay_run(case.root, "audit_case")
            engine.assert_not_called()
            self.assertTrue(any(row["code"] == "UNSAFE_PATH" for row in rows))

    def test_consistently_truncated_candidates_fail_actual_metadata(self):
        with synthetic() as case, d_tempdir() as directory:
            candidate = Path(directory) / "candidate"
            shutil.copytree(case.root, candidate)
            for base in (case.root, candidate):
                changed = copy.deepcopy(case.payload)
                for item in changed["artifacts"]:
                    path = base / item["path"]
                    raw = b"\n".join(path.read_bytes().splitlines()[:2]) + b"\n"
                    path.write_bytes(raw)
                    item["sha256"] = records.sha256_hex(raw)
                records.write_run(base / "results/records", changed)
            rows = replay_run(case.root, "audit_case", candidate)
            self.assertEqual(verdict(rows), "fail")
            self.assertTrue(any(row["code"] == "REPLAY_ARTIFACT_METADATA_MISMATCH" for row in rows))

    def test_overflow_is_explicit_and_not_json_infinity(self):
        rows = compare_csv(blob("nav", ["1.7e308"]), blob("nav", ["-1.7e308"]), "case")
        result = select(rows, "numeric_replay", "nav")[0]
        self.assertEqual(result["status"], "fail")
        self.assertTrue(result["max_abs_error_overflowed"])
        self.assertIsNone(result["max_abs_error"])
        json.dumps(rows, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
