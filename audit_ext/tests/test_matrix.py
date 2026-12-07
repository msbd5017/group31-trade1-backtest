"""One real, full matrix integration; other tests exercise lightweight boundaries."""

import csv
import io
import json
import socket
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import records
from audit_ext import common, tamper_matrix as matrix
from audit_ext.common import PROJECT_ROOT, finding, parse_json, sha256_file, verdict


def snapshot(root):
    return {name: sha256_file(common.safe_path(root, name)) for name in matrix._whitelisted_files(root)}


def passing_rows():
    return [finding(channel, "fixture", "check", "pass", "FIXTURE_PASS") for channel in matrix.LOCAL_CHANNELS] + [
        finding("chain", "local_receipts", "registration", "not_verified", "OFFLINE_CHAIN_NOT_VERIFIED", required=False)]


def external_mismatch_rows():
    provenance = {"source": "D:/tmp/caller-selected-fixture.txt", "source_sha256": "1" * 64}
    return [finding("external_commitment", "package", "source", "pass", "EXTERNAL_SOURCE_RECORDED", **provenance),
            *[finding("external_commitment", "package", field, "fail", "EXTERNAL_COMMITMENT_MISMATCH", **provenance)
              for field in ("manifest", "merkle_root")]]


@contextmanager
def no_network_or_subprocess():
    with mock.patch.object(socket, "socket", side_effect=AssertionError("Network forbidden")), \
            mock.patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")), \
            mock.patch("subprocess.Popen", side_effect=AssertionError("Subprocess forbidden")):
        yield


class MatrixScratchFailureTests(unittest.TestCase):
    def test_invalid_parent_reports_setup_error_without_raising(self):
        with mock.patch.object(common, "scratch_parent", side_effect=common.InputFailure("SCRATCH_PARENT_INVALID", "missing")):
            report = matrix.run_matrix(PROJECT_ROOT)
        self.assertEqual(report["summary"]["required_checks_status"], "error")
        self.assertEqual(report["cases"][0]["id"], "matrix_setup")
        self.assertIsNone(report["scope"]["scratch_parent"])


class FullMatrixTests(unittest.TestCase):
    def test_real_package_matrix_and_source_protection(self):
        before = snapshot(PROJECT_ROOT)
        copy_destinations, created, replacement_checks = [], [], []
        copy_package, execute_case = matrix._copy_package, matrix._execute_case
        original_tempdir = tempfile.TemporaryDirectory

        def d_only_tempdir(*args, **kwargs):
            self.assertEqual(Path(kwargs["dir"]).resolve(), common.scratch_parent())
            temporary = original_tempdir(*args, **kwargs)
            created.append(Path(temporary.name))
            return temporary

        def checked_copy(source, box):
            self.assertIn(box.root, [path.resolve() for path in created])
            copy_package(source, box)
            self.assertEqual(snapshot(box.root), before, "A whitelisted copy was not byte-exact")
            # Inventory equality also guards against copying unrelated or secret inputs.
            actual = {path.relative_to(box.root).as_posix() for path in box.root.rglob("*") if path.is_file()}
            self.assertEqual(actual, set(before), "Non-whitelisted files were copied")
            copy_destinations.append(box.root)

        def inspect_case(box, baseline, source, spec, run_id, other_id, pins):
            pair = execute_case(box, baseline, source, spec, run_id, other_id, pins)
            if spec["id"].startswith("replacement_") and pair[0]["case_result"] == "pass":
                record = box.read_json(f"results/records/{run_id}.json")
                summary = list(csv.DictReader(io.StringIO(box.path("results/summary.csv").read_text(encoding="utf-8"))))
                selected = [row for row in summary if row["run_id"] == run_id]
                self.assertEqual(len(selected), 4)
                self.assertEqual({row["window"] for row in selected}, set(record["metrics"]))
                for row in selected:
                    self.assertEqual(row["cost_bps"], record["cost_bps"])
                    for key, value in record["metrics"][row["window"]].items():
                        self.assertEqual(row[key], str(value))
                original_summary = list(csv.DictReader(io.StringIO(
                    baseline.path("results/summary.csv").read_text(encoding="utf-8"))))
                self.assertEqual([row for row in summary if row["run_id"] != run_id],
                                 [row for row in original_summary if row["run_id"] != run_id])
                self.assertNotEqual(record["metrics"], baseline.read_json(f"results/records/{run_id}.json")["metrics"])
                for artifact in record["artifacts"]:
                    self.assertEqual(sha256_file(box.path(artifact["path"])), artifact["sha256"])
                self.assertEqual(len(list(box.path("merkle/proofs").glob("*.proof.json"))), 64)
                manifest_digest = sha256_file(box.path(matrix.MANIFEST))
                tree = box.read_json(matrix.TREE)
                self.assertEqual(tree["source_manifest_sha256"], manifest_digest)
                for index, relative in enumerate(matrix.RECEIPTS):
                    receipt = box.read_json(relative)
                    if index < 2:
                        self.assertEqual(receipt["digest"], manifest_digest)
                    else:
                        self.assertEqual(receipt["source_manifest_sha256"], manifest_digest)
                        self.assertEqual(receipt["root"], tree["root"])
                replacement_checks.append(spec["id"])
            if spec["id"] == "replacement_fixed_commitment":
                self.assertEqual(snapshot(baseline.root), before, "Mutations escaped into the baseline copy")
            return pair

        report = None
        try:
            with mock.patch.object(tempfile, "TemporaryDirectory", side_effect=d_only_tempdir), \
                    mock.patch.object(tempfile, "gettempdir", side_effect=AssertionError("Default temp forbidden")), \
                    common.d_tempdir(prefix="msbd5017-matrix-test-trust-") as directory:
                trust = matrix._Scratch(directory)
                expected_manifest = sha256_file(PROJECT_ROOT / matrix.MANIFEST)
                expected_root = parse_json((PROJECT_ROOT / matrix.TREE).read_bytes())["root"]
                # Dynamic TEST provenance, outside every package. Production never invents pins.
                trust.write("caller-selected-test-pins.txt", (expected_manifest + "\n" + expected_root + "\n").encode())
                source = trust.path("caller-selected-test-pins.txt")
                with no_network_or_subprocess(), \
                        mock.patch.object(matrix, "_copy_package", side_effect=checked_copy), \
                        mock.patch.object(matrix, "_execute_case", side_effect=inspect_case):
                    report = matrix.run_matrix(PROJECT_ROOT, expected_manifest, expected_root, source)
                source_hash = sha256_file(source)
        finally:
            self.assertEqual(snapshot(PROJECT_ROOT), before, "Frozen copied inputs changed during the matrix")
        self.assertIsNotNone(report)
        json.dumps(report, allow_nan=False)
        failures = [(case["id"], case["case_result"], case["code"], case["channel_statuses"])
                    for case in report["cases"] if case["case_result"] != "pass"]
        self.assertEqual(failures, [], str(failures)[:12000])
        self.assertEqual(report["summary"]["required_checks_status"], "pass")
        self.assertEqual(len(report["cases"]), 22)
        cases = {case["id"]: case for case in report["cases"]}
        self.assertEqual(cases["baseline"]["actual_detection_channels"], [])
        candidate, committed = cases["candidate_nav_tolerance"], cases["committed_nav_tolerance"]
        for field in ("before", "after", "delta", "data_row"):
            self.assertEqual(candidate["mutation_details"][field], committed["mutation_details"][field])
        self.assertEqual(candidate["channel_statuses"]["integrity"]["status"], "pass")
        self.assertEqual(candidate["channel_statuses"]["numeric_replay"]["status"], "pass")
        self.assertTrue(candidate["numeric_evidence"])
        self.assertTrue(candidate["mutation_details"]["candidate_recomputed"])
        self.assertEqual(committed["channel_statuses"]["integrity"]["status"], "fail")
        self.assertEqual(committed["channel_statuses"]["numeric_replay"]["status"], "pass")
        for kind in ("event", "date", "column", "flag"):
            case = cases[f"log_{kind}"]
            self.assertTrue(case["mutation_details"]["own_record_commitments_updated"])
            self.assertIn("numeric_replay", case["actual_detection_channels"])
            self.assertIn("validity", case["actual_detection_channels"])
        self.assertEqual(set(replacement_checks), {"replacement_local", "replacement_fixed_commitment"})
        for name in replacement_checks:
            case = cases[name]
            self.assertEqual(case["mutation_details"]["proofs_rebuilt"], 64)
            self.assertEqual(case["channel_statuses"]["chain"]["status"], "not_verified")
            self.assertEqual(len(case["mutation_details"]["simulated_local_receipt_rewrites"]), 3)
        external = cases["replacement_fixed_commitment"]["channel_statuses"]["external_commitment"]
        self.assertEqual(external["status"], "fail")
        mismatches = [row for row in external["diagnostics"] if row["code"] == "EXTERNAL_COMMITMENT_MISMATCH"]
        self.assertEqual({row["field"] for row in mismatches}, {"manifest", "merkle_root"})
        self.assertTrue(all(row["source_sha256"] == source_hash for row in mismatches))
        case_rows = [row for row in report["findings"] if row["channel"] == "tamper_matrix"]
        self.assertEqual(len(case_rows), 22)
        self.assertTrue(all(row["status"] == "pass" for row in case_rows))
        self.assertEqual(report["summary"]["overall_status"], "local_checks_passed_with_unverified_scope")
        self.assertEqual(report["findings"][-1]["status"], "not_verified")
        for case in cases.values():
            self.assertEqual(case["replay_ids"], report["scope"]["replay_ids"])
            self.assertEqual(len(case["replay_ids"]), 1)
        self.assertFalse(report["scope"]["full_batch_replay_per_case"])
        self.assertEqual(len(copy_destinations), 22)
        self.assertTrue(all(not path.exists() for path in created), "Owned scratch directories were not cleaned")


class MatrixDecisionTests(unittest.TestCase):
    def setUp(self):
        self.specs = matrix._specs("chosen", "other")
        self.detect = next(spec for spec in self.specs if spec["id"] == "incorrect_sibling")

    def test_expected_failure_is_detection(self):
        rows = [finding("merkle", "proof", "inclusion", "fail", "PROOF_INCLUSION_MISMATCH")]
        self.assertEqual(matrix._assess(self.detect, rows), ("pass", "CASE_EXPECTATIONS_MET"))

    def test_undetected_mutation_is_case_failure(self):
        rows = [finding("merkle", "proof", "inclusion", "pass", "PROOF_INCLUSION_MATCH")]
        self.assertEqual(matrix._assess(self.detect, rows)[0], "fail")

    def test_wrong_channel_failure_does_not_satisfy_expectation(self):
        rows = [finding("merkle", "proof", "inclusion", "pass", "MATCH"),
                finding("integrity", "record", "sha256", "fail", "MISMATCH")]
        self.assertEqual(matrix._assess(self.detect, rows)[0], "fail")

    def test_errors_never_count_as_successful_detection(self):
        for required in (True, False):
            with self.subTest(required=required):
                rows = [finding("merkle", "proof", "inclusion", "fail", "MISMATCH"),
                        finding("numeric_replay", "run", "execution", "error", "BUG", required=required)]
                self.assertEqual(matrix._assess(self.detect, rows)[0], "error")
                case, row = matrix._finish(self.detect, rows, "chosen")
                self.assertEqual(case["case_result"], "error")
                self.assertEqual(row["status"], "error")
                self.assertIsNone(row["passed"])

    def test_missing_measurement_is_not_run(self):
        for rows in ([], [finding("merkle", "proof", "inclusion", "not_run", "BLOCKED")]):
            with self.subTest(rows=rows):
                self.assertEqual(matrix._assess(self.detect, rows)[0], "not_run")

    def test_successful_external_provenance_is_retained(self):
        row = finding("external_commitment", "fixture", "source", "pass", "EXTERNAL_SOURCE_RECORDED",
                      source="D:/tmp/caller-selected-fixture.txt", source_sha256="1" * 64,
                      trust_basis="Test caller-selected source")
        measurement = matrix._measured([row])["external_commitment"]
        self.assertEqual(measurement["status"], "pass")
        self.assertEqual(measurement["diagnostics"], [])
        self.assertEqual(measurement["commitment_evidence"], [row])

    def test_unexpected_baseline_failure_is_not_detection(self):
        rows = passing_rows() + [finding("merkle", "proof", "inclusion", "fail", "MISMATCH")]
        self.assertEqual(matrix._assess(self.specs[0], rows)[0], "fail")

    def test_replacement_observes_local_failures_without_prescribing_pass(self):
        rows = passing_rows() + [finding("relationships", "summary", "link", "fail", "MEASURED_MISMATCH")]
        for spec in self.specs[-2:]:
            with self.subTest(case=spec["id"]):
                measured = rows + (external_mismatch_rows() if spec["expected_detection_channels"] else [])
                self.assertEqual(spec["expected_pass_channels"], [])
                self.assertEqual(spec["observed_channels"], list(matrix.LOCAL_CHANNELS))
                case, row = matrix._finish(spec, measured, "chosen")
                self.assertEqual(case["case_result"], "pass")
                self.assertEqual(case["code"], "CASE_MEASUREMENTS_COMPLETE")
                self.assertEqual(case["channel_statuses"]["relationships"]["status"], "fail")
                self.assertEqual(row["channel_statuses"]["relationships"], "fail")
                self.assertIn("relationships", row["actual_detection_channels"])

    def test_replacement_incomplete_or_error_is_not_success(self):
        spec = self.specs[-2]
        for status in ("not_run", "not_verified", "error"):
            with self.subTest(status=status):
                rows = passing_rows() + [
                    finding("merkle", "proof", "inclusion", "fail", "MISMATCH"),
                    finding("merkle", "proof", "completeness", status, "BLOCKED")]
                expected = "error" if status == "error" else "not_run"
                self.assertEqual(matrix._assess(spec, rows)[0], expected)
        rows = [row for row in passing_rows() if row["channel"] != "merkle"]
        self.assertEqual(matrix._assess(spec, rows)[0], "not_run")

    def test_replacement_requires_external_detection(self):
        rows = passing_rows() + [finding("external_commitment", "package", "digest", "pass", "MATCH")]
        self.assertEqual(matrix._assess(self.specs[-1], rows), ("fail", "EXPECTED_DETECTION_NOT_OBSERVED"))

    def test_external_failure_must_be_a_provenanced_mismatch(self):
        missing_object = external_mismatch_rows()
        missing_object[1]["code"] = "COMMITTED_OBJECT_UNAVAILABLE"
        mismatched_source = external_mismatch_rows()
        mismatched_source[1]["source_sha256"] = "2" * 64
        one_match = external_mismatch_rows()
        one_match[1].update(status="pass", code="EXTERNAL_COMMITMENT_MATCH")
        for external in (
                [finding("external_commitment", "package", "source", "fail", "COMMITMENT_NOT_IN_SOURCE")],
                external_mismatch_rows()[1:], missing_object, mismatched_source, one_match):
            with self.subTest(external=external):
                self.assertEqual(matrix._assess(self.specs[-1], passing_rows() + external),
                                 ("fail", "EXTERNAL_CONTRAST_NOT_ESTABLISHED"))

    def test_case_finding_retains_csv_matrix_columns(self):
        rows = [finding("merkle", "proof", "inclusion", "fail", "MISMATCH")]
        _, row = matrix._finish(self.detect, rows, "chosen")
        self.assertEqual(row["attack_object"], self.detect["object"])
        self.assertEqual(row["mutation"], self.detect["mutation"])
        self.assertEqual(row["expected_detection_channels"], ["merkle"])
        self.assertEqual(row["actual_detection_channels"], ["merkle"])
        self.assertEqual(row["channel_statuses"], {"merkle": "fail"})
        self.assertEqual(row["status"], "pass")

    def test_unknown_channel_failure_breaks_positive_case(self):
        rows = passing_rows() + [finding("another_check", "object", "field", "fail", "MISMATCH")]
        self.assertEqual(matrix._assess(self.specs[0], rows)[0], "fail")

    def test_raised_validator_exception_is_case_error(self):
        box = SimpleNamespace(root=PROJECT_ROOT)
        with mock.patch.object(matrix, "_mutate", return_value={}), \
                mock.patch.object(matrix, "validate_package", side_effect=RuntimeError("Injected validator bug")):
            case, row = matrix._execute_case(box, box, PROJECT_ROOT, self.detect, "chosen", "other", {})
        self.assertEqual(case["case_result"], "error")
        self.assertEqual(case["actual_detection_channels"], [])
        self.assertEqual(case["replay_ids"], [])
        self.assertEqual(row["first_failure"]["error_type"], "RuntimeError")

    def test_replay_error_row_overrides_measured_detection(self):
        box = SimpleNamespace(root=PROJECT_ROOT)
        with mock.patch.object(matrix, "_mutate", return_value={}), \
                mock.patch.object(matrix, "validate_package", return_value=(
                    {}, [finding("merkle", "proof", "inclusion", "fail", "MISMATCH")])), \
                mock.patch.object(matrix, "replay_run", return_value=[
                    finding("numeric_replay", "run", "execution", "error", "REPLAY_EXECUTION_ERROR")]):
            case, row = matrix._execute_case(box, box, PROJECT_ROOT, self.detect, "chosen", "other", {})
        self.assertEqual(case["case_result"], "error")
        self.assertEqual(row["status"], "error")
        self.assertEqual(case["replay_ids"], ["chosen"])

    def test_mutator_exceptions_are_errors_including_system_exit(self):
        box = SimpleNamespace(root=PROJECT_ROOT)
        for exception in (common.InputFailure("BAD_FIXTURE", "bad fixture"), RuntimeError("bug"), SystemExit("legacy rejection")):
            with self.subTest(exception=type(exception).__name__), \
                    mock.patch.object(matrix, "_mutate", side_effect=exception):
                case, row = matrix._execute_case(box, box, PROJECT_ROOT, self.detect, "chosen", "other", {})
                self.assertEqual((case["case_result"], row["status"]), ("error", "error"))
                self.assertEqual(case["actual_detection_channels"], [])

    def lightweight_matrix(self, include_local=False, **pins):
        selected = [self.specs[0], *([self.specs[-2]] if include_local else []), self.specs[-1]]
        with mock.patch.object(matrix, "_copy_package"), \
                mock.patch.object(matrix, "_choose_run", return_value=("chosen", "other")), \
                mock.patch.object(matrix, "_specs", return_value=selected), \
                mock.patch.object(matrix, "_mutate", return_value={}), \
                mock.patch.object(matrix, "validate_package", return_value=({}, passing_rows())), \
                mock.patch.object(matrix, "replay_run", return_value=[]), no_network_or_subprocess():
            return matrix.run_matrix(PROJECT_ROOT, **pins)

    def test_source_rejected_after_baseline_is_not_replacement_detection(self):
        baseline_external = external_mismatch_rows()
        for row in baseline_external[1:]:
            row.update(status="pass", code="EXTERNAL_COMMITMENT_MATCH")
        invalid_source = [finding("external_commitment", "package", "source", "fail", "COMMITMENT_NOT_IN_SOURCE")]
        with mock.patch.object(matrix, "check_external", side_effect=[baseline_external, invalid_source]):
            report = self.lightweight_matrix(expected_manifest="1" * 64)
        self.assertEqual(report["cases"][0]["case_result"], "pass")
        self.assertEqual(report["cases"][1]["case_result"], "fail")
        self.assertEqual(report["cases"][1]["code"], "EXTERNAL_CONTRAST_NOT_ESTABLISHED")

    def test_cleanup_error_produces_one_error_case_not_a_pass(self):
        created = []

        @contextmanager
        def fake_copy(source):
            created.append(source)
            number = len(created)
            yield SimpleNamespace(root=PROJECT_ROOT)
            if number == 2:
                raise OSError("Injected cleanup failure")

        selected = self.specs[:2]
        with mock.patch.object(matrix, "_temporary_copy", side_effect=fake_copy), \
                mock.patch.object(matrix, "_choose_run", return_value=("chosen", "other")), \
                mock.patch.object(matrix, "_specs", return_value=selected), \
                mock.patch.object(matrix, "_execute_case", side_effect=lambda box, baseline, source, spec, run_id, other_id, pins:
                                  matrix._finish(spec, passing_rows(), run_id)):
            report = matrix.run_matrix(PROJECT_ROOT)
        candidate = [case for case in report["cases"] if case["id"] == "candidate_nav_tolerance"]
        self.assertEqual(len(candidate), 1)
        self.assertEqual(candidate[0]["case_result"], "error")
        self.assertEqual(report["summary"]["required_checks_status"], "error")

    def test_no_external_pins_is_required_incomplete_scope(self):
        report = self.lightweight_matrix(include_local=True)
        baseline, local, fixed = report["cases"]
        self.assertEqual(baseline["case_result"], "pass")
        self.assertEqual(local["id"], "replacement_local")
        self.assertEqual(local["case_result"], "pass")
        self.assertEqual(fixed["case_result"], "not_run")
        self.assertEqual(fixed["channel_statuses"]["external_commitment"]["status"], "not_verified")
        self.assertEqual(fixed["actual_detection_channels"], [])
        self.assertEqual(fixed["replay_ids"], [])
        self.assertEqual(report["summary"]["required_checks_status"], "incomplete")
        self.assertNotEqual(common.exit_code(report["findings"]), 0)
        json.dumps(report, allow_nan=False)

    def test_bad_external_source_is_not_replacement_detection(self):
        # The original package must match valid caller pins before any attack receives credit.
        for pins in ({"expected_manifest": "0" * 64},
                     {"expected_root": "0" * 64, "trust_source": PROJECT_ROOT / matrix.TREE}):
            with self.subTest(pins=pins):
                report = self.lightweight_matrix(**pins)
                self.assertEqual(report["cases"][0]["case_result"], "fail")
                self.assertEqual(report["cases"][1]["case_result"], "not_run")
                self.assertEqual(report["cases"][1]["code"], "BASELINE_NOT_PASSED")
                self.assertEqual(verdict(report["findings"]), "fail")

    def test_failed_baseline_blocks_tamper_credit(self):
        selected = [self.specs[0], self.detect]
        with mock.patch.object(matrix, "_copy_package"), \
                mock.patch.object(matrix, "_choose_run", return_value=("chosen", "other")), \
                mock.patch.object(matrix, "_specs", return_value=selected), \
                mock.patch.object(matrix, "validate_package", return_value=(
                    {}, passing_rows() + [finding("integrity", "source", "hash", "fail", "BAD_BASELINE")])), \
                mock.patch.object(matrix, "replay_run", return_value=[]):
            report = matrix.run_matrix(PROJECT_ROOT)
        self.assertEqual([case["case_result"] for case in report["cases"]], ["fail", "not_run"])


class ScratchBoundaryTests(unittest.TestCase):
    def test_source_and_d_temp_parent_cannot_be_mutation_roots(self):
        for root in (PROJECT_ROOT, common.scratch_parent()):
            with self.subTest(root=root), self.assertRaises(common.InputFailure):
                matrix._Scratch(root)

    def test_traversal_and_secret_paths_refused_before_write(self):
        with common.d_tempdir(prefix="msbd5017-matrix-boundary-") as directory:
            box = matrix._Scratch(directory)
            for relative in ("../escape.txt", "C:/escape.txt", "D:/tmp/escape.txt", ".env", "keys/wallet.key"):
                with self.subTest(relative=relative), self.assertRaises(common.InputFailure):
                    box.write(relative, b"not written")
            self.assertEqual(list(box.root.iterdir()), [])

    def test_bad_scratch_provider_never_copies_or_writes_source(self):
        @contextmanager
        def not_temporary(**kwargs):
            yield str(PROJECT_ROOT)

        with mock.patch.object(common, "d_tempdir", side_effect=not_temporary), \
                mock.patch.object(matrix, "_copy_package") as copier:
            report = matrix.run_matrix(PROJECT_ROOT)
        copier.assert_not_called()
        self.assertEqual(report["summary"]["required_checks_status"], "error")
        self.assertEqual(report["cases"][0]["actual_detection_channels"], [])

    def test_whitelist_is_exact_and_does_not_include_extension_or_dependencies(self):
        names = matrix._whitelisted_files(PROJECT_ROOT)
        self.assertTrue(set(records.CODE_FILES).issubset(names))
        self.assertEqual(len(records.CODE_FILES), 16)
        for name in names:
            self.assertFalse(name.startswith(("audit_ext/", "node_modules/", "onchain/node_modules/")))
            self.assertFalse(name.endswith(".zip"))
            self.assertNotIn("keystore", name.lower())
            self.assertNotIn(".env", name.lower())
        self.assertEqual([name for name in names if name.startswith("onchain/")], sorted(matrix.RECEIPTS[1:]))

    def test_directory_link_is_refused_without_reading_target(self):
        with common.d_tempdir(prefix="msbd5017-matrix-boundary-") as directory:
            box = matrix._Scratch(directory)
            original = Path.is_symlink

            def pretend_link(path):
                return path.name == "linked" or original(path)

            with mock.patch.object(Path, "is_symlink", pretend_link), self.assertRaises(common.InputFailure):
                box.write("linked/output.txt", b"not written")
            self.assertEqual(list(box.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
