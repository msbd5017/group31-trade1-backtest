import contextlib
import copy
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from audit_ext import __main__ as cli
from audit_ext.audit import audit_package, check_external
from audit_ext.common import PROJECT_ROOT, InputFailure, d_tempdir, exit_code, finding, summarize, verdict


class ExternalCommitmentTests(unittest.TestCase):
    def setUp(self):
        temp = d_tempdir()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.root = self.directory / "package"
        (self.root / "results").mkdir(parents=True)
        (self.root / "merkle").mkdir()
        blob = b'{}'
        (self.root / "results/manifest_v1.json").write_bytes(blob)
        from records import sha256_hex
        self.manifest = sha256_hex(blob)
        self.merkle = "a" * 64
        (self.root / "merkle/tree_v1.json").write_text(json.dumps({"root": self.merkle}), encoding="utf-8")
        self.source = self.directory / "caller-selected.txt"
        self.source.write_text(f"Manifest {self.manifest}\nRoot {self.merkle}\n", encoding="utf-8")

    def test_without_pin_reports_local_only(self):
        rows = check_external(self.root)
        self.assertTrue(all(row["status"] == "not_verified" for row in rows))
        all_rows = [finding("structure", "test", "json", "pass", "OK"), *rows]
        self.assertEqual(summarize(all_rows)["overall_status"], "local_checks_passed_with_unverified_scope")
        self.assertEqual(exit_code(all_rows), 0)

    def test_pins_record_external_source_and_fingerprint(self):
        rows = check_external(self.root, self.manifest, self.merkle, self.source)
        self.assertEqual(verdict(rows), "pass")
        self.assertTrue(all(row["source"] == str(self.source.resolve()) for row in rows))
        self.assertTrue(all(len(row["source_sha256"]) == 64 for row in rows))

    def test_internal_source_is_not_external_trust(self):
        internal = self.root / "trust.txt"
        internal.write_text(self.source.read_text(), encoding="utf-8")
        rows = check_external(self.root, self.manifest, self.merkle, internal)
        self.assertEqual(rows[0]["code"], "TRUST_SOURCE_INSIDE_PACKAGE")
        self.assertEqual(exit_code(rows), 1)

    def test_source_in_candidate_is_also_refused(self):
        rows = check_external(self.root, self.manifest, self.merkle, self.source, (self.directory,))
        self.assertEqual(rows[0]["code"], "TRUST_SOURCE_INSIDE_PACKAGE")

    def test_missing_source_and_invalid_pin(self):
        self.assertEqual(check_external(self.root, self.manifest)[0]["code"], "TRUST_SOURCE_REQUIRED")
        self.assertEqual(check_external(self.root, "invalid", trust_source=self.source)[0]["code"], "INVALID_EXTERNAL_DIGEST")
        self.assertEqual(check_external(self.root, "b" * 64, trust_source=self.source)[0]["code"], "COMMITMENT_NOT_IN_SOURCE")

    def test_replacement_against_original_pins_fails(self):
        (self.root / "results/manifest_v1.json").write_bytes(b'{"replacement":true}')
        (self.root / "merkle/tree_v1.json").write_text(json.dumps({"root": "b" * 64}), encoding="utf-8")
        rows = check_external(self.root, self.manifest, self.merkle, self.source)
        self.assertEqual(sum(row["code"] == "EXTERNAL_COMMITMENT_MISMATCH" for row in rows), 2)
        self.assertEqual(exit_code(rows), 1)

    def test_unreadable_source_is_error_not_detected_tamper(self):
        rows = check_external(self.root, self.manifest, trust_source=self.directory / "missing.txt")
        self.assertEqual((rows[0]["status"], rows[0]["code"]), ("error", "TRUST_SOURCE_UNREADABLE"))
        self.assertEqual(exit_code(rows), 2)

    def test_secret_source_not_opened(self):
        with patch.object(Path, "read_bytes", side_effect=AssertionError("Must not open a secret")):
            rows = check_external(self.root, self.manifest, trust_source=self.directory / ".env")
        self.assertEqual(rows[0]["code"], "SECRET_PATH_REFUSED")

    def test_unreadable_commitment_is_execution_error(self):
        with patch("audit_ext.audit.sha256_file", side_effect=PermissionError("unreadable")):
            rows = check_external(self.root, self.manifest, trust_source=self.source)
        self.assertEqual(exit_code(rows), 2)
        self.assertTrue(any(row["code"] == "COMMITTED_OBJECT_READ_ERROR" for row in rows))


class CliTests(unittest.TestCase):
    def setUp(self):
        temp = d_tempdir()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.extension = self.root / "audit_ext"
        self.extension.mkdir()
        self.snapshot = {"root": str(PROJECT_ROOT), "files": {"existing": "digest"}}

    def call(self, report, *args):
        with patch.object(cli, "audit_package", return_value=copy.deepcopy(report)), \
             patch.object(cli, "protected_snapshot", return_value=self.snapshot), \
             patch.object(cli, "EXT_ROOT", self.extension), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["original", *args])
        return code, out.getvalue()

    def test_exit_codes_keep_all_five_states_distinct(self):
        expected = {"pass": 0, "fail": 1, "error": 2, "not_run": 2, "not_verified": 2}
        for status, code in expected.items():
            with self.subTest(status=status):
                result, _ = self.call({"findings": [finding("check", "test", "value", status, "TEST")]})
                self.assertEqual(result, code)

    def test_optional_unverified_chain_never_prints_all_pass(self):
        rows = [finding("structure", "test", "json", "pass", "OK"),
                finding("chain", "receipt", "registration", "not_verified", "OFFLINE", required=False)]
        code, output = self.call({"findings": rows})
        self.assertEqual(code, 0)
        self.assertIn("local_checks_passed_with_unverified_scope", output)
        self.assertIn("not_verified", output)

    def test_unexpected_exception_nonzero_and_keeps_protection(self):
        with patch.object(cli, "audit_package", side_effect=RuntimeError("bug")), \
             patch.object(cli, "protected_snapshot", return_value=self.snapshot), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["original", "--stdout", "json"])
        report = json.loads(out.getvalue())
        self.assertEqual(code, 2)
        self.assertIn("AUDIT_EXECUTION_ERROR", [row["code"] for row in report["findings"]])
        self.assertIn("PROTECTED_FILES_UNCHANGED", [row["code"] for row in report["findings"]])

    def test_json_and_csv_outputs_created_without_overwriting(self):
        code, _ = self.call({"findings": [finding("check", "test", "field", "pass", "OK")]},
                            "--json", "evidence/report.json", "--csv", "evidence/report.csv")
        self.assertEqual(code, 0)
        report = json.loads((self.extension / "evidence/report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["required_checks_status"], "pass")
        self.assertIn("channel,object,field,status", (self.extension / "evidence/report.csv").read_text())
        with patch.object(cli, "EXT_ROOT", self.extension), self.assertRaises(InputFailure):
            cli.write_outputs(report, "evidence/report.json")

    def test_outputs_cannot_escape_or_overwrite_code(self):
        with patch.object(cli, "EXT_ROOT", self.extension):
            for value in ["../outside.json", "schema.py", "common.json", str(self.root / "outside.json"), "evidence/NUL.json"]:
                with self.subTest(path=value), self.assertRaises(InputFailure):
                    cli.output_path(value, ".json")

    def test_linked_evidence_root_is_rejected(self):
        with patch.object(cli, "EXT_ROOT", self.extension), patch.object(Path, "is_junction", return_value=True):
            for name in ("evidence/report.json", str(self.extension / "evidence/report.json")):
                with self.subTest(name=name), self.assertRaises(InputFailure):
                    cli.output_path(name, ".json")

    def test_evidence_error_is_nonzero(self):
        with patch.object(cli, "write_outputs", side_effect=OSError("disk")):
            code, output = self.call({"findings": [finding("check", "test", "field", "pass", "OK")]})
        self.assertEqual(code, 2)
        self.assertIn("EVIDENCE_WRITE_ERROR", output)

    def test_regression_unexpected_success_is_not_pass(self):
        from audit_ext.regression import EvidenceResult

        class Unexpected(unittest.TestCase):
            @unittest.expectedFailure
            def runTest(self):
                pass

        result = unittest.TextTestRunner(stream=io.StringIO(), resultclass=EvidenceResult).run(Unexpected())
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(exit_code(result.items), 1)
        self.assertEqual(result.items[0]["code"], "TEST_UNEXPECTED_SUCCESS")

    def test_csv_escapes_spreadsheet_formulas(self):
        text = cli.csv_text([finding("check", "=CMD()", "field", "pass", "OK")])
        self.assertIn("'=CMD()", text)

    def test_compare_requires_distinct_directory(self):
        docs = {"records": {"test": {}}}
        with patch("audit_ext.audit.validate_package", return_value=(docs, [])), \
             patch("audit_ext.audit.replay_run") as replay:
            report = audit_package(PROJECT_ROOT, PROJECT_ROOT)
        replay.assert_not_called()
        self.assertTrue(any(row["code"] == "CANDIDATE_MUST_BE_DISTINCT" for row in report["findings"]))

    def test_invalid_record_set_cannot_be_complete(self):
        with patch("audit_ext.audit.validate_package", return_value=({"records": {}}, [])):
            report = audit_package(PROJECT_ROOT)
        self.assertEqual(exit_code(report["findings"]), 2)
        self.assertIn("COMPLETE_RECORD_SET_UNAVAILABLE", [row["code"] for row in report["findings"]])

    def test_protection_reports_changes_as_failure(self):
        snapshots = [self.snapshot, {"root": str(PROJECT_ROOT), "files": {"existing": "changed"}}]
        with patch.object(cli, "audit_package", return_value={"findings": [finding("check", "test", "field", "pass", "OK")]}), \
             patch.object(cli, "protected_snapshot", side_effect=snapshots), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["original"])
        self.assertEqual(code, 1)
        self.assertIn("PROTECTED_FILES_CHANGED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
