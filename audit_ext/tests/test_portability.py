import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit_ext.common import PROJECT_ROOT, InputFailure, d_tempdir, parse_json, scratch_parent
from audit_ext.provenance import implementation_fingerprint, report_provenance


class PortabilityTests(unittest.TestCase):
    def test_default_parent_and_created_scratch(self):
        with patch.dict(os.environ, {}, clear=True):
            parent = scratch_parent()
            if os.name == "nt":
                self.assertEqual(parent.drive.lower(), "d:")
            with d_tempdir() as directory:
                self.assertTrue(Path(directory).resolve().is_relative_to(parent))
        self.assertFalse(Path(directory).exists())

    def test_existing_override_and_cleanup(self):
        with d_tempdir() as parent:
            with patch.dict(os.environ, {"MSBD5017_AUDIT_TMP": parent}):
                self.assertEqual(scratch_parent(), Path(parent).resolve())
                with d_tempdir() as child:
                    self.assertEqual(Path(child).parent.resolve(), Path(parent).resolve())
                self.assertFalse(Path(child).exists())

    def test_relative_missing_and_repository_parent_refused(self):
        for value in ("relative", str(PROJECT_ROOT), str(PROJECT_ROOT.parent), str(PROJECT_ROOT / "missing-temp")):
            with self.subTest(value=value), patch.dict(os.environ, {"MSBD5017_AUDIT_TMP": value}), self.assertRaises(InputFailure):
                scratch_parent()

    def test_linked_parent_refused(self):
        with patch.object(Path, "is_symlink", return_value=True), self.assertRaises(InputFailure):
            scratch_parent()

    def test_posix_default_uses_native_directory(self):
        with d_tempdir() as directory:
            with patch.dict(os.environ, {}, clear=True), patch("audit_ext.common.os", **{"name": "posix", "environ": {}}), \
                    patch.object(tempfile, "gettempdir", return_value=directory):
                self.assertEqual(scratch_parent(), Path(directory).resolve())

    def test_oversized_integer_and_deep_json_are_input_failures(self):
        with self.assertRaises(InputFailure):
            parse_json(b'{"value":' + b"1" * 4301 + b"}")
        with patch("audit_ext.common.json.loads", side_effect=RecursionError("nesting limit")), self.assertRaises(InputFailure):
            parse_json(b"[]")

    def test_implementation_inventory_excludes_outputs_and_secrets(self):
        fingerprint = implementation_fingerprint()
        self.assertEqual(len(fingerprint["sha256"]), 64)
        names = [item["path"] for item in fingerprint["files"]]
        self.assertEqual(names, sorted(names))
        self.assertIn("audit_ext/provenance.py", names)
        self.assertTrue(all(not name.startswith("audit_ext/evidence/") for name in names))
        self.assertTrue(all(".env" not in name and "keystore" not in name for name in names))

    def test_report_records_actual_command_and_source_fingerprint(self):
        metadata = report_provenance(["original", "--stdout", "json"])
        self.assertEqual(metadata["invocation"][-3:], ["original", "--stdout", "json"])
        self.assertEqual(metadata["implementation"], implementation_fingerprint())
        self.assertIn("+00:00", metadata["generated_at_utc"])
        self.assertEqual(metadata["independent_machine_execution"], "not_verified")
        json.dumps(metadata, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
