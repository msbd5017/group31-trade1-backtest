import unittest
from pathlib import Path
from unittest.mock import patch

from audit_ext import candidate
from audit_ext.common import PROJECT_ROOT, InputFailure, d_tempdir


class CandidateTests(unittest.TestCase):
    def test_frozen_and_existing_outputs_refused_before_generation(self):
        for output in (PROJECT_ROOT / "results", PROJECT_ROOT / "audit_ext/evidence", "../results"):
            with self.subTest(output=output), patch.object(candidate, "validate_package") as validate, self.assertRaises((InputFailure, ValueError)):
                candidate.build_candidate(PROJECT_ROOT, output)
            validate.assert_not_called()

    def test_invalid_original_prevents_output_creation(self):
        with d_tempdir() as directory:
            extension = Path(directory) / "audit_ext"
            extension.mkdir()
            with patch.object(candidate, "EXT_ROOT", extension), \
                    patch.object(candidate, "validate_package", return_value=({}, [{"channel": "structure", "required": True, "status": "fail"}])), \
                    self.assertRaises(InputFailure):
                candidate.build_candidate(PROJECT_ROOT, "evidence/new")
            self.assertFalse((extension / "evidence/new").exists())


if __name__ == "__main__":
    unittest.main()
