import sys

sys.dont_write_bytecode = True

import argparse
import platform
import tempfile
import unittest
from importlib.metadata import version
from unittest.mock import patch

from audit_ext.__main__ import output_path, print_summary, write_outputs
from audit_ext.common import EXT_ROOT, PROJECT_ROOT, compare_snapshots, finding, protected_snapshot, summarize, exit_code, scratch_parent
from audit_ext.provenance import report_provenance


class EvidenceResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.items = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.items.append(finding("tests", test.id(), "unittest", "pass", "TEST_PASSED"))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.items.append(finding("tests", test.id(), "unittest", "fail", "TEST_FAILED", error_type=err[0].__name__))

    def addError(self, test, err):
        super().addError(test, err)
        self.items.append(finding("tests", test.id(), "unittest", "error", "TEST_ERROR", error_type=err[0].__name__))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.items.append(finding("tests", test.id(), "unittest", "not_run", "TEST_SKIPPED", reason=reason))

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.items.append(finding("tests", test.id(), "unittest", "fail", "TEST_UNEXPECTED_SUCCESS"))

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.items.append(finding("tests", test.id(), "unittest", "not_verified", "TEST_EXPECTED_FAILURE", error_type=err[0].__name__))

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            status = "fail" if issubclass(err[0], test.failureException) else "error"
            self.items.append(finding("tests", subtest.id(), "subtest", status, "SUBTEST_FAILED", error_type=err[0].__name__))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run legacy and extension unittests offline in guarded platform-specific scratch directories.")
    parser.add_argument("--suite", choices=["all", "legacy", "core", "validation", "matrix"], default="all")
    parser.add_argument("--json", dest="json_path")
    parser.add_argument("--csv", dest="csv_path")
    args = parser.parse_args(argv)
    if args.json_path:
        output_path(args.json_path, ".json")
    if args.csv_path:
        output_path(args.csv_path, ".csv")
    before = protected_snapshot(PROJECT_ROOT)
    loader = unittest.TestLoader()
    if args.suite == "all":
        groups = [("legacy", loader.loadTestsFromName("test_audit")),
                  ("extension", loader.discover(str(EXT_ROOT / "tests"), pattern="test_*.py"))]
    elif args.suite == "legacy":
        groups = [("legacy", loader.loadTestsFromName("test_audit"))]
    elif args.suite == "core":
        groups = [("core", loader.loadTestsFromNames([
            "audit_ext.tests.test_replay", "audit_ext.tests.test_schema", "audit_ext.tests.test_cli",
            "audit_ext.tests.test_portability", "audit_ext.tests.test_candidate",
            "audit_ext.tests.test_execution_lag", "audit_ext.tests.test_semantic",
        ]))]
    else:
        groups = [(args.suite, loader.loadTestsFromName(f"audit_ext.tests.test_{args.suite}"))]
    rows, counts = [], {}
    temporary_parent = scratch_parent()
    with patch.object(tempfile, "tempdir", str(temporary_parent)), \
         patch("socket.socket.connect", side_effect=AssertionError("Network is prohibited in offline regression")), \
         patch("socket.socket.connect_ex", side_effect=AssertionError("Network is prohibited in offline regression")):
        for name, suite in groups:
            result = unittest.TextTestRunner(verbosity=1, resultclass=EvidenceResult).run(suite)
            rows.extend(result.items)
            rows.append(finding("test_groups", name, "unittest_result", "pass" if result.wasSuccessful() else "fail",
                                "UNITTEST_GROUP_PASSED" if result.wasSuccessful() else "UNITTEST_GROUP_FAILED"))
            count_ok = result.testsRun == 34 if name == "legacy" else result.testsRun > 0
            rows.append(finding("test_groups", name, "test_count", "pass" if count_ok else "fail",
                                "TEST_COUNT_VALID" if count_ok else "TEST_COUNT_INVALID", observed=result.testsRun))
            counts[name] = {"tests_run": result.testsRun, "failures": len(result.failures),
                            "errors": len(result.errors), "skipped": len(result.skipped),
                            "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses)}
    rows.append(compare_snapshots(before, protected_snapshot(PROJECT_ROOT)))
    report = {
        "schema": "msbd5017.audit_ext.test_report.v1", "counts": counts,
        "environment": {"python": platform.python_version(), **{name: version(name) for name in ("numpy", "pandas", "pydantic", "web3")}},
        "network": "socket connections blocked during tests", "scratch_parent": str(temporary_parent),
        "provenance": report_provenance(argv, "audit_ext.regression"),
        "summary": summarize(rows), "findings": rows,
    }
    write_outputs(report, args.json_path, args.csv_path)
    print_summary(report)
    return exit_code(rows)


if __name__ == "__main__":
    sys.exit(main())
