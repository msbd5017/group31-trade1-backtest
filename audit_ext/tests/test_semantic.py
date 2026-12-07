import copy
import csv
import io
import json
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import merkle
import records
from audit_ext import semantic
from audit_ext.common import InputFailure, PROJECT_ROOT, d_tempdir, parse_json

SAMPLE = "equal_weight_monthly__lag1__cost0p0000"


def sample_record():
    return parse_json((PROJECT_ROOT / f"results/records/{SAMPLE}.json").read_bytes())


def csv_blob(columns, dates, token="0.0000000000"):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(columns)
    for day in dates:
        writer.writerow([day if column == "Date" else "0" if column in ("rebalance", "scheduled_rebalance")
                         else "" if column == "risk_event" else token for column in columns])
    return stream.getvalue().encode()


def change_cell(blob, column, value, position=0):
    rows = list(csv.reader(io.StringIO(blob.decode(), newline="")))
    rows[position + 1][rows[0].index(column)] = value
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    return stream.getvalue().encode()


def small_source(run_id="case_a", token="0.0000000000"):
    payload = sample_record()
    payload["run_id"] = run_id
    payload["params"]["n_assets"] = 1
    payload["panel"] = {"columns": ["SPY"], "rows": 3, "start": "2020-01-02", "end": "2020-01-06"}
    payload["data"]["tickers"] = ["SPY"]
    payload["data"]["files"] = ["SPY.csv"]
    payload["evaluation"] = {"primary_window": "full", "windows": {"full": {
        "start": "2020-01-03", "end": "2020-01-06", "first_session": "2020-01-03",
        "last_session": "2020-01-06", "role": "descriptive"}}}
    metric = payload["metrics"]["full"]
    metric["n_days"] = 2
    metric["max_drawdown_date"] = "2020-01-06"
    payload["metrics"] = {"full": metric}
    blobs = {}
    for index, item in enumerate(payload["artifacts"]):
        kind = "logs" if index else "daily"
        dates = ["2020-01-02", "2020-01-03", "2020-01-06"] if index else ["2020-01-03", "2020-01-06"]
        item["path"] = f"results/{kind}/{run_id}.csv"
        item["columns"] = ["Date", "net_return", "nav", "drawdown", "turnover",
                           "scheduled_rebalance" if index else "rebalance", "risk_event", "cash", "weight_SPY"]
        if index:
            item["columns"].append("scheduled_target_SPY")
        item.update(rows=len(dates), start=dates[0], end=dates[-1])
        blobs[item["path"]] = csv_blob(item["columns"], dates, token)
        item["sha256"] = semantic.digest(blobs[item["path"]])
    return payload, blobs


def normalized_pair(**kwargs):
    return semantic.normalize_record(*small_source(**kwargs))


def provenance(environment="local"):
    return {"schema": "msbd5017.semantic_provenance.v2", "source": "published",
            "generation_mode": "checked_published_artifacts", "environment": environment,
            "cross_machine": "not_verified", "broadcast": "none"}


@contextmanager
def scratch():
    with d_tempdir(prefix="msbd5017-semantic-test-") as directory:
        root = Path(directory)
        evidence = root / "audit_ext/evidence"
        evidence.mkdir(parents=True)
        with patch.object(semantic, "EVIDENCE_ROOT", evidence):
            yield root, evidence


@contextmanager
def small_package():
    with scratch() as (root, evidence), patch.object(semantic, "COUNT", 2):
        output = evidence / "package"
        tree = semantic._write_package(output, [normalized_pair(run_id="case_a"), normalized_pair(run_id="case_b")], provenance())
        yield root, output, tree


class DecimalAndSequenceTests(unittest.TestCase):
    def test_decimal_text_half_even_not_binary_float(self):
        expected = {"0.1234565": "0.123456", "0.1234575": "0.123458", "0.0000005": "0.000000",
                    "-0.0000005": "0.000000", "0.1": "0.100000", "1e0": "1.000000"}
        for text, value in expected.items():
            self.assertEqual(semantic.normalize_decimal(text), value)
        self.assertEqual(semantic.normalize_decimal("123456789012345678901234567890.1234565"),
                         "123456789012345678901234567890.123456")
        for value in (0.1, None, "nan", "NaN", "inf", "-Infinity", "", "1_0"):
            with self.subTest(value=value), self.assertRaises(InputFailure):
                semantic.normalize_decimal(value)

    def test_quantization_is_not_tolerance_equivalence(self):
        from audit_ext.replay import ATOL, RTOL, compare_csv
        values = ("0.1234564999", "0.1234565001")
        self.assertLess(abs(float(values[0]) - float(values[1])), ATOL + RTOL * abs(float(values[1])))
        item = {"columns": ["Date", "nav"], "rows": 1, "start": "2020-01-02", "end": "2020-01-02"}
        blobs = [f"Date,nav\n2020-01-02,{value}\n".encode() for value in values]
        findings = compare_csv(*blobs, "boundary", expected_columns=item["columns"])
        self.assertTrue(all(row["status"] == "pass" for row in findings if row["channel"] == "numeric_replay"))
        normalized = [semantic.normalize_csv(blob, item) for blob in blobs]
        self.assertNotEqual(semantic.digest(normalized[0]), semantic.digest(normalized[1]))
        self.assertIn("NOT rtol/atol equivalence", semantic.POLICY["not_tolerance_equivalence"])

    def test_formatting_and_negative_zero_equal(self):
        item = {"columns": ["Date", "nav"], "rows": 1, "start": "2020-01-02", "end": "2020-01-02"}
        a = b'Date,nav\r\n"2020-01-02","-0.0000000000"\r\n'
        b = b"Date,nav\n2020-01-02,0e0\n"
        self.assertNotEqual(semantic.digest(a), semantic.digest(b))
        self.assertEqual(semantic.normalize_csv(a, item), semantic.normalize_csv(b, item))
        self.assertEqual(semantic.normalize_csv(a, item), b"Date,nav\n2020-01-02,0.000000\n")

    def test_nonfinite_or_missing_sequences_rejected_daily_and_log(self):
        payload, blobs = small_source()
        for item in payload["artifacts"]:
            for token in ("nan", "NaN", "inf", "-inf", "", "1e999"):
                with self.subTest(path=item["path"], token=token), self.assertRaises(InputFailure):
                    semantic.normalize_csv(change_cell(blobs[item["path"]], "nav", token), item)

    def test_dates_flags_events_exact_or_rejected(self):
        payload, blobs = small_source()
        for item in payload["artifacts"]:
            raw = blobs[item["path"]]
            baseline = semantic.digest(semantic.normalize_csv(raw, item))
            flag = "scheduled_rebalance" if item["scope"] == "full_price_panel" else "rebalance"
            for column, token in ((flag, "1"), ("risk_event", "stop_liquidation"), ("risk_event", "stop_reentry")):
                self.assertNotEqual(baseline, semantic.digest(semantic.normalize_csv(change_cell(raw, column, token), item)))
            for column, token in ((flag, "1.0"), (flag, "0.0000000001"), ("risk_event", "NA"),
                                  ("risk_event", "null"), ("Date", "2020-02-30"), ("Date", "2020-01-06")):
                with self.subTest(column=column, token=token), self.assertRaises(InputFailure):
                    semantic.normalize_csv(change_cell(raw, column, token), item)
            with self.assertRaises(InputFailure) as caught:
                semantic.normalize_csv(change_cell(raw, "Date", "2020-01-01"), item)
            self.assertEqual(caught.exception.code, "CSV_METADATA_MISMATCH")

    def test_valid_interior_date_change_changes_digest(self):
        payload, blobs = small_source()
        item = payload["artifacts"][1]
        raw = blobs[item["path"]]
        changed = change_cell(raw, "Date", "2020-01-04", position=1)
        self.assertNotEqual(semantic.digest(semantic.normalize_csv(raw, item)), semantic.digest(semantic.normalize_csv(changed, item)))

    def test_metadata_and_header_validation(self):
        payload, blobs = small_source()
        item = payload["artifacts"][0]
        for key, value in (("rows", 3), ("rows", 2.0), ("start", "2020-01-02"),
                           ("end", "2020-01-07"), ("columns", list(reversed(item["columns"])))):
            changed = {**item, key: value}
            with self.subTest(key=key), self.assertRaises(InputFailure):
                semantic.normalize_csv(blobs[item["path"]], changed)
        for blob in (b"", b"Date,nav,nav\n2020-01-03,0,0\n", b"Date,nav\n2020-01-03,0,0\n"):
            with self.assertRaises(InputFailure):
                semantic.normalize_csv(blob, item)


class RecordTests(unittest.TestCase):
    def test_sample_full_frozen_record_and_both_artifacts(self):
        source = sample_record()
        blobs = {item["path"]: (PROJECT_ROOT / item["path"]).read_bytes() for item in source["artifacts"]}
        result, normalized = semantic.normalize_record(source, blobs)
        self.assertEqual(result["schema"], "msbd5017.semantic_run.v2")
        self.assertEqual(result["policy_sha256"], semantic.digest(semantic.POLICY_BYTES))
        self.assertNotIn("environment", result)
        self.assertNotIn("canonical", result)
        self.assertEqual(result["code"], source["code"])
        self.assertEqual(result["data"], source["data"])
        for before, after in zip(source["artifacts"], result["artifacts"]):
            self.assertNotIn("sha256", after)
            self.assertNotIn("format", after)
            self.assertEqual(after["rows"], before["rows"])
            self.assertEqual(after["columns"], before["columns"])
            self.assertEqual(after["sequence_sha256"], semantic.digest(normalized[after["path"]]))
            self.assertNotIn(b"\r", normalized[after["path"]])
            self.assertEqual(semantic.normalize_csv(normalized[after["path"]], after), normalized[after["path"]])
        self.assertGreater(result["artifacts"][1]["rows"], result["artifacts"][0]["rows"])
        self.assertEqual(semantic._normalized_record(result, normalized, semantic_input=True), (result, normalized))

    def test_metric_nan_explicit_undefined_not_missing(self):
        source, blobs = small_source()
        source["metrics"]["full"]["sharpe"] = "nan"
        result, _ = semantic.normalize_record(source, blobs)
        self.assertIsNone(result["metrics"]["full"]["sharpe"])
        self.assertIn(b'"sharpe":null', semantic.canonical_bytes(result))
        for token in (None, "NaN", "inf", "-inf", "", 1.0, "0.1234565"):
            changed = copy.deepcopy(source)
            changed["metrics"]["full"]["sharpe"] = token
            with self.subTest(token=token), self.assertRaises(InputFailure):
                semantic.normalize_record(changed, blobs)
        for mutation in ("missing", "extra", "window", "bool_count"):
            changed = copy.deepcopy(source)
            if mutation == "missing":
                del changed["metrics"]["full"]["sharpe"]
            elif mutation == "extra":
                changed["metrics"]["full"]["extra"] = "0.000000"
            elif mutation == "window":
                changed["metrics"]["other"] = copy.deepcopy(changed["metrics"]["full"])
            else:
                changed["metrics"]["full"]["n_days"] = True
            with self.subTest(mutation=mutation), self.assertRaises(InputFailure):
                semantic.normalize_record(changed, blobs)

    def test_fixed_context_types_and_signed_zero(self):
        source, blobs = small_source()
        source["params"].update(text="-0.000000", integer=0, boolean=False, nothing=None, identifier="-0", four="-0.0000")
        source["cost_bps"] = "-0.0000"
        source["execution"]["cash_daily_return"] = "-0.000000"
        source["metrics"]["full"]["avg_cash"] = "-0.000000"
        result, _ = semantic.normalize_record(source, blobs)
        self.assertEqual(result["params"], {**source["params"], "text": "0.000000"})
        self.assertIs(type(result["params"]["integer"]), int)
        self.assertIs(type(result["params"]["boolean"]), bool)
        self.assertIsNone(result["params"]["nothing"])
        self.assertEqual(result["cost_bps"], "0.0000")
        self.assertEqual(result["execution"]["cash_daily_return"], "0.000000")
        self.assertEqual(result["metrics"]["full"]["avg_cash"], "0.000000")
        for field, value in (("cost_bps", 0), ("cost_bps", "0.000000"), ("execution_lag", "1"), ("execution_lag", True)):
            changed = copy.deepcopy(source)
            changed[field] = value
            with self.assertRaises(InputFailure):
                semantic.normalize_record(changed, blobs)
        source["params"]["bad"] = 0.0
        with self.assertRaises(InputFailure):
            semantic.normalize_record(source, blobs)

    def test_environment_raw_formatting_and_generator_excluded(self):
        source, blobs = small_source(token="-0.0000000000")
        baseline = semantic.normalize_record(source, blobs)
        changed = copy.deepcopy(source)
        changed["environment"] = {"python": "other", "numpy": "other", "pandas": "other", "platform": "other"}
        changed["generator"] = {"sha256": "f" * 64}
        changed["provenance"] = "other machine"
        changed["generation_mode"] = "different"
        reformatted = {path: blob.replace(b"-0.0000000000", b"0e0").replace(b"\n", b"\r\n") for path, blob in blobs.items()}
        for item in changed["artifacts"]:
            item["sha256"] = semantic.digest(reformatted[item["path"]])
        self.assertNotEqual(records.digest_of(source), records.digest_of(changed))
        self.assertEqual(semantic.normalize_record(changed, reformatted), baseline)

    def test_strategy_input_and_configuration_changes_hash(self):
        source, blobs = small_source()
        baseline = semantic.digest(semantic.canonical_bytes(semantic.normalize_record(source, blobs)[0]))
        for field in ("strategy", "params", "cost_bps", "execution_lag", "trading_days", "data", "code", "evaluation"):
            changed = copy.deepcopy(source)
            if field == "strategy":
                changed[field] = "buy_and_hold_SPY"
            elif field == "params":
                changed[field]["n_assets"] = 2
            elif field == "cost_bps":
                changed[field] = "5.0000"
            elif field in ("execution_lag", "trading_days"):
                changed[field] += 1
            elif field in ("data", "code"):
                changed[field]["sha256"] = "f" * 64
            else:
                changed[field]["windows"]["full"]["role"] = "holdout"
            with self.subTest(field=field):
                actual = semantic.digest(semantic.canonical_bytes(semantic.normalize_record(changed, blobs)[0]))
                self.assertNotEqual(actual, baseline)

    def test_full_log_target_is_in_hash_scope(self):
        source, blobs = small_source()
        before = semantic.normalize_record(source, blobs)[0]
        path = source["artifacts"][1]["path"]
        blobs[path] = change_cell(blobs[path], "scheduled_target_SPY", "0.1000000000")
        after = semantic.normalize_record(source, blobs)[0]
        self.assertEqual(before["artifacts"][0], after["artifacts"][0])
        self.assertNotEqual(before["artifacts"][1]["sequence_sha256"], after["artifacts"][1]["sequence_sha256"])


class PackageTests(unittest.TestCase):
    def test_complete_small_tree_and_proofs_recomputed(self):
        with small_package() as (_, output, tree):
            report = semantic.check_package(output)
            self.assertEqual(report["status"], "pass", report)
            self.assertEqual(report["root"], tree["root"])
            self.assertEqual(tree["label"], "msbd5017.merkle.v2")
            for leaf in tree["leaves"]:
                proof = parse_json((output / f"proofs/{leaf['run_id']}.proof.json").read_bytes())
                self.assertEqual(merkle.root_from_proof(leaf["sha256"], leaf["index"], proof["proof"]), tree["root"])
            self.assertNotEqual(tree["root"], merkle.node(tree["leaves"][1]["sha256"], tree["leaves"][0]["sha256"]))
            self.assertEqual(report["cross_machine"], "not_verified")

    def test_corruption_detected(self):
        for mutation in ("csv", "format", "record", "sidecar", "proof", "tree", "manifest", "policy", "provenance", "extra"):
            with self.subTest(mutation=mutation), small_package() as (_, output, _):
                if mutation in ("csv", "format"):
                    path = output / "sequences/daily/case_a.csv"
                    raw = path.read_bytes()
                    path.write_bytes(change_cell(raw, "nav", "0.100000") if mutation == "csv" else raw.replace(b"\n", b"\r\n"))
                elif mutation == "record":
                    path = output / "records/case_a.json"
                    record = parse_json(path.read_bytes())
                    record["strategy"] = "changed"
                    path.write_bytes(semantic.canonical_bytes(record))
                elif mutation == "sidecar":
                    (output / "records/case_a.sha256").write_bytes(b"f" * 64 + b"\n")
                elif mutation == "proof":
                    path = output / "proofs/case_a.proof.json"
                    proof = parse_json(path.read_bytes())
                    proof["proof"][0] = "f" * 64
                    path.write_bytes(semantic.canonical_bytes(proof))
                elif mutation in ("tree", "manifest"):
                    path = output / ("tree_v2.json" if mutation == "tree" else "semantic_manifest.json")
                    payload = parse_json(path.read_bytes())
                    if mutation == "tree":
                        payload["levels"][0][0] = "f" * 64
                    else:
                        payload["records"][0]["sha256"] = "f" * 64
                    path.write_bytes(semantic.canonical_bytes(payload))
                elif mutation == "policy":
                    (output / "semantic_policy.json").write_bytes(b"{}")
                elif mutation == "provenance":
                    (output / "provenance_manifest.sha256").write_bytes(b"f" * 64 + b"\n")
                else:
                    (output / "extra.txt").write_bytes(b"unexpected")
                self.assertEqual(semantic.check_package(output)["status"], "fail")

    def test_compare_checks_both_and_reports_exact_mismatch(self):
        with small_package() as (_, left, _):
            right = left.parent / "right"
            semantic._write_package(right, [normalized_pair(run_id="case_a", token="0.1000000000"),
                                            normalized_pair(run_id="case_b")], provenance())
            compared = semantic.compare_packages(left, right)
            self.assertEqual(compared["status"], "fail")
            self.assertFalse(compared["roots_equal"])
            self.assertEqual([row["run_id"] for row in compared["record_mismatches"]], ["case_a"])
            (left / "records/case_a.sha256").write_bytes(b"corrupt")
            with patch.object(semantic, "check_package", wraps=semantic.check_package) as checker:
                invalid = semantic.compare_packages(left, right)
                self.assertEqual(checker.call_count, 2)
            self.assertIsNone(invalid["roots_equal"])
            self.assertEqual(invalid["right"]["status"], "pass")

    def test_provenance_environment_does_not_change_root(self):
        with small_package() as (_, left, tree):
            right = left.parent / "right"
            semantic._write_package(right, [normalized_pair(run_id="case_a", token="-0.0000000000"),
                                            normalized_pair(run_id="case_b", token="0e0")], provenance("different platform"))
            compared = semantic.compare_packages(left, right)
            self.assertEqual(compared["status"], "pass", compared)
            self.assertEqual(compared["left"]["root"], tree["root"])
            self.assertTrue(compared["roots_equal"])
            self.assertEqual(compared["record_mismatches"], [])

    def test_create_only_scope_and_link_refusal(self):
        with scratch() as (root, evidence):
            for output in (root / "results/new", root / "merkle/new", root / "data/new", root / "contracts/new", evidence):
                with self.subTest(output=output), self.assertRaises(InputFailure):
                    semantic._output_path(output)
            output = evidence / "new"
            self.assertEqual(semantic._output_path(output), output.resolve())
            output.mkdir()
            with self.assertRaises(InputFailure) as caught:
                semantic._output_path(output)
            self.assertEqual(caught.exception.code, "OUTPUT_EXISTS")
            for method in ("is_symlink", "is_junction"):
                with patch.object(Path, method, return_value=True), self.assertRaises(InputFailure):
                    semantic._output_path(evidence / "linked")
        with small_package() as (_, output, _), patch.object(Path, "is_junction", return_value=True):
            self.assertEqual(semantic.check_package(output)["status"], "fail")

    def test_source_validation_blocks_replay_and_output_creation(self):
        from audit_ext.common import finding
        with scratch() as (root, evidence), patch("audit_ext.validate.validate_package", return_value=(
                {}, [finding("structure", root, "package", "fail", "SYNTHETIC_INVALID")])) as validator, \
                patch.object(records, "reproduce_run") as engine:
            output = evidence / "never-created"
            with self.assertRaises(InputFailure) as caught:
                semantic.build_batch(root, "replay", output)
            self.assertEqual(caught.exception.code, "SOURCE_PACKAGE_INVALID")
            validator.assert_called_once()
            engine.assert_not_called()
            self.assertFalse(output.exists())

    def test_safe_code_data_paths_before_fingerprint_helper(self):
        with scratch() as (root, _):
            payload, _ = small_source()
            payload["code"]["files"][0] = "../candidate.py"
            with patch.object(records, "_fingerprint") as fingerprint, self.assertRaises(InputFailure):
                semantic._verify_inputs(root, payload)
            fingerprint.assert_not_called()
            payload, _ = small_source()
            # Candidate code is only hashed; linked first input is refused before reads.
            target = root / payload["code"]["files"][0]
            target.write_bytes(b"raise AssertionError('candidate must never be imported')\n")
            with patch.object(Path, "is_symlink", lambda path: path == target), \
                    patch.object(records, "_fingerprint") as fingerprint, self.assertRaises(InputFailure):
                semantic._verify_inputs(root, payload)
            fingerprint.assert_not_called()

    def test_replay_rejects_candidate_code_different_from_installed_engine(self):
        from audit_ext.common import finding
        with scratch() as (root, evidence), patch.object(semantic, "COUNT", 2):
            payload, blobs = small_source()
            checks = [finding("structure", root, "package", "pass", "SYNTHETIC_VALID")]
            docs = {"manifest": {"records": [{"run_id": "case_a"}, {"run_id": "case_b"}]}}
            with patch("audit_ext.validate.validate_package", return_value=(docs, checks)), \
                    patch("audit_ext.replay.load_record", return_value=(payload, records.canonical_bytes(payload))), \
                    patch("audit_ext.replay.record_integrity", return_value=(checks, blobs)), \
                    patch.object(Path, "is_file", return_value=True), \
                    patch.object(records, "_fingerprint", side_effect=[payload["code"]["sha256"],
                                                                       payload["data"]["sha256"], "f" * 64]), \
                    patch.object(records, "reproduce_run") as engine:
                with self.assertRaises(InputFailure) as caught:
                    semantic.build_batch(root, "replay", evidence / "blocked")
                self.assertEqual(caught.exception.code, "SHARED_ENGINE_FINGERPRINT_MISMATCH")
                engine.assert_not_called()
                self.assertFalse((evidence / "blocked").exists())

    def test_cli_json_check_compare_and_failure(self):
        with small_package() as (_, output, _):
            for args in (["check", "--root", str(output)], ["compare", "--left", str(output), "--right", str(output)]):
                stream = io.StringIO()
                with redirect_stdout(stream):
                    status = semantic.main(args)
                self.assertEqual(status, 0)
                report = json.loads(stream.getvalue())
                self.assertEqual(report["status"], "pass")
                self.assertEqual(report["cross_machine"], "not_verified")
                self.assertEqual(report["broadcast"], "none")
            stream = io.StringIO()
            with redirect_stdout(stream):
                status = semantic.main(["build", "--root", str(output), "--source", "replay", "--output", str(output)])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(stream.getvalue())["code"], "OUTPUT_EXISTS")


if __name__ == "__main__":
    unittest.main()
