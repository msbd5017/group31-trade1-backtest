"""Offline schema tests. All scratch files live under common.d_tempdir()."""

import copy
import json
import re
import unittest
from collections import Counter
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from audit_ext import common
from audit_ext.common import EXT_ROOT, PROJECT_ROOT, d_tempdir, parse_json
from audit_ext.schema import MODELS, export_schema, validate_document
from records import canonical_bytes


EXPECTED_COUNTS = {
    "record": 64, "manifest": 1, "tree": 1, "proof": 64,
    "calldata_receipt": 1, "digest_receipt": 1, "merkle_receipt": 1,
}


def frozen_documents():
    return (
        [(path, "record") for path in sorted((PROJECT_ROOT / "results/records").glob("*.json"))]
        + [(PROJECT_ROOT / "results/manifest_v1.json", "manifest")]
        + [(PROJECT_ROOT / "merkle/tree_v1.json", "tree")]
        + [(path, "proof") for path in sorted((PROJECT_ROOT / "merkle/proofs").glob("*.proof.json"))]
        + [(PROJECT_ROOT / "results/anchors/manifest_v1.anchor.json", "calldata_receipt")]
        + [(PROJECT_ROOT / "onchain/deployments/sepolia.json", "digest_receipt")]
        + [(PROJECT_ROOT / "onchain/deployments/sepolia-merkle.json", "merkle_receipt")]
    )


def at(document, path):
    for part in path:
        document = document[part]
    return document


def replaced(document, path, value):
    result = copy.deepcopy(document)
    at(result, path[:-1])[path[-1]] = value
    return result


class SchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.documents = frozen_documents()
        cls.samples = {}
        cls.strategies = {}
        for path, kind in cls.documents:
            raw = parse_json(path.read_bytes())
            cls.samples.setdefault(kind, raw)
            if kind == "record":
                cls.strategies.setdefault(raw["strategy"], raw)
                if raw["stop_loss"] is not None:
                    cls.stopped = raw

    def setUp(self):
        directory = d_tempdir(prefix="msbd5017-schema-test-")
        self.addCleanup(directory.cleanup)
        self.temp = Path(directory.name)
        self.assertTrue(self.temp.resolve().is_relative_to(common.scratch_parent()))

    def load(self, document, kind="record", *, blob=None):
        path = self.temp / f"{kind}.json"
        path.write_bytes(canonical_bytes(document) if blob is None else blob)
        return validate_document(path, kind)

    def assert_valid(self, document, kind="record"):
        raw, rows = self.load(document, kind)
        self.assertEqual(raw, document)
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual([row["channel"] for row in rows], ["structure", "serialization"])
        self.assertTrue(all(row["status"] == "pass" and row["passed"] is True for row in rows), rows)
        return raw, rows

    def assert_invalid(self, document, kind="record"):
        with self.assertRaises(ValidationError):
            MODELS[kind].model_validate(document, strict=True)

    def modeled_objects(self):
        # Dynamic window-name maps are deliberately not fixed-field models.
        for strategy, record in self.strategies.items():
            paths = [(), ("params",), ("panel",), ("data",), ("code",),
                     ("environment",), ("evaluation",), ("execution",),
                     ("artifacts", 0), ("artifacts", 1)]
            paths += [("evaluation", "windows", key) for key in record["evaluation"]["windows"]]
            paths += [("metrics", key) for key in record["metrics"]]
            for path in paths:
                yield "record", strategy, record, path
        yield "record", "stopped", self.stopped, ("stop_loss",)
        nested = {
            "manifest": [(), ("environment",), ("records", 0), ("records", 0, "environment"), ("summary",), ("generator",)],
            "tree": [(), ("leaves", 0)],
            "proof": [()],
            "calldata_receipt": [()],
            "digest_receipt": [(), ("deploy",), ("register",)],
            "merkle_receipt": [(), ("deploy",), ("register",)],
        }
        for kind, paths in nested.items():
            for path in paths:
                yield kind, kind, self.samples[kind], path

    def test_all_133_real_documents(self):
        self.assertEqual(dict(Counter(kind for _, kind in self.documents)), EXPECTED_COUNTS)
        self.assertEqual(len(self.documents), 133)
        for path, kind in self.documents:
            with self.subTest(kind=kind, path=str(path)):
                before = path.read_bytes()
                raw, rows = validate_document(path, kind)
                self.assertEqual(raw, parse_json(before))
                self.assertEqual(len(rows), 2, rows)
                self.assertTrue(all(row["status"] == "pass" for row in rows), rows)
                self.assertEqual(path.read_bytes(), before)
                expected = "CANONICAL_JSON" if kind in {"record", "manifest"} else "JSON_VALID_NO_CANONICAL_CONTRACT"
                self.assertEqual(rows[1]["code"], expected)

    def test_export_matches_checked_in_schema(self):
        generated = export_schema()
        self.assertEqual(generated, parse_json((EXT_ROOT / "schemas.json").read_bytes()))
        self.assertEqual(generated["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(set(generated["kinds"]), set(EXPECTED_COUNTS))
        self.assertEqual(generated["anyOf"], list(generated["kinds"].values()))

    def test_export_has_descriptions_required_fields_and_resolvable_refs(self):
        schema = export_schema()
        for name, definition in schema["$defs"].items():
            if "properties" not in definition:
                continue
            with self.subTest(model=name):
                self.assertFalse(definition["additionalProperties"])
                self.assertEqual(set(definition["properties"]), set(definition["required"]))
                for field, spec in definition["properties"].items():
                    self.assertTrue(spec.get("description"), (name, field))
                    self.assertTrue(spec["description"].isascii(), (name, field))
        def visit(value):
            if isinstance(value, dict):
                if "$ref" in value:
                    self.assertTrue(value["$ref"].startswith("#/$defs/"))
                    self.assertIn(value["$ref"].removeprefix("#/$defs/"), schema["$defs"])
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)
        visit(schema)
        record = schema["$defs"]["Record"]
        self.assertEqual(record["discriminator"]["propertyName"], "strategy")
        self.assertEqual(set(record["discriminator"]["mapping"]), set(self.strategies))

    def test_export_path_component_restrictions(self):
        definitions = export_schema()["$defs"]
        specs = [definitions[model]["properties"][field] for model, field in [
            ("Artifact", "path"), ("FileDigest", "path"), ("CalldataReceipt", "manifest"),
        ]]
        specs += [definitions[model]["properties"]["files"]["items"] for model in [
            "CodeFingerprint", "DataFingerprint",
        ]]
        unsafe = [".", "..", "a/../b", "a/./b", "a/file.", "a/file ", "NUL .txt",
                  "a/COM1.json", "a/lpt9", "COM\u00b3.txt", "conout$", "a/.ENV.local",
                  "a/myKEYSTORE/file", "a/Private.KEY", "CREDENTIALS.JSON", "a/SECRETS.json",
                  "a/private.PEM", "a//b", "../b", "D:/file", "/file", "a\\b", "a/\nb"]
        safe = ["folder with spaces/source.py", "a/.hidden", "a/COM10.csv", "a/LPT0.csv",
                "a/console.txt", "a/env.csv", "a/public.keys", "a/mycredentials.json", "a/file..csv"]
        for spec in specs:
            # Check just the exported lexical keywords, not a schema interpreter.
            forbidden = [item["not"]["pattern"] for item in spec["allOf"]]
            for value in unsafe:
                with self.subTest(value=value, title=spec.get("title")):
                    self.assertTrue(re.search(spec["pattern"], value) is None or any(
                        re.search(pattern, value) for pattern in forbidden
                    ))
                    self.assert_invalid(replaced(self.samples["record"], ("artifacts", 0, "path"), value))
            for value in safe:
                with self.subTest(value=value):
                    self.assertIsNotNone(re.search(spec["pattern"], value))
                    self.assertFalse(any(re.search(pattern, value) for pattern in forbidden))
                    MODELS["record"].model_validate(replaced(self.samples["record"], ("artifacts", 0, "path"), value), strict=True)
        identifiers = definitions["Proof"]["properties"]["run_id"]
        self.assertEqual(identifiers["allOf"], specs[0]["allOf"])
        # Python Unicode case conversion remains authoritative at runtime.
        unicode_secret = "a/\u212aeystore/file.csv"
        self.assertFalse(any(re.search(item["not"]["pattern"], unicode_secret) for item in specs[0]["allOf"]))
        self.assert_invalid(replaced(self.samples["record"], ("artifacts", 0, "path"), unicode_secret))
        self.assertEqual(specs[0]["x-runtime-only-rules"][0]["id"], "path-component-policy")

    def test_export_scalar_lists_are_unique_not_object_lists(self):
        definitions = export_schema()["$defs"]
        fields = [("Panel", "columns"), ("Artifact", "columns"), ("DataFingerprint", "tickers"),
                  ("DataFingerprint", "files"), ("CodeFingerprint", "files")]
        for model, field in fields:
            self.assertIs(definitions[model]["properties"][field]["uniqueItems"], True)
        for model, field in [("Manifest", "records"), ("Tree", "leaves"), ("BuyAndHoldRecord", "artifacts")]:
            self.assertNotIn("uniqueItems", definitions[model]["properties"][field])
        self.assert_invalid(replaced(self.samples["record"], ("data", "tickers"), ["A", "A"]))
        MODELS["record"].model_validate(replaced(self.samples["record"], ("code", "files"), ["A.py", "a.py"]), strict=True)

    def test_export_tree_prefix_widths_keep_strict_runtime_lists(self):
        spec = export_schema()["$defs"]["Tree"]["properties"]["levels"]
        self.assertEqual((spec["minItems"], spec["maxItems"]), (7, 7))
        self.assertIs(spec["items"], False)
        self.assertEqual(len(spec["prefixItems"]), 7)
        for index, (level, width) in enumerate(zip(spec["prefixItems"], [64, 32, 16, 8, 4, 2, 1])):
            self.assertEqual(level["type"], "array")
            self.assertEqual((level["minItems"], level["maxItems"]), (width, width))
            self.assertEqual(level["items"], {"type": "string", "pattern": "^[0-9a-f]{64}$"})
            for length in [width - 1, width + 1]:
                self.assert_invalid(replaced(self.samples["tree"], ("levels", index), ["0" * 64] * length), "tree")
        tree = MODELS["tree"].model_validate(self.samples["tree"], strict=True)
        self.assertIs(type(tree.levels), list)
        self.assertTrue(all(type(level) is list for level in tree.levels))
        self.assert_invalid(replaced(self.samples["tree"], ("levels",), tuple(tree.levels)), "tree")
        self.assert_invalid(replaced(self.samples["tree"], ("levels", 0), tuple(tree.levels[0])), "tree")
        # Repeated hashes are legal; positional widths must not add uniqueness.
        repeated = replaced(self.samples["tree"], ("levels",), [["0" * 64] * width for width in [64, 32, 16, 8, 4, 2, 1]])
        MODELS["tree"].model_validate(repeated, strict=True)

    def test_export_metric_patterns_match_runtime_decimal_bounds(self):
        properties = export_schema()["$defs"]["Performance"]["properties"]
        bounds = {"volatility": (0, None), "annual_turnover": (0, None),
                  "total_return": (-1, None), "cagr": (-1, None),
                  "max_drawdown": (-1, 0), "avg_cash": (0, 1),
                  "sharpe": (None, None), "calmar": (None, None)}
        values = ["nan", "-2.000000", "-1.000001", "-1.000000", "-0.999999", "-0.000001",
                  "-0.000000", "0.000000", "0.000001", "0.999999", "1.000000", "1.000001",
                  "2.000000", "999999999999999999999999.999999"]
        for field, (lower, upper) in bounds.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    expected = value == "nan" or (
                        (lower is None or Decimal(value) >= lower) and
                        (upper is None or Decimal(value) <= upper)
                    )
                    self.assertEqual(re.fullmatch(properties[field]["pattern"], value) is not None, expected)
                    document = replaced(self.samples["record"], ("metrics", "full", field), value)
                    if expected:
                        MODELS["record"].model_validate(document, strict=True)
                    else:
                        self.assert_invalid(document)
        definitions = export_schema()["$defs"]
        cost = definitions["BuyAndHoldRecord"]["properties"]["cost_bps"]
        for value in ["0.0000", "-0.0000", "123.4567"]:
            self.assertIsNotNone(re.fullmatch(cost["pattern"], value))
        for value in ["-0.0001", "nan", "1.000000"]:
            self.assertIsNone(re.fullmatch(cost["pattern"], value))
        threshold = definitions["StopLoss"]["properties"]["threshold"]
        self.assertEqual(threshold["not"], {"const": "0.000000"})
        for value in ["0.000001", "0.999999"]:
            self.assertIsNotNone(re.fullmatch(threshold["pattern"], value))
            MODELS["record"].model_validate(replaced(self.stopped, ("stop_loss", "threshold"), value), strict=True)
        for value in ["nan", "-0.000000", "1.000000", "0.000000"]:
            self.assertTrue(re.fullmatch(threshold["pattern"], value) is None or value == threshold["not"]["const"])
            self.assert_invalid(replaced(self.stopped, ("stop_loss", "threshold"), value))
        # '$' alone is not a strict end anchor in every schema regex consumer.
        for spec in [properties[field] for field in bounds] + [cost, threshold]:
            self.assertEqual(spec["allOf"], [{"not": {"pattern": r"[\r\n]"}}])
            for value in ["0.100000\n", "nan\n", "0.1000\n", "0.100000\r\n"]:
                self.assertIsNotNone(re.search(spec["allOf"][0]["not"]["pattern"], value))
        for field in bounds:
            self.assert_invalid(replaced(self.samples["record"], ("metrics", "full", field), "nan\n"))
        self.assert_invalid(replaced(self.samples["record"], ("cost_bps",), "0.0000\n"))
        self.assert_invalid(replaced(self.stopped, ("stop_loss", "threshold"), "0.100000\n"))

    def test_export_documents_runtime_only_rules(self):
        schema = export_schema()
        rules = {rule["id"]: rule for rule in schema["x-runtime-only-rules"]}
        self.assertEqual(len(rules), len(schema["x-runtime-only-rules"]))
        self.assertTrue(all(rule["enforced_by"] and rule["rule"] for rule in rules.values()))
        self.assertIn("record-relationships", rules)
        self.assertIn("performance-event-counts", rules)
        self.assertIn("manifest-run-uniqueness", rules)
        self.assertIn("tree-leaf-order-and-uniqueness", rules)
        self.assertEqual(rules["filesystem-path-safety"]["phase"], "filesystem-access-elsewhere")
        self.assertEqual(rules["decimal-bounds"]["bounds"]["Threshold"], {
            "exclusiveMinimum": "0", "exclusiveMaximum": "1", "allow_nan": False,
        })
        self.assertEqual(rules["deployment-registration-order"]["models"], ["DigestReceipt", "MerkleReceipt"])
        spec = schema["$defs"]["Performance"]["properties"]["max_drawdown_date"]
        self.assertEqual(spec["format"], "date")
        self.assertEqual(spec["x-runtime-only-rules"][0]["id"], "real-calendar-date")
        self.assertIsNotNone(re.fullmatch(spec["pattern"], "2023-02-29"))
        self.assert_invalid(replaced(self.samples["record"], ("metrics", "full", "max_drawdown_date"), "2023-02-29"))

    def test_every_modeled_object_forbids_extra_fields(self):
        for kind, label, sample, path in self.modeled_objects():
            with self.subTest(kind=kind, label=label, path=path):
                document = copy.deepcopy(sample)
                at(document, path)["unexpected"] = "not part of the contract"
                self.assert_invalid(document, kind)

    def test_every_modeled_field_is_required(self):
        for kind, label, sample, path in self.modeled_objects():
            for key in at(sample, path):
                with self.subTest(kind=kind, label=label, path=path, key=key):
                    document = copy.deepcopy(sample)
                    del at(document, path)[key]
                    self.assert_invalid(document, kind)

    def test_versions_and_protocol_literals(self):
        for kind, sample in self.samples.items():
            for value in ["msbd5017.unknown.v99", 3, True, None]:
                with self.subTest(kind=kind, value=value):
                    self.assert_invalid(replaced(sample, ("schema",), value), kind)
        cases = [
            ("manifest", ("record_schema",), "msbd5017.backtest_run.v2"),
            ("tree", ("hash",), "sha256(sorted(left, right))"),
            ("tree", ("label",), "another-label"),
            ("record", ("canonical",), "pretty JSON"),
            ("record", ("execution", "trade"), "close_t"),
            ("digest_receipt", ("contract",), "MerkleRegistry"),
            ("merkle_receipt", ("label",), "msbd5017.manifest.v1"),
            ("calldata_receipt", ("chain_id",), 1),
            ("calldata_receipt", ("status",), 0),
        ]
        for kind, path, value in cases:
            with self.subTest(kind=kind, path=path):
                self.assert_invalid(replaced(self.samples[kind], path, value), kind)

    def test_integer_fields_never_coerce(self):
        cases = [
            ("record", ("execution_lag",)), ("record", ("panel", "rows")),
            ("record", ("metrics", "full", "n_days")),
            ("manifest", ("n_records",)), ("tree", ("depth",)),
            ("tree", ("leaf_count",)), ("tree", ("leaves", 0, "index")),
            ("proof", ("index",)), ("calldata_receipt", ("chain_id",)),
            ("calldata_receipt", ("status",)), ("calldata_receipt", ("gas_used",)),
            ("digest_receipt", ("chain_id",)), ("digest_receipt", ("register", "block_number")),
            ("merkle_receipt", ("leaf_count",)), ("merkle_receipt", ("depth",)),
        ]
        for kind, path in cases:
            original = at(self.samples[kind], path)
            for value in [True, False, float(original), str(original), None]:
                with self.subTest(kind=kind, path=path, value=value):
                    self.assert_invalid(replaced(self.samples[kind], path, value), kind)

    def test_boolean_literal_rejects_numeric_one(self):
        sample = self.strategies["tsmom_12m"]
        for value in [1, 1.0, 0, "true", "True", "1", False, None]:
            with self.subTest(value=value):
                self.assert_invalid(replaced(sample, ("params", "long_only"), value))
        self.assert_valid(sample)

    def test_required_nullable_values_are_not_optional(self):
        self.assert_valid(replaced(self.stopped, ("stop_loss",), None))
        for kind in ["digest_receipt", "merkle_receipt"]:
            self.assert_valid(replaced(self.samples[kind], ("block_timestamp",), None), kind)
        self.assert_invalid(replaced(self.samples["calldata_receipt"], ("block_timestamp",), None), "calldata_receipt")

    def test_deployment_chain_is_not_hardcoded_to_sample(self):
        for kind in ["digest_receipt", "merkle_receipt"]:
            self.assert_valid(replaced(self.samples[kind], ("chain_id",), 31337), kind)

    def test_deployment_registration_order_and_distinct_transactions(self):
        for kind in ["digest_receipt", "merkle_receipt"]:
            sample = self.samples[kind]
            block = sample["deploy"]["block_number"]
            self.assert_invalid(replaced(sample, ("register", "block_number"), block - 1), kind)
            for registered_block in [block, block + 1]:
                self.assert_valid(replaced(sample, ("register", "block_number"), registered_block), kind)
            deployment_tx = "0x" + "ab" * 32
            document = replaced(sample, ("deploy", "tx"), deployment_tx)
            for registered_tx in [deployment_tx, "0x" + "AB" * 32, "0x" + "aB" * 32]:
                with self.subTest(kind=kind, tx=registered_tx):
                    self.assert_invalid(replaced(document, ("register", "tx"), registered_tx), kind)
            document["register"].update(tx="0x" + "AB" * 31 + "AC", block_number=block)
            self.assert_valid(document, kind)
            raw, rows = self.load(replaced(sample, ("register", "block_number"), block - 1), kind)
            self.assertIsNone(raw)
            self.assertEqual((rows[0]["field"], rows[0]["code"]), ("$", "SCHEMA_VALIDATION_FAILED"))

    def test_structural_findings_report_each_field_path(self):
        sample = copy.deepcopy(self.strategies["equal_weight_monthly"])
        sample["panel"]["rows"] = "5282"
        sample["artifacts"][1]["sha256"] = "not a hash"
        sample["metrics"]["full"]["n_days"] = True
        raw, rows = self.load(sample)
        self.assertIsNone(raw)
        self.assertEqual({row["field"] for row in rows}, {
            "$.panel.rows", "$.artifacts[1].sha256", "$.metrics.full.n_days",
        })
        for row in rows:
            self.assertEqual(row["channel"], "structure")
            self.assertEqual(row["status"], "fail")
            self.assertEqual(row["code"], "SCHEMA_VALIDATION_FAILED")
            self.assertTrue(row["message"].isascii())
            self.assertTrue(row["model_error"])
        json.dumps(rows, allow_nan=False)

    def test_missing_file_is_failure_not_error(self):
        raw, rows = validate_document(self.temp / "missing.json", "record")
        self.assertIsNone(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["code"], "FILE_MISSING")
        self.assertEqual(rows[0]["status"], "fail")

    def test_read_error_and_unknown_kind(self):
        with patch.object(Path, "read_bytes", side_effect=PermissionError("Document cannot be read")):
            raw, rows = validate_document(self.temp / "blocked.json", "proof")
        self.assertIsNone(raw)
        self.assertEqual((rows[0]["status"], rows[0]["code"]), ("error", "FILE_READ_ERROR"))
        with patch.object(Path, "read_bytes") as read:
            raw, rows = validate_document(self.temp / "unused.json", "unknown")
            read.assert_not_called()
        self.assertIsNone(raw)
        self.assertEqual(rows[0]["code"], "UNKNOWN_DOCUMENT_KIND")

    def test_duplicate_keys_are_rejected_before_model_validation(self):
        blobs = [b'{"schema":"x","schema":"y"}', b'{"nested":{"x":1,"x":2}}', b'{"x":1,"\\u0078":2}']
        for blob in blobs:
            with self.subTest(blob=blob), patch.object(MODELS["record"], "model_validate") as validate:
                raw, rows = self.load(None, blob=blob)
                validate.assert_not_called()
                self.assertIsNone(raw)
                self.assertEqual((rows[0]["channel"], rows[0]["code"]), ("serialization", "DUPLICATE_JSON_KEY"))
                self.assertEqual(rows[0]["status"], "fail")

    def test_malformed_json_and_nonstandard_number_literals(self):
        cases = [
            (b'{"x":', "INVALID_JSON"), (b'{"x":1,}', "INVALID_JSON"),
            (b"\xff", "INVALID_JSON"), (b"\xef\xbb\xbf{}", "INVALID_JSON"),
            (b"{}{}", "INVALID_JSON"), (b"", "INVALID_JSON"),
            (b'{"x":NaN}', "NONSTANDARD_JSON_NUMBER"),
            (b'{"x":Infinity}', "NONSTANDARD_JSON_NUMBER"),
            (b'{"x":-Infinity}', "NONSTANDARD_JSON_NUMBER"),
        ]
        for blob, code in cases:
            with self.subTest(blob=blob), patch.object(MODELS["record"], "model_validate") as validate:
                raw, rows = self.load(None, blob=blob)
                validate.assert_not_called()
                self.assertIsNone(raw)
                self.assertEqual((rows[0]["channel"], rows[0]["status"], rows[0]["code"]), ("serialization", "fail", code))

    def test_nonobject_json_has_structure_failure(self):
        for kind in MODELS:
            for value in [None, [], "record", True, 42, 1.5]:
                with self.subTest(kind=kind, value=value):
                    raw, rows = self.load(value, kind)
                    self.assertIsNone(raw)
                    self.assertTrue(all(row["channel"] == "structure" and row["status"] == "fail" for row in rows))

    def test_compact_contract_only_for_record_and_manifest(self):
        for kind in ["record", "manifest"]:
            sample = self.samples[kind]
            for blob in [json.dumps(sample, indent=2).encode(), canonical_bytes(sample) + b"\n",
                         json.dumps(dict(reversed(list(sample.items()))), separators=(",", ":")).encode()]:
                with self.subTest(kind=kind, length=len(blob)):
                    raw, rows = self.load(sample, kind, blob=blob)
                    self.assertEqual(raw, sample)
                    self.assertEqual((rows[0]["channel"], rows[0]["status"]), ("structure", "pass"))
                    self.assertEqual((rows[1]["channel"], rows[1]["status"], rows[1]["code"]), ("serialization", "fail", "NONCANONICAL_JSON"))

    def test_pretty_tree_proofs_and_all_receipts_are_valid(self):
        for kind in ["tree", "proof", "calldata_receipt", "digest_receipt", "merkle_receipt"]:
            sample = self.samples[kind]
            for indent in [None, 1, 4, "\t"]:
                with self.subTest(kind=kind, indent=indent):
                    blob = (" \r\n" + json.dumps(sample, indent=indent) + "\r\n\t").encode()
                    raw, rows = self.load(sample, kind, blob=blob)
                    self.assertEqual(raw, sample)
                    self.assertEqual([row["status"] for row in rows], ["pass", "pass"])
                    self.assertEqual(rows[1]["code"], "JSON_VALID_NO_CANONICAL_CONTRACT")

    def test_raw_document_identity_preserved_without_model_dump(self):
        sample = copy.deepcopy(self.strategies["tsmom_12m"])
        sample["metrics"]["full"]["sharpe"] = "-0.000000"
        sample["metrics"]["full"]["calmar"] = "nan"
        with patch("audit_ext.schema.parse_json", return_value=sample), patch(
            "audit_ext.schema.canonical_bytes", wraps=canonical_bytes,
        ) as canonical, patch.object(MODELS["record"], "model_dump", side_effect=AssertionError("Must not replace raw evidence")):
            raw, rows = self.load(sample)
            self.assertIs(raw, sample)
            canonical.assert_called_once_with(sample)
            self.assertEqual([row["status"] for row in rows], ["pass", "pass"])
        receipt = self.samples["calldata_receipt"]
        raw, _ = self.assert_valid(receipt, "calldata_receipt")
        self.assertIn("from", raw)
        self.assertNotIn("sender", raw)
        self.assertNotIn("schema_version", raw)

    def test_strategy_parameters_match_discriminator(self):
        self.assertEqual(len(self.strategies), 4)
        for name, sample in self.strategies.items():
            for other_name, other in self.strategies.items():
                if name != other_name:
                    with self.subTest(strategy=name, params_from=other_name):
                        self.assert_invalid(replaced(sample, ("params",), other["params"]))
        self.assert_invalid(replaced(self.samples["record"], ("strategy",), "unknown_strategy"))
        for name, sample in self.strategies.items():
            self.assert_invalid(replaced(sample, ("params",), {}))

    def test_synthetic_panel_dates_windows_and_parameters_are_supported(self):
        sample = copy.deepcopy(self.strategies["equal_weight_monthly"])
        sample["run_id"] = "synthetic_two_assets"
        sample["params"]["n_assets"] = 2
        sample["cost_bps"] = "1.2345"
        sample["execution_lag"] = 0
        sample["trading_days"] = 260
        sample["panel"] = {"columns": ["A", "B"], "rows": 3, "start": "2024-02-27", "end": "2024-02-29"}
        sample["data"]["tickers"] = ["A", "B"]
        sample["data"]["files"] = ["A.csv", "B.csv"]
        sample["evaluation"] = {
            "primary_window": "custom window",
            "windows": {"custom window": {
                "start": "2024-02-27", "end": "2024-02-29", "first_session": "2024-02-27",
                "last_session": "2024-02-29", "role": "synthetic test",
            }},
        }
        perf = copy.deepcopy(sample["metrics"]["full"])
        perf.update(n_days=3, n_rebalances=1, max_drawdown_date="2024-02-28")
        sample["metrics"] = {"custom window": perf}
        for artifact, folder in zip(sample["artifacts"], ["daily", "logs"]):
            artifact.update(start="2024-02-27", end="2024-02-29", rows=3,
                            path=f"results/{folder}/synthetic_two_assets.csv")
            artifact["columns"] = [name for name in artifact["columns"] if not name.startswith(("weight_", "scheduled_target_"))]
            artifact["columns"] += ["weight_A", "weight_B"]
            if folder == "logs":
                artifact["columns"] += ["scheduled_target_A", "scheduled_target_B"]
        self.assert_valid(sample)
        bad = replaced(sample, ("metrics", "custom window", "n_days"), "3")
        _, rows = self.load(bad)
        self.assertEqual(rows[0]["field"], '$.metrics["custom window"].n_days')
        momentum = copy.deepcopy(self.strategies["tsmom_12m"])
        momentum["params"].update(lookback=10, skip=2, n_assets=2)
        momentum["panel"]["columns"] = ["A", "B"]
        self.assert_valid(momentum)
        inverse = replaced(self.strategies["inverse_volatility"], ("params", "vol_window"), 2)
        self.assert_valid(inverse)

    def test_dates_are_real_iso_calendar_dates(self):
        paths = [("panel", "start"), ("artifacts", 0, "end"),
                 ("evaluation", "windows", "full", "first_session"),
                 ("metrics", "full", "max_drawdown_date")]
        for path in paths:
            for value in ["2023-02-29", "2024-02-30", "2024-13-01", "0000-01-01", "20240229",
                          "2024-2-9", "2024-02-29T00:00:00", "2024-02-29Z", 20240229]:
                with self.subTest(path=path, value=value):
                    self.assert_invalid(replaced(self.samples["record"], path, value))
        leap_day = copy.deepcopy(self.samples["record"])
        leap_day["evaluation"]["windows"]["full"].update(
            end="2024-02-29", last_session="2024-02-29",
        )
        leap_day["metrics"]["full"]["max_drawdown_date"] = "2024-02-29"
        self.assert_valid(leap_day)
        self.assert_invalid(replaced(self.samples["record"], ("panel", "start"), "2099-01-01"))
        self.assert_invalid(replaced(self.samples["record"], ("evaluation", "windows", "full", "first_session"), "2000-01-01"))

    def test_unsafe_relative_paths_in_every_path_location(self):
        cases = [
            ("record", ("artifacts", 0, "path")), ("record", ("data", "files", 0)),
            ("record", ("code", "files", 0)), ("manifest", ("summary", "path")),
            ("manifest", ("generator", "path")), ("calldata_receipt", ("manifest",)),
        ]
        unsafe = ["", ".", "..", "../outside.json", "a/../b", "a/./b", "/absolute.json",
                  "D:/outside.json", "D:relative.json", "a\\b", "//server/share/file", "a//b", "a/",
                  "a/file:stream", "a/file.", "a/file ", "a/\x00b", "a/\nb", "a/*.json", "a/?b",
                  "NUL", "con.txt", "a/COM1.json", "a/lpt9", "aux.csv", "PRN", "COM¹.txt", "CONIN$",
                  "a/.env", "a/.env.local", "a/private.key", "a/credentials.json", "a/keystore/file.json"]
        for kind, path in cases:
            for value in unsafe:
                with self.subTest(kind=kind, path=path, value=value):
                    self.assert_invalid(replaced(self.samples[kind], path, value), kind)
        self.assert_valid(replaced(self.samples["record"], ("code", "files", 0), "folder with spaces/source.py"))

    def test_identifiers_and_digest_patterns(self):
        for value in ["../escape", "a/b", "a\\b", "C:stream", "NUL", "con.json", "", "x.", 123]:
            with self.subTest(value=value):
                self.assert_invalid(replaced(self.samples["proof"], ("run_id",), value), "proof")
        for path in [("leaf",), ("root",), ("proof", 0)]:
            for value in ["a" * 63, "g" * 64, "0x" + "a" * 64, "A" * 64, 1]:
                self.assert_invalid(replaced(self.samples["proof"], path, value), "proof")
        for path, size in [(("tx",), 64), (("block_hash",), 64), (("from",), 40)]:
            for value in ["a" * size, "0x" + "g" * size, "0x" + "a" * (size - 1)]:
                self.assert_invalid(replaced(self.samples["calldata_receipt"], path, value), "calldata_receipt")

    def test_six_place_metrics_preserve_nan_and_signed_zero(self):
        sample = self.samples["record"]
        fields = [key for key, value in sample["metrics"]["full"].items() if isinstance(value, str) and key != "max_drawdown_date"]
        for field in fields:
            for value in ["0.000000", "-0.000000", "nan"]:
                with self.subTest(field=field, value=value):
                    self.assert_valid(replaced(sample, ("metrics", "full", field), value))
            for value in ["0.0", "0.00000", "0.0000000", "1e-6", "NaN", "inf", "+0.000000", "01.000000", 0, 0.0, True, None]:
                with self.subTest(field=field, value=value):
                    self.assert_invalid(replaced(sample, ("metrics", "full", field), value))

    def test_four_place_cost_and_stop_loss_ranges(self):
        for value in ["0.0000", "-0.0000", "0.0001", "123.4567"]:
            self.assert_valid(replaced(self.samples["record"], ("cost_bps",), value))
        for value in ["nan", "1.000000", "1.00", "-0.0001", 5, 5.0, "5", "5e0"]:
            self.assert_invalid(replaced(self.samples["record"], ("cost_bps",), value))
        for value in ["nan", "0.000000", "-0.100000", "1.000000", "0.1", 0.1]:
            self.assert_invalid(replaced(self.stopped, ("stop_loss", "threshold"), value))
        for value in [0, -1, True, "20", 20.0]:
            self.assert_invalid(replaced(self.stopped, ("stop_loss", "cooldown_sessions"), value))
        self.assert_invalid(replaced(self.stopped, ("execution_lag",), 0))

    def test_numeric_and_metric_ranges(self):
        cases = [
            ("record", ("execution_lag",), -1), ("record", ("trading_days",), 0),
            ("record", ("panel", "rows"), 0), ("record", ("artifacts", 0, "rows"), -1),
            ("record", ("metrics", "full", "n_reentries"), -1),
            ("record", ("metrics", "full", "volatility"), "-0.000001"),
            ("record", ("metrics", "full", "avg_cash"), "1.000001"),
            ("record", ("metrics", "full", "max_drawdown"), "0.000001"),
            ("record", ("metrics", "full", "total_return"), "-1.000001"),
            ("proof", ("index",), -1), ("proof", ("index",), 64),
            ("calldata_receipt", ("gas_used",), 0), ("calldata_receipt", ("block_timestamp",), -1),
            ("digest_receipt", ("chain_id",), 0), ("merkle_receipt", ("register", "gas_used"), -1),
        ]
        for kind, path, value in cases:
            with self.subTest(kind=kind, path=path, value=value):
                self.assert_invalid(replaced(self.samples[kind], path, value), kind)
        self.assert_invalid(replaced(self.strategies["tsmom_12m"], ("params", "lookback"), 0))
        self.assert_invalid(replaced(self.strategies["tsmom_12m"], ("params", "skip"), -1))
        self.assert_invalid(replaced(self.strategies["inverse_volatility"], ("params", "vol_window"), 1))
        self.assert_invalid(replaced(self.strategies["equal_weight_monthly"], ("params", "n_assets"), 0))

    def test_frozen_counts_tree_and_proof_shapes(self):
        for kind, field in [("manifest", "n_records"), ("tree", "leaf_count"), ("merkle_receipt", "leaf_count")]:
            for value in [1, 32, 63, 65]:
                self.assert_invalid(replaced(self.samples[kind], (field,), value), kind)
        for kind, path in [("manifest", ("records",)), ("tree", ("leaves",)), ("tree", ("levels",)), ("proof", ("proof",))]:
            sample = self.samples[kind]
            values = at(sample, path)
            for value in [[], values[:-1], values + values[:1]]:
                self.assert_invalid(replaced(sample, path, value), kind)
        self.assert_invalid(replaced(self.samples["tree"], ("levels", 3), ["0" * 64]), "tree")
        self.assert_invalid(replaced(self.samples["tree"], ("leaves", 0, "index"), 1), "tree")
        self.assert_invalid(replaced(self.samples["tree"], ("leaves", 1, "run_id"), self.samples["tree"]["leaves"][0]["run_id"]), "tree")
        self.assert_invalid(replaced(self.samples["manifest"], ("records", 1, "run_id"), self.samples["manifest"]["records"][0]["run_id"]), "manifest")

    def test_list_mapping_and_nested_types_are_strict(self):
        cases = [
            ("record", ("params",), []), ("record", ("environment",), "environment"),
            ("record", ("panel", "columns"), "SPY"), ("record", ("panel", "columns"), [1]),
            ("record", ("panel", "columns"), ("SPY", "QQQ")),
            ("record", ("metrics", "full"), []), ("record", ("evaluation", "windows"), []),
            ("tree", ("levels", 0, 0), 1), ("proof", ("proof",), "a" * 64),
            ("digest_receipt", ("deploy",), []), ("manifest", ("records", 0), "record"),
        ]
        for kind, path, value in cases:
            with self.subTest(kind=kind, path=path):
                self.assert_invalid(replaced(self.samples[kind], path, value), kind)

    def test_record_lists_and_window_shapes(self):
        sample = self.samples["record"]
        for path in [("panel", "columns"), ("data", "files"), ("code", "files"), ("artifacts", 0, "columns")]:
            for value in [[], [at(sample, path)[0]] * 2]:
                self.assert_invalid(replaced(sample, path, value))
        self.assert_invalid(replaced(sample, ("artifacts",), sample["artifacts"][:1]))
        self.assert_invalid(replaced(sample, ("artifacts", 1, "scope"), "primary_window"))
        self.assert_invalid(replaced(sample, ("evaluation", "primary_window"), "absent"))
        self.assert_invalid(replaced(sample, ("evaluation", "windows"), {}))
        self.assert_invalid(replaced(sample, ("metrics",), {}))
        document = copy.deepcopy(sample)
        del document["metrics"]["holdout"]
        self.assert_invalid(document)

    def test_metric_dates_and_event_counts_are_bounded_by_their_windows(self):
        sample = self.samples["record"]
        for name, window in sample["evaluation"]["windows"].items():
            for value in ["0001-01-01", "9999-12-31"]:
                self.assert_invalid(replaced(sample, ("metrics", name, "max_drawdown_date"), value))
            for value in [window["start"], window["end"]]:
                self.assert_valid(replaced(sample, ("metrics", name, "max_drawdown_date"), value))
            days = sample["metrics"][name]["n_days"]
            for field in ["n_rebalances", "n_stop_losses", "n_reentries"]:
                self.assert_invalid(replaced(sample, ("metrics", name, field), days + 1))
                self.assert_valid(replaced(sample, ("metrics", name, field), days))
        # A window may start in cash from an earlier stop loss; do not impose
        # n_reentries <= n_stop_losses or sum(event counts) <= n_days.
        document = copy.deepcopy(sample)
        perf = document["metrics"]["full"]
        perf.update(n_rebalances=perf["n_days"], n_stop_losses=0, n_reentries=perf["n_days"])
        self.assert_valid(document)

    def test_strategy_asset_counts_match_panel_without_frozen_size(self):
        for strategy, sample in self.strategies.items():
            if "n_assets" not in sample["params"]:
                continue
            with self.subTest(strategy=strategy):
                self.assert_invalid(replaced(sample, ("params", "n_assets"), len(sample["panel"]["columns"]) + 1))
                document = replaced(sample, ("panel", "columns"), ["A", "B"])
                document["params"]["n_assets"] = 2
                self.assert_valid(document)

    def test_structure_validation_does_not_claim_cryptographic_verification(self):
        # Correct shapes with false commitments remain available for relation checks.
        for kind, path in [("proof", ("root",)), ("tree", ("root",)),
                           ("manifest", ("records", 0, "sha256")), ("digest_receipt", ("digest",))]:
            self.assert_valid(replaced(self.samples[kind], path, "0" * 64), kind)


if __name__ == "__main__":
    unittest.main(verbosity=2)
