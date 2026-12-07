# -*- coding: utf-8 -*-
"""Offline audit regression tests using synthetic prices and mocked RPC."""

import copy
import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import pandas as pd

import anchor_sepolia
import verify_run
from engine import buy_and_hold
from engine.backtest import verify_contract
from prices import load_adj_close
from records import CODE_FILES, make_run, sha256_hex, write_run

SOURCE_ROOT = Path(__file__).resolve().parent


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for relative in CODE_FILES:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SOURCE_ROOT / relative, target)
        self.data = self.root / "data"
        self.data.mkdir()
        self.dates = pd.bdate_range("2020-01-02", periods=10)
        pd.DataFrame({
            "Date": self.dates,
            "Adj Close": [100, 100, 100, 89, 89, 89, 89, 89, 91, 92],
        }).to_csv(self.data / "SPY.csv", index=False, date_format="%Y-%m-%d")
        self.prices = load_adj_close(str(self.data), ["SPY"])
        self.windows = {"full": {
            "start": self.dates[2].date().isoformat(),
            "end": self.dates[-1].date().isoformat(),
            "role": "descriptive",
        }}
        self.payload, self.blobs = self.make_record()
        self.path, self.digest = self.save_record(self.payload, self.blobs)

    def make_record(self, cost=5.0):
        return make_run(
            self.prices, buy_and_hold(self.prices, "SPY"), self.data, self.root,
            ["SPY"], self.windows, run_id="audit_case", cost_bps=cost,
            stop_loss={"threshold": 0.10, "cooldown_sessions": 2},
        )

    def save_record(self, payload, blobs=None):
        if blobs is not None:
            for relative, blob in blobs.items():
                target = self.root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob)
        return write_run(self.root / "results" / "records", payload)

    def verify(self, expected=None):
        return verify_run.verify_file(self.path, self.data, self.root, expected)

    def edit_csv(self, artifact_index, column, value):
        relative = self.payload["artifacts"][artifact_index]["path"]
        target = self.root / relative
        frame = pd.read_csv(target, keep_default_na=False)
        frame.loc[0, column] = value
        frame.to_csv(target, index=False, lineterminator="\n")
        return relative, target.read_bytes()

    def test_engine_contract(self):
        verify_contract()

    def test_record_and_both_logs_replay(self):
        self.assertEqual(self.verify(self.digest), [])
        self.assertEqual([item["rows"] for item in self.payload["artifacts"]], [8, 10])
        log = pd.read_csv(self.root / self.payload["artifacts"][1]["path"], keep_default_na=False)
        self.assertIn("scheduled_target_SPY", log)
        self.assertIn("scheduled_rebalance", log)
        self.assertEqual(log.loc[4, "risk_event"], "stop_liquidation")
        self.assertEqual(log.loc[7, "risk_event"], "stop_reentry")
        self.assertEqual(log.loc[4, "weight_SPY"], 0.0)
        self.assertEqual(log.loc[4, "scheduled_target_SPY"], 1.0)
        for item in self.payload["artifacts"]:
            blob = self.blobs[item["path"]]
            self.assertEqual(sha256_hex(blob), item["sha256"])
            self.assertNotIn(b"\r", blob)

    def perturbed_blob(self, relative, delta):
        frame = pd.read_csv(io.BytesIO(self.blobs[relative]), index_col="Date", parse_dates=["Date"])
        frame.loc[frame.index[0], "nav"] = float(frame.loc[frame.index[0], "nav"]) + delta
        return frame.to_csv(
            float_format="%.10f", date_format="%Y-%m-%d", lineterminator="\n"
        ).encode("utf-8")

    def replay_with(self, delta):
        relative = self.payload["artifacts"][0]["path"]
        original = verify_run.reproduce_run

        def fake(payload, data_dir, project_root, with_artifacts=False):
            rebuilt, blobs = original(payload, data_dir, project_root, with_artifacts=True)
            blobs[relative] = self.perturbed_blob(relative, delta)
            return (rebuilt, blobs) if with_artifacts else rebuilt

        notes = []
        with patch.object(verify_run, "reproduce_run", side_effect=fake):
            problems = verify_run.verify_file(self.path, self.data, self.root, self.digest, notes)
        return problems, notes

    def test_replay_tolerance_accepts_rounding_noise(self):
        problems, notes = self.replay_with(4e-10)
        self.assertEqual(problems, [])
        self.assertTrue(any("数值一致" in line for line in notes))

    def test_replay_tolerance_rejects_material_change(self):
        problems, _ = self.replay_with(1e-6)
        self.assertTrue(any("超出容差" in line for line in problems))

    def test_daily_nav_tamper(self):
        self.edit_csv(0, "nav", 9.0)
        self.assertTrue(any("日志字节" in text for text in self.verify()))

    def test_daily_weight_tamper(self):
        self.edit_csv(0, "weight_SPY", 0.25)
        self.assertTrue(any("日志字节" in text for text in self.verify()))

    def test_full_log_event_tamper(self):
        self.edit_csv(1, "risk_event", "fake_liquidation")
        self.assertTrue(any("日志字节" in text for text in self.verify()))

    def test_full_log_turnover_tamper(self):
        self.edit_csv(1, "turnover", 10.0)
        self.assertTrue(any("日志字节" in text for text in self.verify()))

    def test_missing_log(self):
        (self.root / self.payload["artifacts"][1]["path"]).unlink()
        self.assertTrue(any("缺少日志" in text for text in self.verify()))

    def test_metric_and_sidecar_replaced(self):
        changed = copy.deepcopy(self.payload)
        changed["metrics"]["full"]["cagr"] = "99.000000"
        self.save_record(changed)
        self.assertTrue(any("metrics.full.cagr" in text for text in self.verify()))

    def test_log_record_and_sidecar_replaced(self):
        relative, blob = self.edit_csv(1, "turnover", 10.0)
        changed = copy.deepcopy(self.payload)
        changed["artifacts"][1]["sha256"] = sha256_hex(blob)
        self.save_record(changed)
        problems = self.verify()
        self.assertTrue(any("超出容差" in text for text in problems))
        self.assertTrue(any(relative in text for text in problems))

    def test_valid_replacement_needs_external_commitment(self):
        changed, blobs = self.make_record(cost=10.0)
        self.save_record(changed, blobs)
        self.assertEqual(self.verify(), [])
        self.assertTrue(any("外部固定摘要不一致" in text for text in self.verify(self.digest)))

    def test_invalid_pinned_digest(self):
        self.assertTrue(any("64 位" in text for text in self.verify("invalid")))

    def test_artifact_path_not_trusted(self):
        changed = copy.deepcopy(self.payload)
        changed["artifacts"][1]["path"] = "../../outside.csv"
        self.save_record(changed)
        self.assertTrue(any("artifacts" in text for text in self.verify()))

    def test_source_tamper(self):
        with (self.root / "prices.py").open("ab") as output:
            output.write(b"\n")
        self.assertTrue(any("code.sha256" in text for text in self.verify()))

    def test_price_tamper(self):
        frame = pd.read_csv(self.data / "SPY.csv")
        frame.loc[8, "Adj Close"] = 99.0
        frame.to_csv(self.data / "SPY.csv", index=False)
        self.assertTrue(any("data.sha256" in text for text in self.verify()))

    def test_malformed_json(self):
        self.path.write_bytes(b"not json")
        self.assertTrue(any("读取记录失败" in text for text in self.verify()))

    def test_noncanonical_json(self):
        self.path.write_text(json.dumps(self.payload, indent=2), encoding="utf-8")
        self.path.with_suffix(".sha256").write_text(sha256_hex(self.path.read_bytes()), encoding="utf-8")
        self.assertTrue(any("不是规范 JSON" in text for text in self.verify()))

    def test_preview_validated_digest(self):
        rows = anchor_sepolia.load_digests(self.path.parent, ["audit_case"])
        self.assertEqual(rows, [("audit_case", bytes.fromhex(self.digest))])

    def test_preview_refuses_invalid_selection(self):
        for names in (["audit_case", "audit_case"], ["unknown"], ["../audit_case"], ["audit_case.json"]):
            with self.subTest(names=names), self.assertRaises(SystemExit):
                anchor_sepolia.load_digests(self.path.parent, names)

    def test_preview_validates_entire_selection(self):
        changed = copy.deepcopy(self.payload)
        changed["run_id"] = "bad_case"
        bad_path, _ = self.save_record(changed)
        with self.assertRaises(SystemExit):
            anchor_sepolia.load_digests(self.path.parent, ["audit_case", bad_path.stem])

    def test_preview_never_reads_keys_or_calls_rpc(self):
        environment = Mock()
        environment.get.side_effect = AssertionError("Preview must not inspect environment keys")
        with patch.object(anchor_sepolia, "__file__", str(self.root / "anchor_sepolia.py")), \
             patch.object(anchor_sepolia.os, "environ", environment), \
             patch.object(anchor_sepolia, "rpc_call", side_effect=AssertionError("No network")), \
             redirect_stdout(io.StringIO()) as output:
            anchor_sepolia.anchor(["audit_case"])
        self.assertIn("PREVIEW ONLY", output.getvalue())
        self.assertFalse((self.root / "results" / "anchors").exists())

    def test_existing_receipt_rejected_before_key_access(self):
        receipts = self.root / "results" / "anchors"
        receipts.mkdir()
        (receipts / "audit_case.anchor.json").write_text("{}", encoding="utf-8")
        environment = Mock()
        environment.get.side_effect = AssertionError("Must refuse before key access")
        with patch.object(anchor_sepolia, "__file__", str(self.root / "anchor_sepolia.py")), \
             patch.object(anchor_sepolia.os, "environ", environment), \
             redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            anchor_sepolia.anchor(["audit_case"], broadcast=True)

    def test_missing_chain_receipt_fails_explicit_check(self):
        with patch.object(verify_run, "__file__", str(self.root / "verify_run.py")), \
             patch("sys.argv", ["verify_run.py", str(self.path), "--check-chain"]), \
             patch.object(verify_run, "rpc_call", side_effect=AssertionError("No RPC without receipt")), \
             redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as error:
            verify_run.main()
        self.assertEqual(error.exception.code, 1)
        self.assertIn("不能完成链上核对", output.getvalue())


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.digest = "a" * 64
        self.tx = "0x" + "b" * 64
        self.transaction = {
            "input": "0x" + self.digest,
            "chainId": hex(anchor_sepolia.SEPOLIA_CHAIN_ID),
            "blockHash": "0x" + "c" * 64,
        }
        self.receipt = {
            "status": "0x1", "blockNumber": "0x123",
            "blockHash": self.transaction["blockHash"],
        }

    def verify(self, chain_id=anchor_sepolia.SEPOLIA_CHAIN_ID):
        with patch.object(verify_run, "rpc_url", return_value="mock-rpc"), \
             patch.object(verify_run, "chain_id", return_value=chain_id), \
             patch.object(verify_run, "rpc_call", side_effect=[self.transaction, self.receipt]):
            return verify_run.verify_transaction(self.tx, self.digest)

    def test_original_transaction_matches(self):
        self.assertEqual(self.verify(), [])

    def test_original_transaction_rejects_new_digest(self):
        self.transaction["input"] = "0x" + "d" * 64
        self.assertTrue(any("input" in text for text in self.verify()))

    def test_wrong_rpc_chain(self):
        self.assertTrue(any("不是 Sepolia" in text for text in self.verify(chain_id=1)))

    def test_wrong_transaction_chain(self):
        self.transaction["chainId"] = "0x1"
        self.assertTrue(any("链 ID" in text for text in self.verify()))

    def test_reverted_transaction(self):
        self.receipt["status"] = "0x0"
        self.assertTrue(any("尚未成功确认" in text for text in self.verify()))

    def test_missing_transaction(self):
        self.transaction = None
        self.assertTrue(any("找不到交易" in text for text in self.verify()))

    def test_missing_receipt(self):
        self.receipt = None
        self.assertTrue(any("尚未成功确认" in text for text in self.verify()))

    def test_unmined_receipt(self):
        self.receipt.pop("blockNumber")
        self.assertTrue(any("尚未成功确认" in text for text in self.verify()))

    def test_conflicting_block(self):
        self.receipt["blockHash"] = "0x" + "e" * 64
        self.assertTrue(any("区块与回执" in text for text in self.verify()))

    def test_invalid_transaction_hash_has_no_network(self):
        with patch.object(verify_run, "rpc_url", side_effect=AssertionError("No network")):
            self.assertTrue(verify_run.verify_transaction("../invalid", self.digest))


if __name__ == "__main__":
    unittest.main()
