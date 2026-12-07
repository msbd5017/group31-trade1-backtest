# -*- coding: utf-8 -*-
"""Recompute records and logs, optionally against an independent commitment."""

import argparse
import copy
import io
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

from anchor_sepolia import SEPOLIA_CHAIN_ID, chain_id, rpc_call, rpc_url
from records import SCHEMA, canonical_bytes, compare_runs, digest_of, load_run, reproduce_run, sha256_hex, validate_run_id

REPLAY_RTOL = 1e-9
REPLAY_ATOL = 1e-9


def record_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files = []
    for candidate in sorted(path.rglob("*.json")):
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(payload, dict) and payload.get("schema") == SCHEMA:
            files.append(candidate)
    return files


def _frame_differences(saved_path: Path, rebuilt_blob: bytes, label: str | None = None) -> list[str]:
    name = label or saved_path.name
    try:
        saved = pd.read_csv(saved_path, index_col="Date", parse_dates=["Date"])
        rebuilt = pd.read_csv(io.BytesIO(rebuilt_blob), index_col="Date", parse_dates=["Date"])
    except Exception as exc:
        return [f"日志无法解析以比较：{name}：{exc}"]
    if list(saved.columns) != list(rebuilt.columns):
        return [f"重放列名不一致：{name}"]
    if not saved.index.equals(rebuilt.index):
        return [f"重放日期索引不一致：{name}"]
    problems = []
    for column in saved.columns:
        left, right = saved[column], rebuilt[column]
        if left.dtype.kind == "f" and right.dtype.kind == "f":
            same = np.allclose(
                left.to_numpy(dtype=float),
                right.to_numpy(dtype=float),
                rtol=REPLAY_RTOL,
                atol=REPLAY_ATOL,
                equal_nan=True,
            )
        else:
            same = left.fillna("\0").astype(str).equals(right.fillna("\0").astype(str))
        if not same:
            problems.append(f"重放数值超出容差：{name} 列 {column}")
    return problems


def verify_file(
    path: Path,
    data_dir: Path,
    project_root: Path,
    expected_digest: str | None = None,
    notes: list[str] | None = None,
) -> list[str]:
    try:
        payload, blob = load_run(path)
        identifier = validate_run_id(payload["run_id"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"读取记录失败：{exc}"]
    problems = []
    if payload.get("schema") != SCHEMA:
        return [f"{path.name} 的格式不是 {SCHEMA}。"]
    if path.stem != identifier:
        problems.append("记录文件名与 run_id 不一致。")
    actual = sha256_hex(blob)
    if expected_digest is not None:
        if re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest) is None:
            problems.append("外部固定摘要必须是 64 位 SHA-256 十六进制值。")
        elif actual != expected_digest.lower():
            problems.append("记录与外部固定摘要不一致，不能用重写的本地摘要替代原承诺。")
    if blob != canonical_bytes(payload):
        problems.append(f"{path.name} 不是规范 JSON，空白或键顺序已被改过。")
    sidecar = path.with_suffix(".sha256")
    if not sidecar.exists():
        problems.append(f"{path.name} 缺少摘要文件。")
    else:
        published = sidecar.read_text(encoding="utf-8").strip()
        if published != actual:
            problems.append(f"{path.name} 的摘要文件是 {published}，文件字节的摘要是 {actual}。")
    try:
        rebuilt, rebuilt_bytes = reproduce_run(payload, data_dir, project_root, with_artifacts=True)
    except Exception as exc:
        problems.append(f"重算失败：{exc}")
        return problems
    comparable = copy.deepcopy(rebuilt)
    for item, committed in zip(comparable.get("artifacts", []), payload.get("artifacts", [])):
        if isinstance(item, dict) and isinstance(committed, dict) and "sha256" in committed:
            item["sha256"] = committed["sha256"]
    problems.extend(compare_runs(comparable, payload))

    root = project_root.resolve()
    for artifact in payload.get("artifacts", []):
        if not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str):
            problems.append("记录中的日志条目格式不正确。")
            continue
        artifact_path = (project_root / artifact["path"]).resolve()
        if not artifact_path.is_relative_to(root):
            problems.append(f"日志路径越出项目目录：{artifact['path']}")
            continue
        if not artifact_path.is_file():
            problems.append(f"缺少日志文件：{artifact['path']}")
            continue
        saved = artifact_path.read_bytes()
        if sha256_hex(saved) != artifact.get("sha256"):
            problems.append(f"日志字节与记录承诺不一致：{artifact['path']}")
            continue
        replays = rebuilt_bytes.get(artifact["path"])
        if replays is None:
            problems.append(f"重算缺少日志：{artifact['path']}")
        elif saved == replays:
            continue
        else:
            differences = _frame_differences(artifact_path, replays, artifact["path"])
            if differences:
                problems.extend(differences)
            elif notes is not None:
                notes.append(f"重放数值一致（rtol/atol {REPLAY_RTOL:g}），字节不同：{artifact['path']}")
    return problems


def verify_transaction(tx_hash: str, expected_digest: str) -> list[str]:
    if re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash) is None:
        return ["交易哈希必须是 0x 加 64 位十六进制值。"]
    if re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest) is None:
        return ["运行记录摘要格式不正确。"]
    url = rpc_url()
    if chain_id(url) != SEPOLIA_CHAIN_ID:
        return ["RPC 连接的不是 Sepolia。"]
    transaction = rpc_call(url, "eth_getTransactionByHash", [tx_hash])
    if transaction is None:
        return [f"链上找不到交易 {tx_hash}。"]
    problems = []
    if transaction.get("input", "").lower() != "0x" + expected_digest.lower():
        problems.append(f"交易 {tx_hash} 的 input 不是运行记录摘要。")
    if int(transaction.get("chainId", "0x0"), 16) != SEPOLIA_CHAIN_ID:
        problems.append(f"交易 {tx_hash} 的链 ID 不一致。")
    chain_receipt = rpc_call(url, "eth_getTransactionReceipt", [tx_hash])
    if (
        chain_receipt is None
        or int(chain_receipt.get("status", "0x0"), 16) != 1
        or not chain_receipt.get("blockHash")
        or chain_receipt.get("blockNumber") is None
    ):
        problems.append(f"交易 {tx_hash} 尚未成功确认。")
    elif transaction.get("blockHash") != chain_receipt["blockHash"]:
        problems.append(f"交易 {tx_hash} 的区块与回执不一致。")
    return problems


def verify_anchor(path: Path, expected_digest: str, check_chain: bool) -> list[str]:
    receipt = json.loads(path.read_text(encoding="utf-8"))
    problems = []
    if receipt.get("digest") != expected_digest:
        problems.append(f"{path.name} 的链上摘要与运行记录不一致。")
    if int(receipt.get("chain_id", 0)) != SEPOLIA_CHAIN_ID:
        problems.append(f"{path.name} 不是 Sepolia 回执。")
    if not receipt.get("tx"):
        problems.append(f"{path.name} 缺少交易哈希。")
    if problems or not check_chain:
        return problems
    return verify_transaction(receipt["tx"], expected_digest)


def demonstrate_tamper(paths: list[Path]) -> None:
    path = next((item for item in paths if load_run(item)[0].get("params")), paths[0])
    payload, blob = load_run(path)
    original = sha256_hex(blob)
    cases = {}

    metric = copy.deepcopy(payload)
    window = metric["evaluation"]["primary_window"]
    metric["metrics"][window]["cagr"] = _nudge(metric["metrics"][window]["cagr"])
    cases["绩效指标"] = metric

    cost = copy.deepcopy(payload)
    cost["cost_bps"] = f"{float(cost['cost_bps']) + 1.0:.4f}"
    cases["成本参数"] = cost

    data = copy.deepcopy(payload)
    digest = data["data"]["sha256"]
    data["data"]["sha256"] = ("0" if digest[0] != "0" else "1") + digest[1:]
    cases["数据指纹"] = data

    params = copy.deepcopy(payload)
    key = sorted(params["params"])[0]
    if isinstance(params["params"][key], int):
        params["params"][key] += 1
    else:
        params["params"][key] = f"tampered_{params['params'][key]}"
    cases["策略参数"] = params

    logs = copy.deepcopy(payload)
    logs["artifacts"][1]["sha256"] = "0" * 64
    cases["执行日志承诺"] = logs

    print(f"篡改演示：{path.name}，正式文件未修改")
    for label, changed in cases.items():
        changed_digest = digest_of(changed)
        if changed_digest == original:
            raise RuntimeError(f"{label} 改动后摘要没有变化。")
        print(f"  {label}: MATCH=False  {changed_digest}")

    stop_path = next((item for item in paths if load_run(item)[0].get("stop_loss")), None)
    if stop_path is not None:
        stop_payload, stop_blob = load_run(stop_path)
        changed = copy.deepcopy(stop_payload)
        changed["stop_loss"]["threshold"] = f"{float(changed['stop_loss']['threshold']) + 0.01:.6f}"
        changed_digest = digest_of(changed)
        if changed_digest == sha256_hex(stop_blob):
            raise RuntimeError("止损参数改动后摘要没有变化。")
        print(f"  止损参数: MATCH=False  {changed_digest}")
    print("本地重算不等于历史真实性；历史承诺须由独立保存的原摘要或原交易哈希固定。")


def _nudge(text: str) -> str:
    value = float(text)
    nudged = value + (0.000001 if value >= 0 else -0.000001)
    return f"{nudged:.6f}"


def main() -> None:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser()
    parser.add_argument("path", nargs="?", type=Path, default=root / "results" / "records")
    parser.add_argument("--check-chain", action="store_true", help="核对每份记录的链上回执；缺失回执视为失败")
    parser.add_argument("--expected-digest", help="独立保存的原始摘要，仅适用于单份记录")
    parser.add_argument("--tx", help="独立保存的原始 Sepolia 交易哈希，仅适用于单份记录")
    args = parser.parse_args()
    paths = record_files(args.path)
    if not paths:
        raise SystemExit(f"{args.path} 里没有 {SCHEMA} 记录。先运行 run_experiments.py。")
    if (args.expected_digest or args.tx) and len(paths) != 1:
        parser.error("--expected-digest 和 --tx 要求选择单份记录。")

    failed = False
    for path in paths:
        notes: list[str] = []
        problems = verify_file(path, root / "data", root, args.expected_digest, notes)
        if not problems:
            payload, blob = load_run(path)
            try:
                if args.tx:
                    problems.extend(verify_transaction(args.tx, sha256_hex(blob)))
                else:
                    anchor_path = root / "results" / "anchors" / f"{payload['run_id']}.anchor.json"
                    if anchor_path.exists():
                        problems.extend(verify_anchor(anchor_path, sha256_hex(blob), args.check_chain))
                    elif args.check_chain:
                        problems.append("未提供原交易哈希，且没有链上回执，不能完成链上核对。")
            except (OSError, ValueError, RuntimeError) as exc:
                problems.append(f"链上核对失败：{exc}")
        if problems:
            failed = True
            print(f"不一致  {path.name}")
            for line in problems:
                print(f"  {line}")
        else:
            anchor_status = "，链上已核对" if args.check_chain or args.tx else "，仅本地校验"
            print(f"记录与日志复现通过  {path.name}  {sha256_hex(blob)}{anchor_status}")
            for line in notes:
                print(f"  {line}")
    if failed:
        raise SystemExit(1)
    print()
    demonstrate_tamper(paths)


if __name__ == "__main__":
    main()
