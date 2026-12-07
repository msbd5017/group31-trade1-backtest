# -*- coding: utf-8 -*-
"""Commit all run records as one canonical manifest with a single digest."""

import argparse
import json
import os
from pathlib import Path

from records import SCHEMA, canonical_bytes, sha256_hex

MANIFEST_SCHEMA = "msbd5017.experiment_manifest.v1"
MANIFEST_PATH = Path("results") / "manifest_v1.json"


def _record_digests(root: Path) -> list[dict]:
    records_dir = root / "results" / "records"
    paths = sorted(records_dir.glob("*.json"))
    if not paths:
        raise SystemExit("results/records 里没有记录。先运行 run_experiments.py。")
    rows = []
    for path in paths:
        try:
            blob = path.read_bytes()
            payload = json.loads(blob.decode("utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SystemExit(f"读取记录失败：{path.name}：{exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
            raise SystemExit(f"{path.name} 不是 {SCHEMA} 记录。")
        run_id = payload.get("run_id")
        if path.stem != run_id:
            raise SystemExit(f"{path.name} 的文件名与 run_id 不一致。")
        sidecar = path.with_suffix(".sha256")
        if not sidecar.is_file() or sidecar.read_text(encoding="utf-8").strip() != sha256_hex(blob):
            raise SystemExit(f"{path.name} 的摘要文件缺失或不一致。")
        artifacts = payload.get("artifacts")
        expected = {f"results/daily/{run_id}.csv", f"results/logs/{run_id}.csv"}
        if (
            not isinstance(artifacts, list)
            or len(artifacts) != 2
            or {item.get("path") for item in artifacts if isinstance(item, dict)} != expected
        ):
            raise SystemExit(f"{path.name} 没有绑定它自己的 daily 与 logs CSV。")
        digests = {}
        for item in artifacts:
            target = root / item["path"]
            if not target.is_file():
                raise SystemExit(f"缺少日志文件：{item['path']}")
            actual = sha256_hex(target.read_bytes())
            if actual != item.get("sha256"):
                raise SystemExit(f"日志字节与记录承诺不一致：{item['path']}")
            digests[item["path"]] = actual
        rows.append({
            "run_id": run_id,
            "sha256": sha256_hex(blob),
            "daily_csv_sha256": digests[f"results/daily/{run_id}.csv"],
            "logs_csv_sha256": digests[f"results/logs/{run_id}.csv"],
            "code_fingerprint_sha256": payload.get("code", {}).get("sha256"),
            "data_fingerprint_sha256": payload.get("data", {}).get("sha256"),
            "environment": payload.get("environment"),
        })
    return rows


def build_manifest(root: Path) -> dict:
    rows = _record_digests(root)
    for key in ("code_fingerprint_sha256", "data_fingerprint_sha256", "environment"):
        values = {json.dumps(row[key], sort_keys=True) for row in rows}
        if len(values) != 1:
            raise SystemExit(f"记录之间的 {key} 不一致，不能合成单一承诺。")
    summary = root / "results" / "summary.csv"
    if not summary.is_file():
        raise SystemExit("缺少 results/summary.csv。")
    generator = root / "manifest.py"
    return {
        "schema": MANIFEST_SCHEMA,
        "record_schema": SCHEMA,
        "code_fingerprint_sha256": rows[0]["code_fingerprint_sha256"],
        "data_fingerprint_sha256": rows[0]["data_fingerprint_sha256"],
        "environment": rows[0]["environment"],
        "n_records": len(rows),
        "records": rows,
        "summary": {"path": "results/summary.csv", "sha256": sha256_hex(summary.read_bytes())},
        "generator": {"path": "manifest.py", "sha256": sha256_hex(generator.read_bytes())},
    }


def verify_manifest(root: Path, expected_digest: str | None = None) -> list[str]:
    path = root / MANIFEST_PATH
    if not path.is_file():
        return [f"缺少 {MANIFEST_PATH.as_posix()}。先运行 manifest.py --write。"]
    saved = path.read_bytes()
    rebuilt = canonical_bytes(build_manifest(root))
    problems = []
    if saved != rebuilt:
        problems.append("当前的记录、日志或汇总与已保存的 manifest 不一致。")
    sidecar = path.with_suffix(".sha256")
    digest = sha256_hex(saved)
    if not sidecar.is_file():
        problems.append("manifest 缺少摘要文件。")
    elif sidecar.read_text(encoding="utf-8").strip() != digest:
        problems.append("manifest 摘要文件与文件字节不一致。")
    if expected_digest is not None:
        if len(expected_digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_digest):
            problems.append("外部固定摘要必须是 64 位 SHA-256 十六进制值。")
        elif digest != expected_digest.lower():
            problems.append("manifest 与外部固定摘要不一致，不能用重写的本地摘要替代原承诺。")
    return problems


def _manifest_digest(root: Path) -> str:
    return sha256_hex((root / MANIFEST_PATH).read_bytes())


def _receipt_path(root: Path) -> Path:
    return root / "results" / "anchors" / "manifest_v1.anchor.json"


def anchor_manifest(root: Path, broadcast: bool = False) -> None:
    from anchor_sepolia import SEPOLIA_CHAIN_ID, chain_id, rpc_url

    problems = verify_manifest(root)
    if problems:
        for line in problems:
            print(f"不一致  {line}")
        raise SystemExit("manifest 本地校验失败，不进行任何链上操作。")
    digest = _manifest_digest(root)
    print(f"manifest  {MANIFEST_PATH.as_posix()}")
    print(f"摘要      {digest}")
    receipt_path = _receipt_path(root)
    if receipt_path.exists() or receipt_path.is_symlink():
        raise SystemExit(f"已存在回执：{receipt_path}。拒绝重复锚定。")
    if not broadcast:
        print("PREVIEW ONLY / 未读取私钥，未发送交易")
        return

    key = os.environ.get("SEPOLIA_PRIVATE_KEY", "").strip()
    if not key:
        raise SystemExit("还没有 SEPOLIA_PRIVATE_KEY。请使用新的测试账户，不要使用主网钱包。")
    url = rpc_url()
    if chain_id(url) != SEPOLIA_CHAIN_ID:
        raise SystemExit("RPC 不是 Sepolia，已停止，不会发送交易。")
    try:
        from web3 import Web3
    except ImportError as exc:
        raise SystemExit("发送交易需要 web3。先安装 requirements.txt。") from exc

    w3 = Web3(Web3.HTTPProvider(url))
    account = w3.eth.account.from_key(key)
    tx = {
        "chainId": SEPOLIA_CHAIN_ID,
        "from": account.address,
        "to": account.address,
        "value": 0,
        "data": bytes.fromhex(digest),
        "nonce": w3.eth.get_transaction_count(account.address),
        "type": 2,
    }
    gas = w3.eth.estimate_gas(tx)
    base = w3.eth.get_block("latest")["baseFeePerGas"]
    tx["gas"] = int(gas * 1.2)
    tx["maxPriorityFeePerGas"] = w3.to_wei(1, "gwei")
    tx["maxFeePerGas"] = base * 2 + tx["maxPriorityFeePerGas"]
    print(f"发送账户  {account.address}")
    signed = account.sign_transaction(tx)
    sent = w3.eth.send_raw_transaction(signed.raw_transaction)
    tx_hash = sent.hex()
    if not tx_hash.startswith("0x"):
        tx_hash = "0x" + tx_hash
    print(f"已广播 {tx_hash}，等待确认")
    confirmed = w3.eth.wait_for_transaction_receipt(sent, timeout=180)
    if confirmed.status != 1:
        raise RuntimeError(f"交易 {tx_hash} 执行失败。")
    confirmed_block = w3.eth.get_block(confirmed.blockHash)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    with receipt_path.open("x", encoding="utf-8", newline="\n") as receipt_file:
        receipt_file.write(
            json.dumps(
                {
                    "schema": "msbd5017.manifest_anchor_receipt.v1",
                    "manifest": MANIFEST_PATH.as_posix(),
                    "chain_id": SEPOLIA_CHAIN_ID,
                    "from": account.address,
                    "tx": tx_hash,
                    "digest": digest,
                    "block_number": int(confirmed.blockNumber),
                    "block_hash": "0x" + confirmed_block["hash"].hex().removeprefix("0x"),
                    "block_timestamp": int(confirmed_block["timestamp"]),
                    "gas_used": int(confirmed.gasUsed),
                    "effective_gas_price_wei": int(confirmed.effectiveGasPrice),
                    "status": int(confirmed.status),
                },
                indent=2,
            )
            + "\n"
        )
    print(f"已确认，区块 {confirmed.blockNumber}，摘要 {digest}")


def verify_chain(root: Path, tx_hash: str) -> list[str]:
    from verify_run import verify_transaction

    problems = verify_transaction(tx_hash, _manifest_digest(root))
    receipt_path = _receipt_path(root)
    if receipt_path.is_file():
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return problems + [f"回执无法解析：{exc}"]
        if receipt.get("digest") != _manifest_digest(root):
            problems.append("本地回执的摘要与当前 manifest 不一致。")
    return problems


def main() -> None:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="重建并写入 results/manifest_v1.json")
    parser.add_argument("--anchor", action="store_true", help="预览集合摘要的 Sepolia 锚定")
    parser.add_argument("--broadcast", action="store_true", help="真正广播；必须与 --anchor 一起使用")
    parser.add_argument("--tx", help="核对一笔已确认的 Sepolia 交易与该 manifest")
    parser.add_argument("--expected-digest", help="独立保存的 manifest 摘要")
    args = parser.parse_args()

    if args.write:
        payload = build_manifest(root)
        blob = canonical_bytes(payload)
        path = root / MANIFEST_PATH
        path.write_bytes(blob)
        digest = sha256_hex(blob)
        path.with_suffix(".sha256").write_text(digest + "\n", encoding="utf-8", newline="\n")
        print(f"已写入 {MANIFEST_PATH.as_posix()}，{payload['n_records']} 份记录，摘要 {digest}")
        return

    if args.broadcast and not args.anchor:
        parser.error("--broadcast 必须与 --anchor 一起使用。")
    if args.anchor:
        if args.tx or args.expected_digest:
            parser.error("--anchor 不能与 --tx 或 --expected-digest 同时使用。")
        anchor_manifest(root, broadcast=args.broadcast)
        return

    problems = verify_manifest(root, args.expected_digest)
    if not problems and args.tx:
        problems = verify_chain(root, args.tx)
    if problems:
        for line in problems:
            print(f"不一致  {line}")
        raise SystemExit(1)
    suffix = "，链上已核对" if args.tx else ""
    print(f"manifest 校验通过  {_manifest_digest(root)}{suffix}")


if __name__ == "__main__":
    main()
