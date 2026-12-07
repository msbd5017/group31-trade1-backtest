# -*- coding: utf-8 -*-
"""Preview validated run-record digests or explicitly anchor them on Sepolia."""

import argparse
import hashlib
import json
import os
import re
import urllib.request
from pathlib import Path

SEPOLIA_CHAIN_ID = 11155111
DEFAULT_RPC = "https://ethereum-sepolia-rpc.publicnode.com"


def rpc_url() -> str:
    return os.environ.get("SEPOLIA_RPC_URL", DEFAULT_RPC).strip()


def rpc_call(url: str, method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "msbd5017-backtest-anchor"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if "error" in payload:
        raise RuntimeError(payload["error"])
    return payload["result"]


def chain_id(url: str) -> int:
    return int(rpc_call(url, "eth_chainId", []), 16)


def check_rpc() -> None:
    url = rpc_url()
    found = chain_id(url)
    print(f"RPC  {url}")
    print(f"链 ID  {found}")
    if found != SEPOLIA_CHAIN_ID:
        raise SystemExit("连上的不是 Sepolia。停止。")
    print("已连上 Sepolia。广播还需要 SEPOLIA_PRIVATE_KEY、测试币和 --broadcast。")


def load_digests(records_dir: Path, run_ids: list[str] | None = None) -> list[tuple[str, bytes]]:
    records_dir = records_dir.resolve()
    project_root = records_dir.parent.parent
    names = sorted(path.stem for path in records_dir.glob("*.json")) if run_ids is None else list(run_ids)
    if not names:
        raise SystemExit("No run records selected. Generate records before previewing.")
    seen = set()
    for name in names:
        if not isinstance(name, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) is None:
            raise SystemExit(f"Invalid run ID: {name!r}. Use a run ID, not a filename or path.")
        if name.lower().endswith((".json", ".sha256", ".csv")):
            raise SystemExit(f"Use a run ID, not a filename: {name!r}.")
        if name in seen:
            raise SystemExit(f"Duplicate run ID: {name}.")
        seen.add(name)
        path = records_dir / f"{name}.json"
        if not path.is_file():
            raise SystemExit(f"Unknown run ID: {name}.")
        if path.resolve().parent != records_dir:
            raise SystemExit(f"Record path escapes records directory: {name}.")

    rows = []
    for name in names:
        path = records_dir / f"{name}.json"
        try:
            blob = path.read_bytes()
            payload = json.loads(blob.decode("utf-8"))
            if not isinstance(payload, dict) or payload.get("schema") != "msbd5017.backtest_run.v3":
                raise ValueError("Expected schema msbd5017.backtest_run.v3.")
            if payload.get("run_id") != name:
                raise ValueError("Record run_id does not match its filename.")
            artifacts = payload.get("artifacts")
            expected = {f"results/daily/{name}.csv", f"results/logs/{name}.csv"}
            if (
                not isinstance(artifacts, list)
                or len(artifacts) != 2
                or any(not isinstance(item, dict) or not isinstance(item.get("path"), str) for item in artifacts)
                or {item["path"] for item in artifacts} != expected
            ):
                raise ValueError("Record must bind exactly its daily and logs CSVs via artifacts.")
            for item in artifacts:
                if not (project_root / item["path"]).resolve().is_relative_to(project_root):
                    raise ValueError("Artifact path escapes project root.")
            sidecar = path.with_suffix(".sha256")
            if sidecar.resolve().parent != records_dir:
                raise ValueError("Sidecar path escapes records directory.")
            from verify_run import verify_file

            problems = verify_file(path, project_root / "data", project_root)
            if problems:
                raise ValueError("\n".join(problems))
            if path.read_bytes() != blob:
                raise ValueError("Record changed during validation.")
        except Exception as exc:
            raise SystemExit(f"Validation failed for {name}: {exc}") from exc
        rows.append((name, hashlib.sha256(blob).digest()))
    return rows


def anchor(run_ids: list[str] | None, broadcast: bool = False) -> None:
    root = Path(__file__).resolve().parent
    digests = load_digests(root / "results" / "records", run_ids)
    print(f"Selected run IDs ({len(digests)}):")
    for name, digest in digests:
        print(f"  {name}  {digest.hex()}")
    if not broadcast:
        print("PREVIEW ONLY / no chain transaction")
        return

    anchors_dir = root / "results" / "anchors"
    for name, _ in digests:
        receipt_path = anchors_dir / f"{name}.anchor.json"
        if receipt_path.exists() or receipt_path.is_symlink():
            raise SystemExit(f"Existing receipt for {name}: {receipt_path}. Refusing to re-anchor.")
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
    anchors_dir.mkdir(parents=True, exist_ok=True)
    nonce = w3.eth.get_transaction_count(account.address)
    print(f"发送账户  {account.address}")
    for name, digest in digests:
        tx = {
            "chainId": SEPOLIA_CHAIN_ID,
            "from": account.address,
            "to": account.address,
            "value": 0,
            "data": digest,
            "nonce": nonce,
            "type": 2,
        }
        gas = w3.eth.estimate_gas(tx)
        latest = w3.eth.get_block("latest")
        base = latest["baseFeePerGas"]
        tx["gas"] = int(gas * 1.2)
        tx["maxPriorityFeePerGas"] = w3.to_wei(1, "gwei")
        tx["maxFeePerGas"] = base * 2 + tx["maxPriorityFeePerGas"]
        receipt_path = anchors_dir / f"{name}.anchor.json"
        if receipt_path.exists() or receipt_path.is_symlink():
            raise SystemExit(f"Existing receipt for {name}: {receipt_path}. Refusing to re-anchor.")
        signed = account.sign_transaction(tx)
        sent = w3.eth.send_raw_transaction(signed.raw_transaction)
        tx_hash = sent.hex()
        if not tx_hash.startswith("0x"):
            tx_hash = "0x" + tx_hash
        print(f"{name}  已广播 {tx_hash}，等待确认")
        confirmed = w3.eth.wait_for_transaction_receipt(sent, timeout=180)
        if confirmed.status != 1:
            raise RuntimeError(f"交易 {tx_hash} 执行失败。")
        confirmed_block = w3.eth.get_block(confirmed.blockHash)
        with receipt_path.open("x", encoding="utf-8", newline="\n") as receipt_file:
            receipt_file.write(
                json.dumps(
                    {
                        "schema": "msbd5017.anchor_receipt.v1",
                        "run_id": name,
                        "chain_id": SEPOLIA_CHAIN_ID,
                        "from": account.address,
                        "tx": tx_hash,
                        "digest": digest.hex(),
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
        print(f"{name}  已确认，区块 {confirmed.blockNumber}，摘要 {digest.hex()}")
        nonce += 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--run-id", action="append", metavar="RUN_ID", help="Select a run ID; repeat for more runs.")
    selection.add_argument("--all", action="store_true", help="Explicitly select every run record.")
    parser.add_argument("--broadcast", action="store_true", help="Broadcast validated digests; default is local preview only.")
    parser.add_argument("--check-rpc", action="store_true", help="Check the Sepolia RPC only; cannot be combined with other options.")
    args = parser.parse_args()
    if args.check_rpc:
        if args.all or args.run_id is not None or args.broadcast:
            parser.error("--check-rpc must be standalone.")
        check_rpc()
        return
    if not args.all and args.run_id is None:
        parser.error("Select --run-id RUN_ID (repeatable) or explicitly use --all.")
    anchor(args.run_id, broadcast=args.broadcast)


if __name__ == "__main__":
    main()
