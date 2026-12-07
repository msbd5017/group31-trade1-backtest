# -*- coding: utf-8 -*-
"""Read-only lookup of the committed manifest digest in a deployed DigestRegistry."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
sys.path.insert(0, str(PROJECT_ROOT))

from anchor_sepolia import SEPOLIA_CHAIN_ID, chain_id, rpc_url

DIGEST_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


def local_digest() -> str:
    return (PROJECT_ROOT / "results" / "manifest_v1.sha256").read_text(encoding="utf-8").strip()


def load_abi() -> list:
    return json.loads((HERE / "abi" / "DigestRegistry.json").read_text(encoding="utf-8"))


def anchor_receipt() -> dict | None:
    path = PROJECT_ROOT / "results" / "anchors" / "manifest_v1.anchor.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def deployment_record() -> dict | None:
    path = HERE / "deployments" / "sepolia.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", default=os.environ.get("REGISTRY_ADDRESS", ""),
                        help="Deployed DigestRegistry address; defaults to REGISTRY_ADDRESS.")
    parser.add_argument("--digest", default=None, help="32-byte digest in hex; defaults to the committed manifest digest.")
    args = parser.parse_args()

    digest = (args.digest or local_digest()).removeprefix("0x")
    if DIGEST_PATTERN.fullmatch(digest) is None:
        parser.error("digest must be 64 hex characters")

    url = rpc_url()
    chain = chain_id(url)
    print(f"RPC       {url}")
    print(f"chain id  {chain}")
    if chain != SEPOLIA_CHAIN_ID:
        raise SystemExit("连上的不是 Sepolia。停止。")
    print(f"digest    {digest}")

    receipt = anchor_receipt()
    if receipt is not None:
        print(f"calldata anchor  tx {receipt.get('tx')} block {receipt.get('block_number')}")
        if receipt.get("digest") != digest:
            raise SystemExit("本地回执的摘要与当前 manifest 摘要不一致。")

    address = args.address.strip()
    if not address:
        record = deployment_record()
        if record is not None:
            if record.get("digest") != digest:
                raise SystemExit("部署记录里的摘要与当前 manifest 摘要不一致。")
            address = str(record.get("address", ""))
            print(f"deployment  {address} (from onchain/deployments/sepolia.json)")
    if not address:
        print("REGISTRY_ADDRESS 未设置：合约尚未部署，跳过链上查询。")
        return 0
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", address) is None:
        raise SystemExit("REGISTRY_ADDRESS 必须是 20 字节地址。")

    try:
        from web3 import Web3
    except ImportError as exc:
        raise SystemExit("查询需要 web3。先安装 requirements.txt。") from exc

    w3 = Web3(Web3.HTTPProvider(url))
    checksum = Web3.to_checksum_address(address)
    if len(w3.eth.get_code(checksum)) == 0:
        raise SystemExit(f"{checksum} 上没有合约代码。")

    contract = w3.eth.contract(address=checksum, abi=load_abi())
    key = bytes.fromhex(digest)
    if not contract.functions.exists(key).call():
        print("未登记  该摘要不在合约中。")
        return 1

    entry = contract.functions.get(key).call()
    timestamp, block_number, registrant, label = entry
    print("已登记")
    print(f"registrant  {registrant}")
    print(f"block       {block_number}")
    print(f"timestamp   {timestamp}")
    print(f"label       {label}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
