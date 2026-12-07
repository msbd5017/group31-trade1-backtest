# -*- coding: utf-8 -*-
"""Fail-closed, read-only verification of the Merkle root commitment.

Rebuilds the 64-leaf tree from the frozen manifest, checks every local proof,
then verifies the Sepolia deployment: deployment calldata and receipt,
registerRoot calldata, RootRegistered event, runtime bytecode, getRoot state,
and on-chain verifyInclusion for all 64 leaves. Optional arguments pin the
root, contract address and transaction hashes to independently saved values.
No private key, no transaction, no file writes.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(HERE))

import merkle
from anchor_sepolia import SEPOLIA_CHAIN_ID, chain_id, rpc_call
from verify_commitments import ADDRESS_PATTERN, DEFAULT_ENDPOINTS, TX_PATTERN, Checker, int_hex, selector

RECEIPT_PATH = HERE / "deployments" / "sepolia-merkle.json"
ARTIFACT_PATH = HERE / "artifacts" / "contracts" / "MerkleRegistry.sol" / "MerkleRegistry.json"
EVENT_TOPIC = "0x" + keccak(text="RootRegistered(bytes32,address,uint256,string,uint64)").hex()
ROOT_PATTERN = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_local(check: Checker) -> dict:
    manifest_path = merkle.RESULTS / "manifest_v1.json"
    manifest = merkle.load_manifest()
    manifest_digest = merkle.sha256_bytes(manifest_path.read_bytes())
    leaves = merkle.collect_leaves(manifest)
    levels = merkle.build_levels(leaves)
    tree = merkle.load_tree()
    check.ok(tree["root"] == levels[-1][0], "树根可从 manifest 重建", tree["root"])
    check.ok(tree["leaves"] == leaves and tree["levels"] == levels, "树文件与重建结果逐层一致")
    check.ok(tree["leaf_count"] == 64 and tree["depth"] == 6, "64 叶 / 深度 6")
    check.ok(
        tree.get("source_manifest_sha256") == manifest_digest,
        "树文件 source manifest 等于当前 manifest 摘要",
        manifest_digest,
    )
    failures = 0
    for leaf in leaves:
        path = merkle.PROOF_DIR / f"{leaf['run_id']}.proof.json"
        if not path.is_file() or not merkle.verify_one(tree, leaf["run_id"], path):
            failures += 1
            check.ok(False, "本地证明", leaf["run_id"])
    check.ok(failures == 0, "64 份磁盘证明全部通过", f"{64 - failures}/64")
    return tree


def choose_endpoint(check: Checker, record: dict) -> str | None:
    urls = []
    env = os.environ.get("SEPOLIA_RPC_URL", "").strip()
    if env:
        urls.append(env)
    urls.extend(DEFAULT_ENDPOINTS)
    tx_hashes = [record["deploy"]["tx"], record["register"]["tx"]]
    for url in dict.fromkeys(urls):
        try:
            if chain_id(url) != SEPOLIA_CHAIN_ID:
                continue
            transactions = [rpc_call(url, "eth_getTransactionByHash", [tx]) for tx in tx_hashes]
            receipts = [rpc_call(url, "eth_getTransactionReceipt", [tx]) for tx in tx_hashes]
            code = rpc_call(url, "eth_getCode", [record["address"], "latest"])
            if all(transactions) and all(receipts) and isinstance(code, str) and code not in ("", "0x"):
                print(f"  信息    RPC {url}")
                return url
        except Exception:
            continue
    check.ok(False, "至少一个 Sepolia 归档端点可提供部署、登记回执和合约代码")
    return None


def verify_chain(check: Checker, url: str, tree: dict, record: dict) -> None:
    address = record["address"]
    artifact = load_json(ARTIFACT_PATH)

    deploy_tx = rpc_call(url, "eth_getTransactionByHash", [record["deploy"]["tx"]])
    deploy_receipt = rpc_call(url, "eth_getTransactionReceipt", [record["deploy"]["tx"]])
    check.ok(deploy_tx.get("to") is None, "部署交易是合约创建")
    check.ok(
        str(deploy_receipt.get("contractAddress", "")).lower() == address.lower(),
        "部署交易的 contractAddress",
        str(deploy_receipt.get("contractAddress")),
    )
    check.ok(
        str(deploy_tx.get("input", "")).lower() == str(artifact["bytecode"]).lower(),
        "部署 calldata 等于编译产物 bytecode",
    )
    check.ok(
        str(deploy_tx.get("from", "")).lower() == record["deployer"].lower(),
        "部署交易发送者",
        str(deploy_tx.get("from")),
    )
    check.ok(int_hex(deploy_receipt.get("status", "0x0")) == 1, "部署交易 status=1")
    check.ok(
        int_hex(deploy_receipt["blockNumber"]) == record["deploy"]["block_number"],
        "部署区块号与回执一致",
        str(record["deploy"]["block_number"]),
    )
    check.ok(
        int_hex(deploy_receipt["gasUsed"]) == record["deploy"]["gas_used"],
        "部署 gas 与回执一致",
        str(record["deploy"]["gas_used"]),
    )

    register_tx = rpc_call(url, "eth_getTransactionByHash", [record["register"]["tx"]])
    check.ok(
        str(register_tx.get("to", "")).lower() == address.lower(),
        "登记交易发往 MerkleRegistry 地址",
    )
    check.ok(
        str(register_tx.get("from", "")).lower() == record["deployer"].lower(),
        "登记交易发送者",
        str(register_tx.get("from")),
    )
    register_receipt = rpc_call(url, "eth_getTransactionReceipt", [record["register"]["tx"]])
    check.ok(int_hex(register_receipt["status"]) == 1, "登记交易 status=1")
    check.ok(
        int_hex(register_receipt["blockNumber"]) == record["register"]["block_number"],
        "登记区块号与回执一致",
    )
    check.ok(
        int_hex(register_receipt["gasUsed"]) == record["register"]["gas_used"],
        "登记 gas 与回执一致",
        str(record["register"]["gas_used"]),
    )
    block = rpc_call(url, "eth_getBlockByNumber", [hex(record["register"]["block_number"]), False])
    check.ok(
        block is not None and int_hex(block["timestamp"]) == record["block_timestamp"],
        "登记区块时间戳与回执一致",
    )

    calldata = bytes.fromhex(register_tx["input"][2:])
    check.ok(
        calldata[:4] == keccak(text="registerRoot(bytes32,uint256,string)")[:4],
        "登记 calldata selector 是 registerRoot(bytes32,uint256,string)",
    )
    root_arg, count_arg, label_arg = abi_decode(
        ["bytes32", "uint256", "string"], calldata[4:]
    )
    check.ok(root_arg.hex() == tree["root"] == record["root"], "calldata 树根 = 本地重建 = 回执")
    check.ok(count_arg == 64, "calldata leafCount=64")
    check.ok(label_arg == record["label"] == tree["label"], "calldata 标签", label_arg)

    events = [
        log
        for log in register_receipt.get("logs", [])
        if str(log.get("address", "")).lower() == address.lower()
        and log.get("topics")
        and str(log["topics"][0]).lower() == EVENT_TOPIC
    ]
    if check.ok(len(events) == 1, "登记交易恰好发出一个 RootRegistered 事件", str(len(events))):
        event = events[0]
        check.ok(str(event["topics"][1]).lower() == "0x" + tree["root"], "事件 root")
        check.ok(
            "0x" + str(event["topics"][2])[-40:].lower() == record["deployer"].lower(),
            "事件 registrant",
        )
        count_ev, label_ev, timestamp_ev = abi_decode(
            ["uint256", "string", "uint64"], bytes.fromhex(str(event["data"])[2:])
        )
        check.ok(count_ev == 64 and label_ev == record["label"], "事件 leafCount 与 label")
        check.ok(timestamp_ev == record["block_timestamp"], "事件 timestamp")

    code_hex = rpc_call(url, "eth_getCode", [address, "latest"])
    check.ok(
        code_hex.lower() == str(artifact["deployedBytecode"]).lower(),
        "链上 runtime code 等于编译产物 deployedBytecode",
    )
    print(f"  信息    runtime {len(bytes.fromhex(code_hex[2:]))} bytes")

    root_key = bytes.fromhex(tree["root"])
    output = rpc_call(url, "eth_call", [
        {"to": address, "data": selector("rootExists(bytes32)") + root_key.hex()}, "latest",
    ])
    check.ok(int_hex(output) == 1, "rootExists(root) 为 true")

    output = rpc_call(url, "eth_call", [
        {"to": address, "data": selector("getRoot(bytes32)") + root_key.hex()}, "latest",
    ])
    (entry,) = abi_decode(["(uint64,uint64,address,uint256,string)"], bytes.fromhex(output[2:]))
    timestamp, block_number, registrant, leaf_count, label = entry
    check.ok(timestamp == record["block_timestamp"], "getRoot.timestamp")
    check.ok(block_number == record["register"]["block_number"], "getRoot.blockNumber")
    check.ok(registrant.lower() == record["deployer"].lower(), "getRoot.registrant", registrant)
    check.ok(leaf_count == 64 and label == record["label"], "getRoot.leafCount 与 label")

    passed = 0
    for leaf in tree["leaves"]:
        proof_payload = load_json(merkle.PROOF_DIR / f"{leaf['run_id']}.proof.json")
        data = selector("verifyInclusion(bytes32,bytes32,bytes32[],uint256)") + abi_encode(
            ["bytes32", "bytes32", "bytes32[]", "uint256"],
            [
                root_key,
                bytes.fromhex(proof_payload["leaf"]),
                [bytes.fromhex(h) for h in proof_payload["proof"]],
                proof_payload["index"],
            ],
        ).hex()
        output = rpc_call(url, "eth_call", [{"to": address, "data": data}, "latest"])
        if int_hex(output) == 1:
            passed += 1
        else:
            check.ok(False, "链上 verifyInclusion", leaf["run_id"])
    check.ok(passed == 64, "链上 verifyInclusion 全部通过", f"{passed}/64")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-root", help="Externally saved 32-byte Merkle root, with or without 0x.")
    parser.add_argument("--registry-address", help="Externally saved MerkleRegistry contract address.")
    parser.add_argument("--deploy-tx", help="Externally saved deployment transaction hash.")
    parser.add_argument("--register-tx", help="Externally saved root-registration transaction hash.")
    args = parser.parse_args()
    if args.expected_root and not ROOT_PATTERN.fullmatch(args.expected_root):
        parser.error("--expected-root must be exactly 32 bytes of hex")
    if args.registry_address and not ADDRESS_PATTERN.fullmatch(args.registry_address):
        parser.error("--registry-address must be a 20-byte 0x-prefixed address")
    for value, option in ((args.deploy_tx, "--deploy-tx"), (args.register_tx, "--register-tx")):
        if value and not TX_PATTERN.fullmatch(value):
            parser.error(f"{option} must be a 32-byte 0x-prefixed transaction hash")

    check = Checker()
    print("== 本地 Merkle 树 ==")
    tree = verify_local(check)
    if args.expected_root:
        expected_root = args.expected_root.lower().removeprefix("0x")
        check.ok(tree["root"] == expected_root, "树根等于外部固定值", expected_root)
    if check.problems:
        print("\n本地树不成立，未进行任何链上读取。")
        return 1
    if not RECEIPT_PATH.is_file():
        print("\n尚未部署：onchain/deployments/sepolia-merkle.json 不存在。")
        print("部署命令（需签名）：cd onchain && npx hardhat run scripts/deploy-merkle-registry.ts --network sepolia")
        return 0
    record = load_json(RECEIPT_PATH)
    check.ok(record.get("schema") == "msbd5017.merkle_deployment.v1", "部署记录 schema")
    check.ok(record.get("chain_id") == SEPOLIA_CHAIN_ID, "部署记录链 ID")
    check.ok(record.get("contract") == "MerkleRegistry", "部署记录合约名")
    check.ok(record.get("root") == tree["root"], "部署记录树根与本地树一致")
    check.ok(
        record.get("source_manifest_sha256") == tree["source_manifest_sha256"],
        "部署记录 source manifest 与树文件一致",
        str(record.get("source_manifest_sha256")),
    )
    check.ok(record.get("leaf_count") == tree["leaf_count"], "部署记录叶数与树文件一致")
    check.ok(record.get("depth") == tree["depth"], "部署记录深度与树文件一致")
    check.ok(record.get("label") == tree["label"], "部署记录标签与树文件一致")

    for value, key, label in (
        (args.registry_address, "address", "合约地址"),
        (args.deploy_tx, "deploy_tx", "部署交易"),
        (args.register_tx, "register_tx", "登记交易"),
    ):
        if not value:
            continue
        if key == "address":
            check.ok(str(record[key]).lower() == value.lower(), f"{label}等于外部固定值", value)
            record[key] = value
        else:
            section = "deploy" if key == "deploy_tx" else "register"
            check.ok(str(record[section]["tx"]).lower() == value.lower(), f"{label}等于外部固定值", value)
            record[section]["tx"] = value
    if check.problems:
        print(f"\n本地记录或外部固定值不一致：{len(check.problems)} 项，未进行任何链上读取。")
        return 1

    print("== 链上承诺 ==")
    url = choose_endpoint(check, record)
    if url is None:
        print(f"\n核对失败：{len(check.problems)} 项不一致")
        return 1
    verify_chain(check, url, tree, record)

    digest_receipt = HERE / "deployments" / "sepolia.json"
    if digest_receipt.is_file():
        digest_gas = load_json(digest_receipt)["register"]["gas_used"]
        merkle_gas = record["register"]["gas_used"]
        print(f"  信息    登记 gas：DigestRegistry {digest_gas} vs MerkleRegistry {merkle_gas}"
              f"（{merkle_gas / digest_gas:.2f} 倍，换来 64 份逐条证明）")

    if check.problems:
        print()
        print(f"核对失败：{len(check.problems)} 项不一致")
        for line in check.problems:
            print(f"  {line}")
        return 1
    print()
    print(f"Merkle 承诺核对通过  root {tree['root']}  仅只读 RPC 查询，未发送交易")
    return 0


if __name__ == "__main__":
    sys.exit(main())