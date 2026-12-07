# -*- coding: utf-8 -*-
"""Fail-closed, read-only verification of every published commitment.

Checks the local manifest against all 64 run records, the calldata anchor, the
DigestRegistry deployment, its runtime bytecode, the registration calldata and
the emitted event. Reads public Sepolia state only: no private key, no
transaction, no file writes.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

from eth_abi import decode as abi_decode
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
sys.path.insert(0, str(PROJECT_ROOT))

from anchor_sepolia import SEPOLIA_CHAIN_ID, chain_id, rpc_call
from manifest import MANIFEST_PATH, verify_manifest
from records import sha256_hex

DEAD_ADDRESS = "0x000000000000000000000000000000000000dEaD"
DEFAULT_ENDPOINTS = (
    "https://sepolia.gateway.tenderly.co",
    "https://1rpc.io/sepolia",
    "https://ethereum-sepolia-rpc.publicnode.com",
)
TX_PATTERN = re.compile(r"^0x[0-9a-fA-F]{64}$")
ADDRESS_PATTERN = re.compile(r"^0x[0-9a-fA-F]{40}$")
EXPECTED_ABI = {
    ("error", "AlreadyRegistered"),
    ("error", "EmptyDigest"),
    ("event", "DigestRegistered"),
    ("function", "exists"),
    ("function", "get"),
    ("function", "register"),
}


class Checker:
    def __init__(self) -> None:
        self.problems: list[str] = []

    def ok(self, condition, label: str, detail: str = "") -> bool:
        if condition:
            print(f"  通过    {label}" + (f"  {detail}" if detail else ""))
        else:
            message = label + (f"：{detail}" if detail else "")
            self.problems.append(message)
            print(f"  不一致  {message}")
        return bool(condition)


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def selector(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()


def int_hex(value) -> int:
    return int(value, 16)


def _endpoint_list(explicit: list[str]) -> list[str]:
    urls = [url.strip() for url in explicit if url.strip()]
    if not urls:
        env = os.environ.get("SEPOLIA_RPC_URL", "").strip()
        if env:
            urls.append(env)
        urls.extend(DEFAULT_ENDPOINTS)
    seen, ordered = set(), []
    for url in urls:
        if url not in seen:
            seen.add(url)
            ordered.append(url)
    return ordered


def verify_local(check: Checker, digest: str) -> tuple[dict, dict, dict]:
    manifest_path = PROJECT_ROOT / MANIFEST_PATH
    check.ok(manifest_path.is_file(), "manifest 文件存在", MANIFEST_PATH.as_posix())
    if not manifest_path.is_file():
        return {}, {}, {}
    manifest = load_json(manifest_path)

    rebuild_problems = verify_manifest(PROJECT_ROOT, expected_digest=digest)
    if rebuild_problems:
        for line in rebuild_problems:
            check.ok(False, "manifest 本地重建", line)
    else:
        check.ok(True, "manifest 可从 64 份记录完整重建", digest)
    check.ok(manifest.get("n_records") == 64, "记录数量", str(manifest.get("n_records")))
    check.ok(
        manifest.get("schema") == "msbd5017.experiment_manifest.v1",
        "manifest schema",
        str(manifest.get("schema")),
    )

    summary = manifest.get("summary", {})
    summary_path = PROJECT_ROOT / str(summary.get("path", ""))
    if summary_path.is_file():
        actual = sha256_hex(summary_path.read_bytes())
        check.ok(actual == summary.get("sha256"), "summary.csv 摘要", actual)
    else:
        check.ok(False, "summary.csv 存在", str(summary.get("path")))

    receipt_path = PROJECT_ROOT / "results" / "anchors" / "manifest_v1.anchor.json"
    check.ok(receipt_path.is_file(), "锚定回执存在", "results/anchors/manifest_v1.anchor.json")
    receipt = load_json(receipt_path) if receipt_path.is_file() else {}
    check.ok(
        receipt.get("schema") == "msbd5017.manifest_anchor_receipt.v1",
        "锚定回执 schema",
        str(receipt.get("schema")),
    )
    check.ok(receipt.get("manifest") == MANIFEST_PATH.as_posix(), "回执指向当前 manifest")
    check.ok(receipt.get("chain_id") == SEPOLIA_CHAIN_ID, "回执链 ID", str(receipt.get("chain_id")))
    check.ok(receipt.get("digest") == digest, "回执摘要等于 manifest 摘要")
    check.ok(receipt.get("status") == 1, "回执状态", str(receipt.get("status")))
    check.ok(bool(TX_PATTERN.fullmatch(str(receipt.get("tx", "")))), "回执交易哈希格式")
    check.ok(
        bool(ADDRESS_PATTERN.fullmatch(str(receipt.get("from", "")))),
        "回执发送地址格式",
    )

    record_path = HERE / "deployments" / "sepolia.json"
    check.ok(record_path.is_file(), "部署记录存在", "onchain/deployments/sepolia.json")
    record = load_json(record_path) if record_path.is_file() else {}
    check.ok(
        record.get("schema") == "msbd5017.registry_deployment.v1",
        "部署记录 schema",
        str(record.get("schema")),
    )
    check.ok(record.get("chain_id") == SEPOLIA_CHAIN_ID, "部署记录链 ID", str(record.get("chain_id")))
    check.ok(record.get("contract") == "DigestRegistry", "合约名称", str(record.get("contract")))
    check.ok(
        bool(ADDRESS_PATTERN.fullmatch(str(record.get("address", "")))),
        "合约地址格式",
        str(record.get("address")),
    )
    check.ok(
        bool(ADDRESS_PATTERN.fullmatch(str(record.get("deployer", "")))),
        "部署者地址格式",
        str(record.get("deployer")),
    )
    check.ok(record.get("digest") == digest, "部署记录摘要等于 manifest 摘要")
    check.ok(bool(str(record.get("label", "")).strip()), "登记标签非空", str(record.get("label")))
    for section in ("deploy", "register"):
        entry = record.get(section, {})
        check.ok(
            bool(TX_PATTERN.fullmatch(str(entry.get("tx", "")))),
            f"{section} 交易哈希格式",
        )
        check.ok(
            isinstance(entry.get("block_number"), int) and entry["block_number"] > 0,
            f"{section} 区块号",
            str(entry.get("block_number")),
        )
        check.ok(
            isinstance(entry.get("gas_used"), int) and entry["gas_used"] > 0,
            f"{section} gasUsed",
            str(entry.get("gas_used")),
        )
    check.ok(
        isinstance(record.get("block_timestamp"), int) and record["block_timestamp"] > 0,
        "登记区块时间戳",
        str(record.get("block_timestamp")),
    )
    return manifest, receipt, record


def choose_endpoint(
    urls: list[str], address: str, tx_hashes: list[str], check: Checker
) -> tuple[str | None, dict, dict, str]:
    for url in urls:
        try:
            found_chain = chain_id(url)
        except Exception as exc:
            print(f"  跳过    {url} 不可用：{exc}")
            continue
        if found_chain != SEPOLIA_CHAIN_ID:
            print(f"  跳过    {url} 的 chain id 是 {found_chain}")
            continue
        try:
            transactions = {
                tx: rpc_call(url, "eth_getTransactionByHash", [tx]) for tx in tx_hashes
            }
            receipts = {
                tx: rpc_call(url, "eth_getTransactionReceipt", [tx]) for tx in tx_hashes
            }
            code = rpc_call(url, "eth_getCode", [address, "latest"])
        except Exception as exc:
            print(f"  跳过    {url} 读取失败：{exc}")
            continue
        missing = [tx for tx in tx_hashes if not transactions.get(tx) or not receipts.get(tx)]
        if missing:
            print(f"  跳过    {url} 未提供 {len(missing)} 笔交易或回执（需要归档节点）")
            continue
        if not isinstance(code, str) or code in ("", "0x"):
            print(f"  跳过    {url} 在 {address} 上没有合约代码")
            continue
        print(f"RPC         {url}")
        print(f"chain id    {found_chain}")
        return url, transactions, receipts, code
    check.ok(False, "选择一个可用的 Sepolia 归档 RPC")
    return None, {}, {}, ""


def verify_anchor(
    check: Checker, url: str, receipt: dict, transactions: dict, receipts: dict, digest: str
) -> None:
    tx_hash = receipt["tx"]
    transaction = transactions[tx_hash]
    chain_receipt = receipts[tx_hash]

    check.ok(
        str(transaction.get("from", "")).lower() == receipt["from"].lower(),
        "锚定交易发送者",
        str(transaction.get("from")),
    )
    check.ok(
        str(transaction.get("to", "")).lower() == DEAD_ADDRESS.lower(),
        "锚定交易接收地址",
        str(transaction.get("to")),
    )
    check.ok(int_hex(transaction.get("value", "0x0")) == 0, "锚定交易 value 为 0")
    check.ok(
        str(transaction.get("input", "")).lower() == "0x" + digest,
        "锚定交易 input 等于 manifest 摘要",
    )
    check.ok(
        int_hex(transaction.get("chainId", "0x0")) == SEPOLIA_CHAIN_ID,
        "锚定交易链 ID",
        str(transaction.get("chainId")),
    )
    check.ok(int_hex(chain_receipt.get("status", "0x0")) == 1, "锚定交易成功")
    check.ok(
        int_hex(chain_receipt["blockNumber"]) == receipt["block_number"],
        "锚定区块号",
        str(receipt["block_number"]),
    )
    check.ok(
        str(chain_receipt["blockHash"]).lower() == receipt["block_hash"].lower(),
        "锚定区块哈希",
    )
    check.ok(
        int_hex(chain_receipt["gasUsed"]) == receipt["gas_used"],
        "锚定 gasUsed",
        str(receipt["gas_used"]),
    )
    block = rpc_call(url, "eth_getBlockByHash", [chain_receipt["blockHash"], False])
    check.ok(
        block is not None
        and int_hex(block["timestamp"]) == receipt["block_timestamp"],
        "锚定区块时间戳",
        str(receipt["block_timestamp"]),
    )


def verify_deployment(
    check: Checker,
    url: str,
    record: dict,
    artifact: dict,
    transactions: dict,
    receipts: dict,
) -> None:
    address = record["address"]
    deploy = record["deploy"]
    register = record["register"]

    deploy_tx = transactions[deploy["tx"]]
    deploy_receipt = receipts[deploy["tx"]]
    check.ok(deploy_tx.get("to") is None, "部署交易是合约创建（to 为空）")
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
    check.ok(int_hex(deploy_receipt.get("status", "0x0")) == 1, "部署交易成功")
    check.ok(
        int_hex(deploy_receipt["blockNumber"]) == deploy["block_number"],
        "部署区块号",
        str(deploy["block_number"]),
    )
    check.ok(
        int_hex(deploy_receipt["gasUsed"]) == deploy["gas_used"],
        "部署 gasUsed",
        str(deploy["gas_used"]),
    )

    register_tx = transactions[register["tx"]]
    register_receipt = receipts[register["tx"]]
    check.ok(
        str(register_tx.get("to", "")).lower() == address.lower(),
        "登记交易调用目标",
        str(register_tx.get("to")),
    )
    check.ok(
        str(register_tx.get("from", "")).lower() == record["deployer"].lower(),
        "登记交易发送者",
        str(register_tx.get("from")),
    )
    check.ok(int_hex(register_receipt.get("status", "0x0")) == 1, "登记交易成功")
    check.ok(
        int_hex(register_receipt["blockNumber"]) == register["block_number"],
        "登记区块号",
        str(register["block_number"]),
    )
    check.ok(
        int_hex(register_receipt["gasUsed"]) == register["gas_used"],
        "登记 gasUsed",
        str(register["gas_used"]),
    )

    block = rpc_call(url, "eth_getBlockByNumber", [hex(register["block_number"]), False])
    check.ok(
        block is not None
        and int_hex(block["timestamp"]) == record["block_timestamp"],
        "登记区块时间戳",
        str(record["block_timestamp"]),
    )

    calldata = bytes.fromhex(register_tx["input"][2:])
    check.ok(
        calldata[:4] == keccak(text="register(bytes32,string)")[:4],
        "登记 calldata selector 是 register(bytes32,string)",
    )
    try:
        calldata_digest, calldata_label = abi_decode(["bytes32", "string"], calldata[4:])
    except Exception as exc:
        check.ok(False, "登记 calldata 可解码", str(exc))
        calldata_digest, calldata_label = b"", ""
    check.ok(calldata_digest.hex() == record["digest"], "登记 calldata 中的摘要")
    check.ok(calldata_label == record["label"], "登记 calldata 中的标签", calldata_label)

    topic = keccak(text="DigestRegistered(bytes32,address,string,uint64)").hex()
    events = [
        log
        for log in register_receipt.get("logs", [])
        if str(log.get("address", "")).lower() == address.lower()
        and log.get("topics")
        and str(log["topics"][0]).lower() == "0x" + topic
    ]
    if check.ok(len(events) == 1, "登记交易恰好发出一个 DigestRegistered 事件", str(len(events))):
        event = events[0]
        check.ok(len(event["topics"]) == 3, "事件有两个 indexed 参数")
        check.ok(
            str(event["topics"][1]).lower() == "0x" + record["digest"].lower(),
            "事件 digest",
        )
        check.ok(
            "0x" + str(event["topics"][2])[-40:].lower() == record["deployer"].lower(),
            "事件 registrant",
        )
        try:
            event_label, event_timestamp = abi_decode(
                ["string", "uint64"], bytes.fromhex(str(event["data"])[2:])
            )
        except Exception as exc:
            check.ok(False, "事件 data 可解码", str(exc))
            event_label, event_timestamp = "", 0
        check.ok(event_label == record["label"], "事件 label", event_label)
        check.ok(
            event_timestamp == record["block_timestamp"],
            "事件 timestamp",
            str(event_timestamp),
        )


def verify_code_and_state(
    check: Checker,
    url: str,
    address: str,
    digest: str,
    record: dict,
    abi: list,
    artifact: dict,
    code_hex: str,
) -> None:
    check.ok(
        code_hex.lower() == str(artifact["deployedBytecode"]).lower(),
        "链上 runtime code 等于编译产物 deployedBytecode",
    )
    runtime = bytes.fromhex(code_hex[2:])
    print(f"  信息    runtime {len(runtime)} bytes，keccak {keccak(runtime).hex()}")
    check.ok(
        artifact.get("contractName") == "DigestRegistry",
        "编译产物合约名",
        str(artifact.get("contractName")),
    )
    check.ok(abi == artifact.get("abi"), "ABI 文件等于编译产物 ABI")
    entries = {(entry.get("type"), entry.get("name")) for entry in abi}
    check.ok(entries == EXPECTED_ABI, "ABI 只有 exists/get/register 与两个自定义错误、一个事件")
    check.ok(
        not any(entry.get("type") == "constructor" for entry in abi),
        "ABI 没有 constructor（无可升级初始化入口）",
    )

    call = {"to": address, "data": selector("exists(bytes32)") + digest}
    output = rpc_call(url, "eth_call", [call, "latest"])
    if check.ok(isinstance(output, str) and len(output) >= 66, "exists(digest) 返回 32 字节"):
        check.ok(int_hex(output) == 1, "exists(digest) 为 true")

    call = {"to": address, "data": selector("get(bytes32)") + digest}
    output = rpc_call(url, "eth_call", [call, "latest"])
    try:
        (entry,) = abi_decode(
            ["(uint64,uint64,address,string)"], bytes.fromhex(output[2:])
        )
        timestamp, block_number, registrant, label = entry
    except Exception as exc:
        check.ok(False, "get(digest) 可解码", str(exc))
        return
    check.ok(
        timestamp == record["block_timestamp"],
        "get(digest).timestamp",
        str(timestamp),
    )
    check.ok(
        block_number == record["register"]["block_number"],
        "get(digest).blockNumber",
        str(block_number),
    )
    check.ok(
        registrant.lower() == record["deployer"].lower(),
        "get(digest).registrant",
        registrant,
    )
    check.ok(label == record["label"], "get(digest).label", label)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rpc",
        action="append",
        default=[],
        metavar="URL",
        help="Sepolia archive RPC; repeat for fallbacks. Defaults to SEPOLIA_RPC_URL and public endpoints.",
    )
    args = parser.parse_args()

    check = Checker()
    print("== 本地承诺 ==")
    manifest_path = PROJECT_ROOT / MANIFEST_PATH
    if not manifest_path.is_file():
        print(f"不一致  缺少 {MANIFEST_PATH.as_posix()}")
        return 1
    digest = sha256_hex(manifest_path.read_bytes())
    manifest, receipt, record = verify_local(check, digest)
    if check.problems:
        print("\n本地承诺不成立，未进行任何链上读取。")
        return 1

    abi = load_json(HERE / "abi" / "DigestRegistry.json")
    artifact_path = HERE / "artifacts" / "contracts" / "DigestRegistry.sol" / "DigestRegistry.json"
    artifact = load_json(artifact_path)

    print("== 链上承诺 ==")
    tx_hashes = [receipt["tx"], record["deploy"]["tx"], record["register"]["tx"]]
    url, transactions, receipts, code_hex = choose_endpoint(
        _endpoint_list(args.rpc), record["address"], tx_hashes, check
    )
    if url is None:
        print(f"\n核对失败：{len(check.problems)} 项不一致")
        return 1

    verify_anchor(check, url, receipt, transactions, receipts, digest)
    verify_deployment(check, url, record, artifact, transactions, receipts)
    verify_code_and_state(
        check,
        url,
        record["address"],
        digest,
        record,
        abi,
        artifact,
        code_hex,
    )

    if check.problems:
        print()
        print(f"核对失败：{len(check.problems)} 项不一致")
        for line in check.problems:
            print(f"  {line}")
        return 1
    print()
    print(f"全部承诺核对通过  manifest {digest}  仅只读 RPC 查询，未发送交易")
    return 0


if __name__ == "__main__":
    sys.exit(main())
