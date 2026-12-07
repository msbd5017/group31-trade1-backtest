# -*- coding: utf-8 -*-
"""Per-run Merkle inclusion proofs over the 64 frozen run records.

Tree spec (must match MerkleRegistry.sol):
- leaves: SHA-256 of each canonical record file, in manifest_v1.json order;
- node:   SHA-256(left_bytes || right_bytes), no sorting;
- 64 leaves = perfect binary tree, depth 6;
- proof for leaf i: the 6 sibling hashes from leaf level to root, plus i;
- verify: bit k of i decides whether the current hash is the left input.

This tool only reads results/ and writes merkle/. It never modifies frozen
files and never sends transactions. The v1 manifest commitment is unchanged;
the Merkle root is an additional, finer-grained commitment over the same runs.
"""

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
RESULTS = PROJECT_ROOT / "results"
RECORDS = RESULTS / "records"
MERKLE_DIR = PROJECT_ROOT / "merkle"
TREE_PATH = MERKLE_DIR / "tree_v1.json"
PROOF_DIR = MERKLE_DIR / "proofs"
LABEL = "msbd5017.merkle.v1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def node(left_hex: str, right_hex: str) -> str:
    return sha256_bytes(bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def load_manifest() -> dict:
    raw = (RESULTS / "manifest_v1.json").read_bytes()
    expected = (RESULTS / "manifest_v1.sha256").read_text(encoding="utf-8").strip()
    if sha256_bytes(raw) != expected:
        raise SystemExit("manifest_v1.json 与其 sidecar 摘要不一致。停止。")
    return json.loads(raw.decode("utf-8"))


def collect_leaves(manifest: dict) -> list[dict]:
    leaves = []
    for index, entry in enumerate(manifest["records"]):
        run_id = entry["run_id"]
        record_path = RECORDS / f"{run_id}.json"
        sidecar = (RECORDS / f"{run_id}.sha256").read_text(encoding="utf-8").strip()
        actual = sha256_bytes(record_path.read_bytes())
        if not (entry["sha256"] == sidecar == actual):
            raise SystemExit(f"{run_id}: manifest / sidecar / 实际文件摘要不一致。停止。")
        leaves.append({"index": index, "run_id": run_id, "sha256": actual})
    if len(leaves) != 64 or len(leaves) & (len(leaves) - 1):
        raise SystemExit("叶子数必须是 2 的幂（当前实验为 64）。")
    return leaves


def build_levels(leaves: list[dict]) -> list[list[str]]:
    levels = [[leaf["sha256"] for leaf in leaves]]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([node(prev[i], prev[i + 1]) for i in range(0, len(prev), 2)])
    return levels


def proof_for(levels: list[list[str]], index: int) -> list[str]:
    proof = []
    for level in levels[:-1]:
        sibling = index ^ 1
        proof.append(level[sibling])
        index >>= 1
    return proof


def root_from_proof(leaf_hex: str, index: int, proof: list[str]) -> str:
    current = leaf_hex
    for sibling in proof:
        if index & 1 == 0:
            current = node(current, sibling)
        else:
            current = node(sibling, current)
        index >>= 1
    return current


def load_tree() -> dict:
    if not TREE_PATH.is_file():
        raise SystemExit("merkle/tree_v1.json 不存在。先运行 python merkle.py build。")
    return json.loads(TREE_PATH.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8", newline="\n")


def cmd_build() -> int:
    manifest = load_manifest()
    leaves = collect_leaves(manifest)
    levels = build_levels(leaves)
    tree = {
        "schema": "msbd5017.merkle_tree.v1",
        "label": LABEL,
        "source_manifest_sha256": sha256_bytes((RESULTS / "manifest_v1.json").read_bytes()),
        "hash": "sha256(left || right), leaves in manifest order, no sorting",
        "leaf_count": len(leaves),
        "depth": len(levels) - 1,
        "leaves": leaves,
        "levels": levels,
        "root": levels[-1][0],
        "generator_sha256": sha256_bytes(Path(__file__).read_bytes()),
    }
    write_json(TREE_PATH, tree)
    print(f"叶子      {len(leaves)} 份记录，全部与 manifest / sidecar / 实际字节一致")
    print(f"深度      {tree['depth']}")
    print(f"树根      {tree['root']}")
    print(f"树文件    {TREE_PATH.relative_to(PROJECT_ROOT)}")
    return 0


def cmd_prove(run_id: str) -> int:
    tree = load_tree()
    match = [leaf for leaf in tree["leaves"] if leaf["run_id"] == run_id]
    if not match:
        raise SystemExit(f"树里没有 {run_id}。")
    leaf = match[0]
    proof = proof_for(tree["levels"], leaf["index"])
    payload = {
        "schema": "msbd5017.merkle_proof.v1",
        "run_id": run_id,
        "leaf": leaf["sha256"],
        "index": leaf["index"],
        "proof": proof,
        "root": tree["root"],
    }
    path = PROOF_DIR / f"{run_id}.proof.json"
    write_json(path, payload)
    print(f"证明      {path.relative_to(PROJECT_ROOT)}")
    return 0


def cmd_prove_all() -> int:
    tree = load_tree()
    for leaf in tree["leaves"]:
        payload = {
            "schema": "msbd5017.merkle_proof.v1",
            "run_id": leaf["run_id"],
            "leaf": leaf["sha256"],
            "index": leaf["index"],
            "proof": proof_for(tree["levels"], leaf["index"]),
            "root": tree["root"],
        }
        write_json(PROOF_DIR / f"{leaf['run_id']}.proof.json", payload)
    print(f"证明      {len(tree['leaves'])} 份，写入 {PROOF_DIR.relative_to(PROJECT_ROOT)}/")
    return 0


def verify_one(tree: dict, run_id: str, proof_path: Path | None = None) -> bool:
    match = [leaf for leaf in tree["leaves"] if leaf["run_id"] == run_id]
    if not match:
        raise SystemExit(f"树里没有 {run_id}。")
    leaf = match[0]
    if proof_path is None:
        proof_path = PROOF_DIR / f"{run_id}.proof.json"
    if not proof_path.is_file():
        raise SystemExit(f"缺少证明文件 {proof_path}。先运行 prove 或 prove-all。")
    payload = json.loads(proof_path.read_text(encoding="utf-8"))
    if payload["root"] != tree["root"] or payload["index"] != leaf["index"]:
        return False
    actual = sha256_bytes((RECORDS / f"{run_id}.json").read_bytes())
    if actual != payload["leaf"]:
        return False
    return root_from_proof(actual, payload["index"], payload["proof"]) == tree["root"]


def cmd_verify(run_id: str) -> int:
    tree = load_tree()
    ok = verify_one(tree, run_id)
    print(f"{run_id}: MATCH={ok}  （记录字节 + 证明 → 树根，仅本地校验）")
    return 0 if ok else 1


def cmd_check() -> int:
    manifest = load_manifest()
    leaves = collect_leaves(manifest)
    levels = build_levels(leaves)
    tree = load_tree()
    if tree["root"] != levels[-1][0] or tree["levels"] != levels or tree["leaves"] != leaves:
        raise SystemExit("tree_v1.json 与从 manifest 重建的树不一致。")
    print(f"树重建    一致  root {tree['root']}")
    failures = 0
    for leaf in leaves:
        proof = proof_for(levels, leaf["index"])
        if root_from_proof(leaf["sha256"], leaf["index"], proof) != tree["root"]:
            failures += 1
            print(f"  失败  {leaf['run_id']}")
    print(f"内存证明  {len(leaves) - failures}/{len(leaves)} 通过")
    proof_files = sorted(PROOF_DIR.glob("*.proof.json")) if PROOF_DIR.is_dir() else []
    disk_failures = 0
    for path in proof_files:
        run_id = path.name.removesuffix(".proof.json")
        if not verify_one(tree, run_id, path):
            disk_failures += 1
            print(f"  失败  {path.name}")
    if proof_files:
        print(f"磁盘证明  {len(proof_files) - disk_failures}/{len(proof_files)} 通过")
    return 0 if failures == 0 and disk_failures == 0 else 1


def cmd_demo_tamper() -> int:
    tree = load_tree()
    run_id = tree["leaves"][0]["run_id"]
    original = (RECORDS / f"{run_id}.json").read_bytes()
    payload = json.loads(original.decode("utf-8"))
    perf = payload["metrics"]["full"]
    perf["sharpe"] = round(float(perf["sharpe"]) + 0.01, 10)
    tampered = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"{run_id}.json"
        path.write_bytes(tampered)
        leaf = sha256_bytes(tampered)
        proof_payload = json.loads((PROOF_DIR / f"{run_id}.proof.json").read_text(encoding="utf-8"))
        ok = root_from_proof(leaf, proof_payload["index"], proof_payload["proof"]) == tree["root"]
    print(f"篡改演示：{run_id} 的 full 窗口 Sharpe +0.01（临时副本，正式文件未修改）")
    print(f"  原证明对新字节: MATCH={ok}")
    return 0 if not ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("build", help="从 manifest 建树并写 merkle/tree_v1.json")
    p_prove = sub.add_parser("prove", help="为单个 run 生成证明文件")
    p_prove.add_argument("run_id")
    sub.add_parser("prove-all", help="为全部 64 个 run 生成证明文件")
    p_verify = sub.add_parser("verify", help="用记录字节 + 证明文件重算树根")
    p_verify.add_argument("run_id")
    sub.add_parser("check", help="重建树并核对全部证明")
    sub.add_parser("demo-tamper", help="篡改一份记录的临时副本，演示证明失效")
    args = parser.parse_args()
    if args.command == "build":
        return cmd_build()
    if args.command == "prove":
        return cmd_prove(args.run_id)
    if args.command == "prove-all":
        return cmd_prove_all()
    if args.command == "verify":
        return cmd_verify(args.run_id)
    if args.command == "check":
        return cmd_check()
    return cmd_demo_tamper()


if __name__ == "__main__":
    sys.exit(main())