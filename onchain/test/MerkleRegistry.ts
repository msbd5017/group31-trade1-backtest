import { expect } from "chai";
import { network } from "hardhat";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { ethers } = await network.create();

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const tree = JSON.parse(readFileSync(resolve(repoRoot, "merkle", "tree_v1.json"), "utf8"));
const proofDir = resolve(repoRoot, "merkle", "proofs");
const proofs = readdirSync(proofDir)
  .filter((name) => name.endsWith(".proof.json"))
  .map((name) => JSON.parse(readFileSync(resolve(proofDir, name), "utf8")));

const ROOT = `0x${tree.root}`;
const ZERO_ROOT = `0x${"00".repeat(32)}`;
const LABEL = tree.label;

function sha256Pair(leftHex: string, rightHex: string): string {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")]))
    .digest("hex");
}

describe("MerkleRegistry", function () {
  it("registers the 64-leaf root and exposes the entry", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    const [signer] = await ethers.getSigners();

    const receipt = await (await registry.registerRoot(ROOT, 64, LABEL)).wait();

    expect(await registry.rootExists(ROOT)).to.equal(true);
    const entry = await registry.getRoot(ROOT);
    expect(entry.registrant).to.equal(signer.address);
    expect(entry.label).to.equal(LABEL);
    expect(entry.leafCount).to.equal(64n);
    expect(entry.timestamp).to.be.greaterThan(0n);
    expect(entry.blockNumber).to.equal(BigInt(receipt!.blockNumber));

    console.log("    merkle root:", tree.root);
    console.log("    register gas:", receipt!.gasUsed.toString());
    expect(receipt!.gasUsed).to.be.lessThan(200000n);
  });

  it("emits RootRegistered with sender, leaf count and label", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    const [signer] = await ethers.getSigners();
    await (await registry.registerRoot(ROOT, 64, LABEL)).wait();

    const events = await registry.queryFilter(registry.filters.RootRegistered());
    expect(events).to.have.lengthOf(1);
    expect(events[0].args.root).to.equal(ROOT);
    expect(events[0].args.registrant).to.equal(signer.address);
    expect(events[0].args.leafCount).to.equal(64n);
    expect(events[0].args.label).to.equal(LABEL);
  });

  it("rejects zero root, duplicate root and non-power-of-two leaf counts", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    await expect(registry.registerRoot(ZERO_ROOT, 64, "zero"))
      .to.be.revertedWithCustomError(registry, "EmptyRoot");
    await expect(registry.registerRoot(ROOT, 0, "zero-count"))
      .to.be.revertedWithCustomError(registry, "InvalidLeafCount").withArgs(0n);
    await expect(registry.registerRoot(ROOT, 63, "not-pow2"))
      .to.be.revertedWithCustomError(registry, "InvalidLeafCount").withArgs(63n);
    await (await registry.registerRoot(ROOT, 64, "first")).wait();
    await expect(registry.registerRoot(ROOT, 64, "second"))
      .to.be.revertedWithCustomError(registry, "AlreadyRegistered").withArgs(ROOT);
  });

  it("rebuilds the Python tree root independently in TypeScript", async function () {
    let level: string[] = tree.leaves.map((leaf: { sha256: string }) => leaf.sha256);
    while (level.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(sha256Pair(level[i], level[i + 1]));
      }
      level = next;
    }
    expect(level[0]).to.equal(tree.root);
  });

  it("verifies all 64 inclusion proofs on-chain", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    await (await registry.registerRoot(ROOT, 64, LABEL)).wait();

    expect(proofs).to.have.lengthOf(64);
    for (const p of proofs) {
      const ok = await registry.verifyInclusion(
        ROOT,
        `0x${p.leaf}`,
        p.proof.map((h: string) => `0x${h}`),
        p.index,
      );
      expect(ok, `proof for ${p.run_id}`).to.equal(true);
    }
  });

  it("rejects a wrong leaf, wrong index or tampered proof element", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    await (await registry.registerRoot(ROOT, 64, LABEL)).wait();
    const p = proofs[0];
    const proofHex = p.proof.map((h: string) => `0x${h}`);

    const wrongLeaf = `0x${"11".repeat(32)}`;
    expect(await registry.verifyInclusion(ROOT, wrongLeaf, proofHex, p.index)).to.equal(false);
    expect(await registry.verifyInclusion(ROOT, `0x${p.leaf}`, proofHex, p.index + 1)).to.equal(false);
    const tampered = [...proofHex];
    tampered[0] = `0x${"22".repeat(32)}`;
    expect(await registry.verifyInclusion(ROOT, `0x${p.leaf}`, tampered, p.index)).to.equal(false);
  });

  it("reverts on unknown root, depth mismatch and out-of-range index", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    await (await registry.registerRoot(ROOT, 64, LABEL)).wait();
    const p = proofs[0];
    const proofHex = p.proof.map((h: string) => `0x${h}`);

    await expect(registry.verifyInclusion(ZERO_ROOT, `0x${p.leaf}`, proofHex, p.index))
      .to.be.revertedWithCustomError(registry, "UnknownRoot").withArgs(ZERO_ROOT);
    await expect(registry.verifyInclusion(ROOT, `0x${p.leaf}`, proofHex.slice(0, 5), p.index))
      .to.be.revertedWithCustomError(registry, "DepthMismatch").withArgs(5n, 64n);
    await expect(registry.verifyInclusion(ROOT, `0x${p.leaf}`, proofHex, 64))
      .to.be.revertedWithCustomError(registry, "IndexOutOfRange").withArgs(64n, 64n);
  });
});