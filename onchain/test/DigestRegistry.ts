import { expect } from "chai";
import { network } from "hardhat";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { ethers } = await network.create();

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const manifestDigest = readFileSync(resolve(repoRoot, "results", "manifest_v1.sha256"), "utf8").trim();
const anchorReceipt = JSON.parse(
  readFileSync(resolve(repoRoot, "results", "anchors", "manifest_v1.anchor.json"), "utf8"),
);

const DIGEST = `0x${manifestDigest}`;
const ZERO_DIGEST = `0x${"00".repeat(32)}`;

describe("DigestRegistry", function () {
  it("registers the committed manifest digest and exposes the entry", async function () {
    const registry = await ethers.deployContract("DigestRegistry");
    const [signer] = await ethers.getSigners();

    const tx = await registry.register(DIGEST, "msbd5017.manifest.v1");
    const receipt = await tx.wait();

    expect(await registry.exists(DIGEST)).to.equal(true);
    const entry = await registry.get(DIGEST);
    expect(entry.registrant).to.equal(signer.address);
    expect(entry.label).to.equal("msbd5017.manifest.v1");
    expect(entry.timestamp).to.be.greaterThan(0n);
    expect(entry.blockNumber).to.equal(BigInt(receipt!.blockNumber));

    console.log("    manifest digest:", manifestDigest);
    console.log("    register gas:", receipt!.gasUsed.toString());
    expect(receipt!.gasUsed).to.be.lessThan(150000n);
  });

  it("registers the same digest already committed by the calldata anchor", function () {
    expect(anchorReceipt.digest).to.equal(manifestDigest);
    expect(anchorReceipt.status).to.equal(1);
  });

  it("emits DigestRegistered with the sender and label", async function () {
    const registry = await ethers.deployContract("DigestRegistry");
    const [signer] = await ethers.getSigners();

    await (await registry.register(DIGEST, "label")).wait();

    const events = await registry.queryFilter(registry.filters.DigestRegistered());
    expect(events).to.have.lengthOf(1);
    expect(events[0].args.digest).to.equal(DIGEST);
    expect(events[0].args.registrant).to.equal(signer.address);
    expect(events[0].args.label).to.equal("label");
  });

  it("rejects a zero digest", async function () {
    const registry = await ethers.deployContract("DigestRegistry");
    await expect(
      registry.register(ZERO_DIGEST, "zero"),
    ).to.be.revertedWithCustomError(registry, "EmptyDigest");
  });

  it("rejects a duplicate registration", async function () {
    const registry = await ethers.deployContract("DigestRegistry");
    await (await registry.register(DIGEST, "first")).wait();
    await expect(
      registry.register(DIGEST, "second"),
    ).to.be.revertedWithCustomError(registry, "AlreadyRegistered").withArgs(DIGEST);
  });

  it("keeps distinct digests independent", async function () {
    const registry = await ethers.deployContract("DigestRegistry");
    const other = `0x${"11".repeat(32)}`;
    await (await registry.register(DIGEST, "a")).wait();
    await (await registry.register(other, "b")).wait();
    expect(await registry.exists(DIGEST)).to.equal(true);
    expect(await registry.exists(other)).to.equal(true);
    expect((await registry.get(DIGEST)).label).to.equal("a");
    expect((await registry.get(other)).label).to.equal("b");
  });
});
