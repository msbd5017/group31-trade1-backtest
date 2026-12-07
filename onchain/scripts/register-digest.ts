import { network } from "hardhat";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DIGEST_PATTERN = /^0x[0-9a-fA-F]{64}$/;

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const manifestDigest = readFileSync(resolve(repoRoot, "results", "manifest_v1.sha256"), "utf8").trim();

const digest = process.env.DIGEST ?? `0x${manifestDigest}`;
const registryAddress = process.env.REGISTRY_ADDRESS ?? "";
const label = process.env.LABEL ?? "msbd5017.manifest.v1";

if (!DIGEST_PATTERN.test(digest)) {
  throw new Error("DIGEST must be 0x followed by 64 hex characters");
}
if (!/^0x[0-9a-fA-F]{40}$/.test(registryAddress)) {
  throw new Error("REGISTRY_ADDRESS must be a 20-byte address");
}

const { ethers } = await network.create();
const [signer] = await ethers.getSigners();
const registry = await ethers.getContractAt("DigestRegistry", registryAddress);

console.log("chain    ", (await ethers.provider.getNetwork()).chainId.toString());
console.log("signer   ", signer.address);
console.log("registry ", registryAddress);
console.log("digest   ", digest);

if (await registry.exists(digest)) {
  const entry = await registry.get(digest);
  console.log("already registered");
  console.log("registrant", entry.registrant);
  console.log("block     ", entry.blockNumber.toString());
  console.log("timestamp ", entry.timestamp.toString());
  console.log("label     ", entry.label);
  process.exit(0);
}

const tx = await registry.register(digest, label);
const receipt = await tx.wait();
console.log("tx       ", receipt?.hash);
console.log("block    ", receipt?.blockNumber);
console.log("gas used ", receipt?.gasUsed.toString());
