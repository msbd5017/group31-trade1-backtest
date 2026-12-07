import { network } from "hardhat";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEPOLIA_CHAIN_ID = 11155111n;
const TARGET_CHAIN_ID = BigInt(process.env.TARGET_CHAIN_ID ?? SEPOLIA_CHAIN_ID.toString());
const LABEL = "msbd5017.merkle.v1";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const tree = JSON.parse(readFileSync(resolve(repoRoot, "merkle", "tree_v1.json"), "utf8"));
const root = `0x${tree.root}`;
const leafCount = tree.leaf_count;
const receiptPath = resolve(
  repoRoot,
  "onchain",
  "deployments",
  TARGET_CHAIN_ID === SEPOLIA_CHAIN_ID ? "sepolia-merkle.json" : `chain-${TARGET_CHAIN_ID}-merkle.json`,
);

if (existsSync(receiptPath)) {
  throw new Error(`deployment receipt already exists: ${receiptPath}`);
}
if (tree.label !== LABEL) {
  throw new Error(`tree label ${tree.label} does not match ${LABEL}`);
}

const { ethers } = await network.create();
const chain = await ethers.provider.getNetwork();
if (chain.chainId !== TARGET_CHAIN_ID) {
  throw new Error(`expected chain ${TARGET_CHAIN_ID}, got ${chain.chainId}; nothing sent`);
}

const [signer] = await ethers.getSigners();
const balance = await ethers.provider.getBalance(signer.address);
console.log("chain     ", chain.chainId.toString());
console.log("deployer  ", signer.address);
console.log("balance   ", ethers.formatEther(balance), "ETH");
console.log("root      ", root);
console.log("leafCount ", leafCount);

const registry = await ethers.deployContract("MerkleRegistry");
const deployReceipt = await registry.deploymentTransaction()!.wait();
await registry.waitForDeployment();
const address = await registry.getAddress();

console.log("address   ", address);
console.log(
  "deploy    ",
  deployReceipt!.hash,
  "block", deployReceipt!.blockNumber,
  "gas", deployReceipt!.gasUsed.toString(),
);

if (await registry.rootExists(root)) {
  throw new Error("root already registered on the new contract");
}

const registerReceipt = await (await registry.registerRoot(root, leafCount, LABEL)).wait();
console.log(
  "register  ",
  registerReceipt!.hash,
  "block", registerReceipt!.blockNumber,
  "gas", registerReceipt!.gasUsed.toString(),
);

const sample = JSON.parse(
  readFileSync(resolve(repoRoot, "merkle", "proofs", `${tree.leaves[0].run_id}.proof.json`), "utf8"),
);
const ok = await registry.verifyInclusion(
  root,
  `0x${sample.leaf}`,
  sample.proof.map((h: string) => `0x${h}`),
  sample.index,
);
if (!ok) {
  throw new Error("on-chain verifyInclusion failed for the first leaf; receipt not written");
}
console.log("proof     ", "on-chain verifyInclusion passed for leaf 0");

const registerBlock = await ethers.provider.getBlock(registerReceipt!.blockNumber);
const record = {
  schema: "msbd5017.merkle_deployment.v1",
  chain_id: Number(chain.chainId),
  contract: "MerkleRegistry",
  address,
  deployer: signer.address,
  root: tree.root,
  leaf_count: leafCount,
  depth: tree.depth,
  source_manifest_sha256: tree.source_manifest_sha256,
  label: LABEL,
  deploy: {
    tx: deployReceipt!.hash,
    block_number: deployReceipt!.blockNumber,
    gas_used: Number(deployReceipt!.gasUsed),
  },
  register: {
    tx: registerReceipt!.hash,
    block_number: registerReceipt!.blockNumber,
    gas_used: Number(registerReceipt!.gasUsed),
  },
  block_timestamp: registerBlock ? Number(registerBlock.timestamp) : null,
};

mkdirSync(dirname(receiptPath), { recursive: true });
writeFileSync(receiptPath, `${JSON.stringify(record, null, 2)}\n`, { flag: "wx" });
console.log("receipt   ", receiptPath);