import { network } from "hardhat";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEPOLIA_CHAIN_ID = 11155111n;
const TARGET_CHAIN_ID = BigInt(process.env.TARGET_CHAIN_ID ?? SEPOLIA_CHAIN_ID.toString());
const LABEL = "msbd5017.manifest.v1";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const digest = `0x${readFileSync(resolve(repoRoot, "results", "manifest_v1.sha256"), "utf8").trim()}`;
const receiptPath = resolve(
  repoRoot,
  "onchain",
  "deployments",
  TARGET_CHAIN_ID === SEPOLIA_CHAIN_ID ? "sepolia.json" : `chain-${TARGET_CHAIN_ID}.json`,
);

if (existsSync(receiptPath)) {
  throw new Error(`deployment receipt already exists: ${receiptPath}`);
}

const { ethers } = await network.create();
const chain = await ethers.provider.getNetwork();
if (chain.chainId !== TARGET_CHAIN_ID) {
  throw new Error(`expected chain ${TARGET_CHAIN_ID}, got ${chain.chainId}; nothing sent`);
}

const [signer] = await ethers.getSigners();
const balance = await ethers.provider.getBalance(signer.address);
console.log("chain    ", chain.chainId.toString());
console.log("deployer ", signer.address);
console.log("balance  ", ethers.formatEther(balance), "ETH");
console.log("digest   ", digest);

const registry = await ethers.deployContract("DigestRegistry");
const deployReceipt = await registry.deploymentTransaction()!.wait();
await registry.waitForDeployment();
const address = await registry.getAddress();

console.log("address  ", address);
console.log(
  "deploy   ",
  deployReceipt!.hash,
  "block", deployReceipt!.blockNumber,
  "gas", deployReceipt!.gasUsed.toString(),
);

if (await registry.exists(digest)) {
  throw new Error("digest already registered on the new contract");
}

const registerReceipt = await (await registry.register(digest, LABEL)).wait();
console.log(
  "register ",
  registerReceipt!.hash,
  "block", registerReceipt!.blockNumber,
  "gas", registerReceipt!.gasUsed.toString(),
);

const registerBlock = await ethers.provider.getBlock(registerReceipt!.blockNumber);
const record = {
  schema: "msbd5017.registry_deployment.v1",
  chain_id: Number(chain.chainId),
  contract: "DigestRegistry",
  address,
  deployer: signer.address,
  digest: digest.slice(2),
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
console.log("receipt  ", receiptPath);
