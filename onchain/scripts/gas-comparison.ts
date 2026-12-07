import { network } from "hardhat";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CALLDATA_ANCHOR_GAS = 17048n;

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const manifestDigest = readFileSync(resolve(repoRoot, "results", "manifest_v1.sha256"), "utf8").trim();
const DIGEST = `0x${manifestDigest}`;

const { ethers } = await network.create();

const registry = await ethers.deployContract("DigestRegistry");
const deployment = registry.deploymentTransaction();
const deployReceipt = await deployment?.wait();
await registry.waitForDeployment();

const registerTx = await registry.register(DIGEST, "msbd5017.manifest.v1");
const registerReceipt = await registerTx.wait();

const deployGas = deployReceipt!.gasUsed;
const registerGas = registerReceipt!.gasUsed;

console.log("deploy gas          ", deployGas.toString());
console.log("register gas        ", registerGas.toString());
console.log("calldata anchor gas ", CALLDATA_ANCHOR_GAS.toString());
console.log("register / anchor   ", (Number(registerGas) / Number(CALLDATA_ANCHOR_GAS)).toFixed(4));
console.log("deploy + register   ", (deployGas + registerGas).toString());
