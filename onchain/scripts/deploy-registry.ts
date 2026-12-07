import { network } from "hardhat";

const { ethers } = await network.create();
const [deployer] = await ethers.getSigners();
const chain = await ethers.provider.getNetwork();

console.log("chain    ", chain.chainId.toString());
console.log("deployer ", deployer.address);

const registry = await ethers.deployContract("DigestRegistry");
const deployment = registry.deploymentTransaction();
const receipt = await deployment?.wait();
await registry.waitForDeployment();

console.log("address  ", await registry.getAddress());
console.log("tx       ", receipt?.hash);
console.log("gas used ", receipt?.gasUsed.toString());
