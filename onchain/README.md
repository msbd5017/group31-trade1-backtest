# On-chain commitment layer

A minimal Solidity registry that stores 32-byte commitments (SHA-256 digests of the
back-test manifest) in contract state instead of leaving them in transaction calldata.

## What it adds

The interim anchor publishes the manifest digest as calldata in a zero-value
transaction (`0x0cbdbe4813ef47cddf95348f9535d431a8874fb768145193edd1a45c56ab6cfd`,
block 12124523). The digest is retrievable from the transaction input, but nothing
on-chain lets a reader ask "is this digest committed?" without replaying history.

`DigestRegistry` turns the commitment into queryable state and an event:

- `register(bytes32 digest, string label)` stores the digest once with the registrant,
  block number and timestamp, and emits `DigestRegistered`.
- `exists(bytes32 digest)` and `get(bytes32 digest)` answer the lookup directly.
- No owner, no fees, no upgrade path. A digest cannot be overwritten or removed, and
  a duplicate registration reverts with `AlreadyRegistered`.

## Layout

```
contracts/DigestRegistry.sol   contract
contracts/MerkleRegistry.sol   per-run Merkle root registry + on-chain inclusion proofs
test/DigestRegistry.ts         Hardhat + mocha tests (local simulated chain only)
test/MerkleRegistry.ts         Merkle tests: rebuild tree in TS, verify all 64 proofs
test/MerkleAppend.ts           multi-root append tests (v1 + semantic v2, 64 proofs each) + preview checks
scripts/deploy-and-register.ts deploy, register the manifest digest, write the receipt
scripts/deploy-registry.ts     deploy only
scripts/register-digest.ts     register in an existing registry
scripts/deploy-merkle-registry.ts  deploy MerkleRegistry + register the tree root
scripts/register-merkle-root.ts    offline semantic package validator + calldata preview (no broadcast)
scripts/gas-comparison.ts      deploy + register gas against the calldata anchor
abi/DigestRegistry.json        ABI used by the Python verifier
abi/MerkleRegistry.json        ABI used by the Merkle verifier
query_registry.py              read-only lookup against Sepolia
verify_commitments.py          strict read-only check of the manifest commitments
verify_merkle.py               strict read-only check of the Merkle commitments
deployments/sepolia.json       DigestRegistry receipt
deployments/sepolia-merkle.json    MerkleRegistry initial v1 receipt
deployments/sepolia-merkle-v2.json MerkleRegistry semantic v2 append receipt
```

## Compile and test locally

Use Node.js 24. From a fresh clone, install the locked Node dependencies, compile, and run the local simulated-chain tests:

```shell
cd onchain
npm ci
npx --no-install hardhat compile
npx --no-install hardhat --network hardhatMainnet test mocha --no-compile
```

`test/DigestRegistry.ts` reads `../results/manifest_v1.sha256` and
`../results/anchors/manifest_v1.anchor.json`, so the digest exercised by the tests is
the same one already committed on Sepolia. `test/MerkleRegistry.ts` rebuilds the tree
independently in TypeScript from `../merkle/tree_v1.json` and checks all 64 inclusion
proofs on the simulated chain. `test/MerkleAppend.ts` appends both the frozen v1 root
and the published semantic v2 root to the same simulated `MerkleRegistry`, confirms v1
preservation, verifies all 64 inclusion proofs for each root, and tests the offline
semantic package validator. The full local suite is 30 tests (6 `DigestRegistry` +
7 `MerkleRegistry` + 17 `MerkleAppend`). The published semantic package under
`audit_ext/evidence/semantic_published_local_2026-12-04/` must remain present.

## Independent deployment demonstration

After compilation, remain in `onchain/` and start one local simulated-chain console session (no Sepolia RPC, private key or funds required; historical receipts are untouched):

```shell
npx --no-install hardhat console --network hardhatMainnet --no-compile --history ""
```

Inside the console, load the published inputs, deploy both contracts, register the manifest digest and Merkle root, and query inclusion:

```javascript
var { ethers } = await network.create();
if ((await ethers.provider.getNetwork()).chainId !== 31337n) throw Error("Unexpected chain");
var fs = await import("node:fs");
var digest = "0x" + fs.readFileSync("../results/manifest_v1.sha256", "utf8").trim();
var tree = JSON.parse(fs.readFileSync("../merkle/tree_v1.json", "utf8"));
var root = "0x" + tree.root;

var d = await ethers.deployContract("DigestRegistry");
await d.waitForDeployment();
await (await d.register(digest, "msbd5017.manifest.v1")).wait();

var m = await ethers.deployContract("MerkleRegistry");
await m.waitForDeployment();
await (await m.registerRoot(root, tree.leaf_count, tree.label)).wait();

await d.exists(digest);
await m.rootExists(root);
var proof = JSON.parse(fs.readFileSync("../merkle/proofs/" + tree.leaves[0].run_id + ".proof.json", "utf8"));
await m.verifyInclusion(root, "0x" + proof.leaf, proof.proof.map(h => "0x" + h), proof.index);
```

All three boolean checks return `true`; exit with `.exit` to discard temporary simulated-chain state. For an optional live Sepolia deployment (unnecessary for grading the existing verified contracts), set `SEPOLIA_RPC_URL` and a dedicated testnet `SEPOLIA_PRIVATE_KEY` in the runtime environment, launch `npx --no-install hardhat console --network sepolia --no-compile --history ""`, check `chainId === 11155111n`, and run the deployment/registration calls without overwriting `deployments/sepolia*.json`.

## Merkle layer (per-run proofs)

The manifest digest commits the whole collection at once. `MerkleRegistry` adds
per-run granularity without touching any frozen artifact:

- `merkle.py` (repo root) builds a SHA-256 Merkle tree over the 64 record files in
  manifest order. Leaves are the record-file digests; nodes are
  `sha256(left || right)` with no pair sorting. 64 leaves give a perfect tree of
  depth 6. Outputs: `merkle/tree_v1.json` and `merkle/proofs/<run_id>.proof.json`
  (6 sibling hashes + leaf index each).
- `MerkleRegistry.registerRoot(bytes32 root, uint256 leafCount, string label)` stores
  the root once (leaf count must be a power of two); `rootExists` / `getRoot` query it.
- `verifyInclusion(root, leaf, proof, index)` is a read-only `view` function: it checks that the root is registered, recomputes the root
  from the leaf and the proof using the SHA-256 precompile and returns whether it
  matches the registered root. A reviewer can prove any single run belongs to the
  committed collection with 6 hashes, without downloading the other 63 records.

Tree root: `10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5`,
label `msbd5017.merkle.v1`, source manifest `8531dd81...5692`.

```shell
python merkle.py build        # rebuild only merkle/tree_v1.json from the frozen records
python merkle.py prove-all    # write all 64 inclusion proofs
python merkle.py check        # rebuild the tree and check every disk proof
python merkle.py verify equal_weight_monthly__lag1__cost5p0000  # check one proof
python merkle.py demo-tamper  # show a modified record failing its proof
python onchain/verify_merkle.py   # strict read-only check against Sepolia
```

### MerkleRegistry deployment (signed via MetaMask)

- contract `0x2ccc1d9914b14299ec6b5916e6951056fd47c20a`
- deploy tx `0x0755730e1ac8cba5130d17e825d367ca5727ba1a0e19946678c7b72197211f6d`, block 12155290, gas 7,432,121
- register tx `0x8d9c5c5621b2e06709dcbea8b0eaf6096e3d916e809d683b981a88dd9c350b05`, block 12155292, gas 462,964
- receipt `onchain/deployments/sepolia-merkle.json`

`verify_merkle.py` rebuilds the tree locally, checks all 64 disk proofs and the
source-manifest binding, then reads Sepolia only: deployment calldata and receipt,
registration calldata and receipt, `RootRegistered` event, runtime bytecode vs the
compiled artifact, `rootExists` / `getRoot`, and 64 `eth_call` invocations of
`verifyInclusion`. Any mismatch exits non-zero; nothing is broadcast.

By default the expected root, address and transaction hashes come from the local tree
and deployment receipt. For an independently pinned check, supply values saved outside
the working tree (the values below are the published v1 commitment):

```shell
python onchain/verify_merkle.py \
  --expected-root 0x10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5 \
  --registry-address 0x2ccc1d9914b14299ec6b5916e6951056fd47c20a \
  --deploy-tx 0x0755730e1ac8cba5130d17e825d367ca5727ba1a0e19946678c7b72197211f6d \
  --register-tx 0x8d9c5c5621b2e06709dcbea8b0eaf6096e3d916e809d683b981a88dd9c350b05
```

The verifier compares those external values with the local metadata before making any
chain reads, then uses them for the RPC checks. This prevents a replaced local receipt
from silently becoming the trust root.

Registering the root costs 462,964 gas vs 352,022 for the single-digest register
(1.32x) and buys 64 individually provable runs. `verifyInclusion` itself is a free
`eth_call`; no transaction is needed to check a proof.

### Semantic v2 root registration

The published semantic v2 package (policy `955a27c5…c31a`) has root
`f6cfe013cc1bd19981cc3f4c90e28c95431a7f390013c1d2ec80bbe59161240f`, label
`msbd5017.merkle.v2`, 64 leaves. It was appended to the existing registry; v1 is
untouched (append-only contract, no redeploy).

- register tx `0xa5cb35da81d0186fa720c00780d9dbb02037c98b3d87e96ad06e9b7561031c3b`, block 12268537, gasUsed 685,360
- paid fee 304,915,293,280 wei (below the authorized maximum 540,998,499,184 wei)
- receipt `onchain/deployments/sepolia-merkle-v2.json`
- offline semantic package & 64-proof check: `python -B -m audit_ext.semantic check --root audit_ext/evidence/semantic_published_local_2026-12-04`
- read-only on-chain queries: `rootExists`, `getRoot` and `verifyInclusion` on `MerkleRegistry` (`0x2ccc1d9914b14299ec6b5916e6951056fd47c20a`) via `abi/MerkleRegistry.json` and the 64 proofs under `audit_ext/evidence/semantic_published_local_2026-12-04/proofs/` (64/64 `eth_call` proofs valid; v1 root preserved)

Execution note: the wallet sent this as an EIP-7702 type-4 smart-account batch. The
outer transaction targets `0xdb9b1e94…7db3`; the authorized `registerRoot` call is
nested and byte-identical. Gas limit / gasUsed (805,668 / 685,360) exceed the plain
authorization cap (561,352) because of that wrapper, and the account now carries
delegation code. The registration result and fee cap are correct, but the transaction
was not executed with the exact authorized parameters. Do not compare its gas with the
plain v1 registration gas.

## Measured gas

Sepolia (transactions listed below):

| Operation | Gas |
| --- | --- |
| Deploy `DigestRegistry` | 4,845,716 |
| `register` (one digest) | 352,022 |
| Calldata anchor | 17,048 |

Registering costs 20.6x the calldata anchor, and deployment is a one-time 4.8M gas
transaction. The local simulated chain reports 700,552 and 93,962 for the same
bytecode; Sepolia's current fork prices state creation far above that schedule, so the
on-chain values are the ones that were actually paid.

## Sepolia deployment

Deployed and registered on Sepolia:

- contract `0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E`
- deploy tx `0xac8adf3df1d09730cccf024bc767548827108a84037185c78838ef3260cad33b`, block 12125187
- register tx `0x171978015c652e279de779381706bb703f8f52d7841f479f4d6e44998e9e1477`, block 12125188
- receipt `onchain/deployments/sepolia.json`

The registered digest `8531dd81...5692` is the same manifest digest committed by the
calldata anchor in `results/anchors/manifest_v1.anchor.json`. Redeploying spends two
new transactions and must be authorized explicitly:

```shell
# both variables are read at run time; nothing is written to the repository
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
read -s -p "SEPOLIA_PRIVATE_KEY: " SEPOLIA_PRIVATE_KEY && echo && export SEPOLIA_PRIVATE_KEY

npx hardhat run scripts/deploy-and-register.ts --network sepolia
```

The script refuses to run if the chain is not Sepolia or if
`onchain/deployments/sepolia.json` already exists, then deploys, registers the manifest
digest from `results/manifest_v1.sha256`, and writes the receipt with both transactions,
block numbers and gas.

`deploy-registry.ts` and `register-digest.ts` remain available for deploying and
registering as separate steps.

Verify the result without sending anything:

```shell
python query_registry.py                 # address is read from deployments/sepolia.json
python query_registry.py --address 0x... # explicit address
```

Keys are read from the Hardhat keystore or the environment at run time and are never
stored in this repository. `query_registry.py` only performs `eth_call` reads and
needs `SEPOLIA_RPC_URL` (defaults to a public Sepolia endpoint).
