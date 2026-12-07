import { expect } from "chai";
import { Interface, ZeroHash, getAddress } from "ethers";
import { network } from "hardhat";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CHAIN_ID,
  LABEL,
  REGISTRY_ABI,
  TREE_SCHEMA,
  SEMANTIC_POLICY_SHA256,
  SEMANTIC_SCHEMA,
  loadSemanticPackage,
  parseLocalJson,
  prepareSemanticPreview,
  prepareTreePreview,
  runPreview,
  validateCanonicalCommitment,
  validateProofSet,
  validateTree,
} from "../scripts/register-merkle-root.ts";
import type { InclusionProof, Leaf, SemanticPackageInputs } from "../scripts/register-merkle-root.ts";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const ACTUAL_TREE_PATH = resolve(repoRoot, "audit_ext", "evidence", "semantic_published_local_2026-12-04", "tree_v2.json");
const v1 = JSON.parse(readFileSync(resolve(repoRoot, "merkle", "tree_v1.json"), "utf8"));
const v1Proofs: InclusionProof[] = v1.leaves.map((leaf: Leaf) => JSON.parse(
  readFileSync(resolve(repoRoot, "merkle", "proofs", `${leaf.run_id}.proof.json`), "utf8"),
));
// This receipt is used solely to pin the preview's chain, contract type and address.
// The local deployment below is separate and never uses this address.
const frozenReceipt = JSON.parse(readFileSync(resolve(repoRoot, "onchain", "deployments", "sepolia-merkle.json"), "utf8"));
const SYNTHETIC_LABEL = "msbd5017.merkle.v2.synthetic-test-only";

// Independent fixture hashing: deliberately not imported from the preview code.
function hash(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function fixtureLevels(hashes: string[]): string[][] {
  const levels = [hashes.slice()];
  while (levels[levels.length - 1].length > 1) {
    const level = levels[levels.length - 1];
    const next: string[] = [];
    for (let index = 0; index < level.length; index += 2) {
      next.push(hash(Buffer.concat([Buffer.from(level[index], "hex"), Buffer.from(level[index + 1], "hex")])));
    }
    levels.push(next);
  }
  return levels;
}

function fixtureProofs(leaves: Leaf[], levels: string[][]): InclusionProof[] {
  return leaves.map((leaf) => ({
    index: leaf.index,
    run_id: leaf.run_id,
    leaf: leaf.sha256,
    root: levels[levels.length - 1][0],
    proof: levels.slice(0, -1).map((level, depth) => level[Math.floor(leaf.index / (2 ** depth)) ^ 1]),
  }));
}

function syntheticFixture() {
  // These are NOT semantic evidence, policy declarations, or real normalized CSVs.
  const records = Array.from({ length: 64 }, (_, index) => {
    const csv = Buffer.from(`synthetic_index,synthetic_value\n${index},${index}.000000\n`);
    const bytes = Buffer.from(JSON.stringify({
      fixture: "synthetic-test-only",
      normalized_csv_sha256: hash(csv),
      run_id: `synthetic_${index.toString().padStart(2, "0")}`,
    }));
    return { csv, bytes };
  });
  const leaves = records.map(({ bytes }, index) => ({
    index, run_id: `synthetic_${index.toString().padStart(2, "0")}`, sha256: hash(bytes),
  }));
  const levels = fixtureLevels(leaves.map((leaf) => leaf.sha256));
  return {
    records,
    proofs: fixtureProofs(leaves, levels),
    tree: {
      schema: TREE_SCHEMA,
      label: LABEL, // Validator protocol label; on-chain fixture label is explicitly synthetic.
      fixture: "synthetic-test-only; not registration evidence",
      leaf_count: 64,
      depth: 6,
      leaves,
      levels,
      root: levels[6][0],
    },
  };
}

// Independent Python-compatible ASCII-key canonical fixture encoder.
function fixtureCanonical(value: unknown): Buffer {
  function encode(item: unknown): string {
    if (Array.isArray(item)) return `[${item.map(encode).join(",")}]`;
    if (item !== null && typeof item === "object") {
      const data = item as Record<string, unknown>;
      return `{${Object.keys(data).sort().map((key) => `${encode(key)}:${encode(data[key])}`).join(",")}}`;
    }
    return JSON.stringify(item).replace(/[\u007f-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
  }
  return Buffer.from(encode(value));
}

const repoPolicy = JSON.parse(readFileSync(resolve(repoRoot, "audit_ext", "semantic_policy.json"), "utf8"));
const policyBytes = fixtureCanonical(repoPolicy);
const fixtureCodeFiles = [
  "anchor_sepolia.py", "download_data.py", "engine/__init__.py", "engine/backtest.py",
  "experiment_config.json", "prices.py", "records.py", "requirements.txt", "run_experiments.py",
  "strategies/__init__.py", "strategies/common.py", "strategies/equal_weight.py",
  "strategies/inverse_volatility.py", "strategies/time_series_momentum.py", "test_audit.py", "verify_run.py",
];

// Synthetic producer-LAYOUT fixture, not real backtest output or numeric replay.
// Mutations are re-committed through records/tree/manifest/proofs, so invalid CSV
// grammar and context cannot be rejected merely because their old hashes differ.
function semanticFixture(mutate?: (record: any, csv: Record<string, Buffer>, index: number) => void) {
  const files: Record<string, Uint8Array> = { "semantic_policy.json": Buffer.from(policyBytes) };
  const leaves: Leaf[] = [];
  for (let index = 0; index < 64; index++) {
    const runId = `producer_like_${index.toString().padStart(2, "0")}`;
    const csv: Record<string, Buffer> = {};
    const artifacts = ["daily", "logs"].map((kind) => {
      const columns = ["Date", "net_return", "nav", "drawdown", "turnover", kind === "logs" ? "scheduled_rebalance" : "rebalance", "risk_event", "cash", "weight_SPY", ...(kind === "logs" ? ["scheduled_target_SPY"] : [])];
      const path = `sequences/${kind}/${runId}.csv`;
      csv[path] = Buffer.from(`${columns.join(",")}\n2026-12-01,0.000000,1.000000,0.000000,1.000000,1,,0.000000,1.000000${kind === "logs" ? ",1.000000" : ""}\n2026-12-02,0.010000,1.010000,0.000000,0.000000,0,,0.000000,1.000000${kind === "logs" ? ",1.000000" : ""}\n`);
      return { path, scope: kind === "logs" ? "full_price_panel" : "primary_window", rows: 2, columns, start: "2026-12-01", end: "2026-12-02", normalization_policy: "msbd5017.semantic_csv.v2", sequence_sha256: hash(csv[path]) };
    });
    const metric = Object.fromEntries(repoPolicy.metrics.float_fields.map((key: string) => [key, "0.000000"]));
    const record = {
      schema: SEMANTIC_SCHEMA, policy_sha256: hash(policyBytes), run_id: runId,
      strategy: "synthetic-producer-layout-only", params: { period: 2, nested: [true, null, "é", "0.000000"] },
      cost_bps: "0.0000", execution_lag: 1, stop_loss: null, trading_days: 252,
      execution: { signal: "fixture", trade: "fixture", new_position_return_start: "fixture", cash_daily_return: "0.000000", stop_loss: "disabled" },
      panel: { columns: ["SPY"], rows: 2, start: "2026-12-01", end: "2026-12-02" },
      evaluation: { primary_window: "fixture", windows: { fixture: { start: "2026-12-01", end: "2026-12-02", first_session: "2026-12-01", last_session: "2026-12-02", role: "fixture" } } },
      data: { files: ["SPY.csv"], tickers: ["SPY"], sha256: hash("fixture-data"), hash_input: "raw file bytes, labeled by filename, in ticker order" },
      code: { files: fixtureCodeFiles, sha256: hash("fixture-code"), hash_input: "raw file bytes, labeled by relative path with forward slashes" },
      metrics: { fixture: { ...metric, n_days: 2, n_rebalances: 1, n_stop_losses: 0, n_reentries: 0, max_drawdown_date: "2026-12-01" } },
      artifacts,
    };
    mutate?.(record, csv, index);
    artifacts.forEach((artifact) => { if (csv[artifact.path]) artifact.sequence_sha256 = hash(csv[artifact.path]); });
    Object.assign(files, csv);
    const bytes = fixtureCanonical(record);
    const sha256 = hash(bytes);
    leaves.push({ index, run_id: runId, sha256 });
    files[`records/${runId}.json`] = bytes;
    files[`records/${runId}.sha256`] = Buffer.from(`${sha256}\n`);
  }
  const levels = fixtureLevels(leaves.map((leaf) => leaf.sha256));
  const tree = { schema: TREE_SCHEMA, label: LABEL, hash: "sha256(left || right), leaves in manifest order, no sorting", leaf_count: 64, depth: 6, leaves, levels, root: levels[6][0] };
  const proofs = fixtureProofs(leaves, levels);
  proofs.forEach((proof) => { files[`proofs/${proof.run_id}.proof.json`] = fixtureCanonical({ schema: "msbd5017.merkle_proof.v2", ...proof }); });
  files["tree_v2.json"] = fixtureCanonical(tree);
  files["semantic_manifest.json"] = fixtureCanonical({ schema: "msbd5017.semantic_manifest.v2", record_schema: SEMANTIC_SCHEMA, label: LABEL, policy_sha256: hash(policyBytes), n_records: 64, records: leaves, root: tree.root });
  files["provenance_manifest.json"] = fixtureCanonical({ schema: "msbd5017.semantic_provenance.v2", cross_machine: "not_verified", broadcast: "none", fixture: "synthetic-producer-layout-only" });
  files["provenance_manifest.sha256"] = Buffer.from(`${hash(files["provenance_manifest.json"])}\n`);
  const inputs: SemanticPackageInputs = { files, directories: ["records", "proofs", "sequences", "sequences/daily", "sequences/logs"] };
  return { inputs, tree, proofs, root: `0x${tree.root}` };
}

const semantic = semanticFixture();
const synthetic = syntheticFixture();
const V1_ROOT = `0x${v1.root}`;
const V2_ROOT = `0x${synthetic.tree.root}`;

function semanticPreview(inputs: SemanticPackageInputs = semantic.inputs, root = semantic.root) {
  return prepareSemanticPreview(inputs, frozenReceipt.address, root, frozenReceipt);
}

function preview(tree: unknown = synthetic.tree, expectedRoot = V2_ROOT, address = frozenReceipt.address, receipt: unknown = frozenReceipt) {
  return prepareTreePreview(tree, address, expectedRoot, receipt);
}

// The only network connection in this new test is explicitly local EDR.
const connection = await network.create("hardhatMainnet");
const { ethers } = connection;

describe("Merkle append: local EDR only", function () {
  after(async function () { await connection.close(); });

  it("independently recomputes the actual v1 and synthetic 64-leaf v2 roots/proofs", function () {
    expect(v1.schema).to.equal("msbd5017.merkle_tree.v1");
    expect(v1.label).to.equal("msbd5017.merkle.v1");
    expect(v1.leaf_count).to.equal(64);
    expect(v1.depth).to.equal(6);
    const levels = fixtureLevels(v1.leaves.map((leaf: Leaf) => leaf.sha256));
    expect(levels).to.deep.equal(v1.levels);
    expect(levels[6][0]).to.equal(v1.root);
    expect(v1Proofs).to.have.lengthOf(64);
    expect(v1Proofs.map(({ index, run_id, leaf, root, proof }) => ({ index, run_id, leaf, root, proof })))
      .to.deep.equal(fixtureProofs(v1.leaves, levels));
    expect(V2_ROOT).not.to.equal(V1_ROOT);
    const validated = validateTree(synthetic.tree);
    expect(validated.proofs).to.deep.equal(synthetic.proofs);
    validateProofSet(validated, synthetic.proofs);
    for (const [index, record] of synthetic.records.entries()) {
      const payload = validateCanonicalCommitment(record.bytes, synthetic.tree.leaves[index].sha256) as Record<string, unknown>;
      expect(payload.normalized_csv_sha256).to.equal(hash(record.csv));
    }
  });

  it("appends v1 then synthetic v2 to the SAME registry, preserves v1 and verifies both complete proof sets", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    const [first, second] = await ethers.getSigners();
    await (await registry.connect(first).registerRoot(V1_ROOT, 64, v1.label)).wait();
    const before = await registry.getRoot(V1_ROOT);
    const append = await registry.connect(second).registerRoot(V2_ROOT, 64, SYNTHETIC_LABEL);
    await expect(append).to.emit(registry, "RootRegistered").withArgs(V2_ROOT, second.address, 64n, SYNTHETIC_LABEL, (value: bigint) => value > 0n);
    await append.wait();
    expect(await registry.getRoot(V1_ROOT)).to.deep.equal(before);
    expect(before.registrant).to.equal(first.address);
    expect(before.label).to.equal(v1.label);
    const added = await registry.getRoot(V2_ROOT);
    expect(added.registrant).to.equal(second.address);
    expect(added.label).to.equal(SYNTHETIC_LABEL);
    expect(added.leafCount).to.equal(64n);
    for (const [root, proofs] of [[V1_ROOT, v1Proofs], [V2_ROOT, synthetic.proofs]] as const) {
      expect(await registry.rootExists(root)).to.equal(true);
      for (const p of proofs) {
        expect(await registry.verifyInclusion(root, `0x${p.leaf}`, p.proof.map((h) => `0x${h}`), p.index), `proof ${p.run_id}`).to.equal(true);
      }
      await expect(registry.registerRoot(root, 64, "attempted replacement"))
        .to.be.revertedWithCustomError(registry, "AlreadyRegistered").withArgs(root);
    }
    expect(await registry.getRoot(V1_ROOT)).to.deep.equal(before);
    expect(await registry.getRoot(V2_ROOT)).to.deep.equal(added);
    expect(await registry.queryFilter(registry.filters.RootRegistered())).to.have.lengthOf(2);
    const p = synthetic.proofs[0];
    expect(await registry.verifyInclusion(V1_ROOT, `0x${p.leaf}`, p.proof.map((h) => `0x${h}`), p.index)).to.equal(false);
  });

  it("REQUIRED: appends actual v1 and ACTUAL published semantic v2 to the SAME local registry and verifies 64 external proofs each", async function () {
    this.timeout(180000); // Real CSV validation + safe Windows ancestry checks, twice.
    let inputs: SemanticPackageInputs;
    try {
      inputs = loadSemanticPackage(ACTUAL_TREE_PATH);
    } catch (error) {
      throw new Error(`Required actual-package test cannot proceed: ${ACTUAL_TREE_PATH}. Main must create this package and run this test when available; it is NOT skipped. Cause: ${error instanceof Error ? error.message : String(error)}`);
    }
    const actual = validateTree(parseLocalJson(inputs.files["tree_v2.json"]));
    const root = `0x${actual.root}`;
    const plan = semanticPreview(inputs, root);
    expect(plan.package_validated).to.equal(true);
    expect(plan.transaction_authorized).to.equal(false);
    expect(plan.registration_ready).to.equal(false);
    expect(root).not.to.equal(V1_ROOT);
    expect(root).not.to.equal(V2_ROOT);
    expect(root).not.to.equal(semantic.root);
    const proofs = actual.leaves.map((leaf) => parseLocalJson(inputs.files[`proofs/${leaf.run_id}.proof.json`]) as InclusionProof);
    validateProofSet(actual, proofs);
    expect(proofs).to.have.lengthOf(64);
    for (const leaf of v1.leaves as Leaf[]) {
      expect(hash(readFileSync(resolve(repoRoot, "results", "records", `${leaf.run_id}.json`)))).to.equal(leaf.sha256);
    }
    const registry = await ethers.deployContract("MerkleRegistry");
    const [first, second] = await ethers.getSigners();
    await (await registry.connect(first).registerRoot(V1_ROOT, 64, v1.label)).wait();
    const before = await registry.getRoot(V1_ROOT);
    const tx = await registry.connect(second).registerRoot(root, 64, LABEL);
    await expect(tx).to.emit(registry, "RootRegistered").withArgs(root, second.address, 64n, LABEL, (timestamp: bigint) => timestamp > 0n);
    await tx.wait();
    expect(await registry.getRoot(V1_ROOT)).to.deep.equal(before);
    const added = await registry.getRoot(root);
    expect(added.label).to.equal(LABEL);
    expect(added.leafCount).to.equal(64n);
    expect(added.registrant).to.equal(second.address);
    for (const [registeredRoot, external] of [[V1_ROOT, v1Proofs], [root, proofs]] as const) {
      expect(external).to.have.lengthOf(64);
      expect(await registry.rootExists(registeredRoot)).to.equal(true);
      for (const proof of external) {
        expect(await registry.verifyInclusion(registeredRoot, `0x${proof.leaf}`, proof.proof.map((sibling) => `0x${sibling}`), proof.index), `actual external proof ${proof.run_id}`).to.equal(true);
      }
      await expect(registry.registerRoot(registeredRoot, 64, "replacement"))
        .to.be.revertedWithCustomError(registry, "AlreadyRegistered").withArgs(registeredRoot);
    }
    expect(await registry.getRoot(V1_ROOT)).to.deep.equal(before);
    expect(await registry.getRoot(root)).to.deep.equal(added);
    expect(await registry.queryFilter(registry.filters.RootRegistered())).to.have.lengthOf(2);
    expect(runPreview({ MERKLE_TREE: ACTUAL_TREE_PATH, MERKLE_CONTRACT: frozenReceipt.address, EXPECTED_ROOT: root }).root).to.equal(root);
  });

  it("rejects zero roots and invalid counts on the local contract", async function () {
    const registry = await ethers.deployContract("MerkleRegistry");
    await expect(registry.registerRoot(ZeroHash, 64, SYNTHETIC_LABEL)).to.be.revertedWithCustomError(registry, "EmptyRoot");
    for (const count of [0, 3, 63, 65]) {
      await expect(registry.registerRoot(V2_ROOT, count, SYNTHETIC_LABEL))
        .to.be.revertedWithCustomError(registry, "InvalidLeafCount").withArgs(BigInt(count));
    }
    expect(await registry.rootExists(V2_ROOT)).to.equal(false);
  });
});

describe("Full offline semantic producer-package preview", function () {
  it("pins the CURRENT canonical repo policy, validates 325 files/5 directories, and never authorizes registration", function () {
    expect(hash(policyBytes)).to.equal(SEMANTIC_POLICY_SHA256);
    expect(hash(readFileSync(resolve(repoRoot, "audit_ext", "semantic_policy.json")))).not.to.equal(SEMANTIC_POLICY_SHA256);
    const plan = semanticPreview();
    expect(plan.mode).to.equal("offline-semantic-package-preview");
    expect(plan.package_validated).to.equal(true);
    expect(plan.transaction_authorized).to.equal(false);
    expect(plan.registration_ready).to.equal(false);
    expect(plan.validation.external_proof_files).to.equal(64);
    expect(plan.validation.inventory_files).to.equal(Object.keys(semantic.inputs.files).length).and.equal(325);
    expect(plan.validation.inventory_directories).to.equal(5);
    expect(plan.validation.numeric_replay).to.include("not_checked");
    expect(plan.validation.shared_input_fingerprints).to.include("not_checked");
    expect(plan.validation.onchain_state).to.include("not_checked");
    expect(plan.validation.cross_machine).to.equal("not_verified");
    const decoded = new Interface(REGISTRY_ABI).decodeFunctionData("registerRoot", plan.calldata);
    expect([...decoded]).to.deep.equal([semantic.root, 64n, LABEL]);
  });

  it("rejects altered/noncanonical policies, records, CSVs, missing proofs, both sidecars and canonical manifests", function () {
    const first = semantic.tree.leaves[0].run_id;
    const mutations: ((files: Record<string, Uint8Array>) => void)[] = [
      (files) => { files["semantic_policy.json"] = readFileSync(resolve(repoRoot, "audit_ext", "semantic_policy.json")); },
      (files) => { files["semantic_policy.json"] = fixtureCanonical({ ...repoPolicy, broadcast: "changed" }); },
      (files) => { files[`records/${first}.json`] = Buffer.concat([Buffer.from(files[`records/${first}.json`]), Buffer.from("\n")]); },
      (files) => { const r = JSON.parse(Buffer.from(files[`records/${first}.json`]).toString()); r.strategy = "altered"; files[`records/${first}.json`] = fixtureCanonical(r); },
      (files) => { files[`sequences/daily/${first}.csv`] = Buffer.from(Buffer.from(files[`sequences/daily/${first}.csv`]).toString().replace("0.010000", "0.020000")); },
      (files) => { delete files[`proofs/${first}.proof.json`]; },
      (files) => { const p = JSON.parse(Buffer.from(files[`proofs/${first}.proof.json`]).toString()); p.proof[0] = "1".repeat(64); files[`proofs/${first}.proof.json`] = fixtureCanonical(p); },
      (files) => { files[`records/${first}.sha256`] = Buffer.from(`${"1".repeat(64)}\n`); },
      (files) => { files[`records/${first}.sha256`] = Buffer.from(semantic.tree.leaves[0].sha256); },
      (files) => { delete files[`records/${first}.sha256`]; },
      (files) => { files["provenance_manifest.sha256"] = Buffer.from(`${"2".repeat(64)}\n`); },
      (files) => { delete files["provenance_manifest.sha256"]; },
      (files) => { const p = { schema: "msbd5017.semantic_provenance.v2", cross_machine: "verified", broadcast: "none" }; files["provenance_manifest.json"] = fixtureCanonical(p); files["provenance_manifest.sha256"] = Buffer.from(`${hash(files["provenance_manifest.json"])}\n`); },
      (files) => { const m = JSON.parse(Buffer.from(files["semantic_manifest.json"]).toString()); m.records.reverse(); files["semantic_manifest.json"] = fixtureCanonical(m); },
      (files) => { const m = JSON.parse(Buffer.from(files["semantic_manifest.json"]).toString()); m.policy_sha256 = "3".repeat(64); files["semantic_manifest.json"] = fixtureCanonical(m); },
      (files) => { const m = JSON.parse(Buffer.from(files["semantic_manifest.json"]).toString()); m.n_records = 63; files["semantic_manifest.json"] = fixtureCanonical(m); },
      (files) => { const m = JSON.parse(Buffer.from(files["semantic_manifest.json"]).toString()); m.extra = true; files["semantic_manifest.json"] = fixtureCanonical(m); },
      (files) => { files["tree_v2.json"] = fixtureCanonical({ ...semantic.tree, hash: "sorted pairs" }); },
    ];
    for (const [index, mutate] of mutations.entries()) {
      const inputs = structuredClone(semantic.inputs);
      mutate(inputs.files as Record<string, Uint8Array>);
      expect(() => semanticPreview(inputs), `mutation ${index}`).to.throw();
    }
  });

  it("rejects re-committed CSV grammar/header/row/date/float/flag/event corruption, not just claimed SHA mismatches", function () {
    const changes = [
      (text: string) => text.replace(/\n/g, "\r\n"),
      (text: string) => text.slice(0, -1),
      (text: string) => text.replace("Date", '"Date"'),
      (text: string) => text.replace("net_return,nav", "nav,net_return"),
      (text: string) => text + "\n",
      (text: string) => text.replace("2026-12-02", "2026-12-01"),
      (text: string) => text.replace("2026-12-02", "2026-02-30"),
      (text: string) => text.replace("2026-12-02", "2026-12-03"),
      (text: string) => text.replace("0.010000", "-0.000000"),
      (text: string) => text.replace("0.010000", "NaN"),
      (text: string) => text.replace("0.010000", "Infinity"),
      (text: string) => text.replace("0.010000", "1e-2"),
      (text: string) => text.replace("0.010000", "0.01000"),
      (text: string) => text.replace("0.010000", `${"9".repeat(310)}.000000`),
      (text: string) => text.replace(",1,,", ",2,,"),
      (text: string) => text.replace(",1,,", ",1,unknown,"),
      (text: string) => text.replace(",1,,", ",01,,"),
      (text: string) => text.replace("0.010000,1.010000", "0.010000"),
    ];
    for (const [index, change] of changes.entries()) {
      const fixture = semanticFixture((record, csv, runIndex) => {
        if (runIndex === 0) {
          const path = record.artifacts[0].path;
          csv[path] = Buffer.from(change(csv[path].toString()));
        }
      });
      expect(() => semanticPreview(fixture.inputs, fixture.root), `recommitted CSV mutation ${index}`).to.throw();
    }
    const invalidUtf8 = semanticFixture((record, csv, index) => {
      if (index === 0) csv[record.artifacts[1].path] = Buffer.from([0xc3, 0x28, 10]);
    });
    expect(() => semanticPreview(invalidUtf8.inputs, invalidUtf8.root)).to.throw();
  });

  it("enforces re-committed schema/policy/identity, exact context/metrics and daily/log metadata linkage", function () {
    const changes = [
      (r: any) => { r.schema = "msbd5017.semantic_run.v1"; },
      (r: any) => { r.policy_sha256 = "1".repeat(64); },
      (r: any) => { r.run_id = "other_run"; },
      (r: any) => { r.environment = {}; },
      (r: any) => { r.cost_bps = "-0.0000"; },
      (r: any) => { r.params.nested = ["-0.000000"]; },
      (r: any) => { r.execution_lag = true; },
      (r: any) => { r.trading_days = 0; },
      (r: any) => { r.stop_loss = { threshold: "1.000000", cooldown_sessions: 1 }; },
      (r: any) => { r.stop_loss = { threshold: "0.100000", cooldown_sessions: 1 }; r.execution_lag = 0; },
      (r: any) => { r.execution.cash_daily_return = "-0.000000"; },
      (r: any) => { r.data.files = ["other.csv"]; },
      (r: any) => { r.code.files = [".env"]; },
      (r: any) => { r.evaluation.primary_window = "missing"; },
      (r: any) => { r.evaluation.windows.fixture.first_session = "2026-11-30"; },
      (r: any) => { r.metrics.fixture.n_days = 3; },
      (r: any) => { r.metrics.fixture.total_return = "nan"; },
      (r: any) => { r.metrics.fixture.sharpe = "-0.000000"; },
      (r: any) => { r.metrics.extra = r.metrics.fixture; },
      (r: any) => { r.artifacts[0].scope = "full_price_panel"; },
      (r: any) => { r.artifacts[0].rows = 3; },
      (r: any) => { r.artifacts[0].columns.reverse(); },
      (r: any) => { r.artifacts[0].end = "2026-12-03"; },
      (r: any) => { r.artifacts[0].path = "sequences/daily/other_run.csv"; },
      (r: any) => { r.artifacts[1].normalization_policy = "other"; },
      (r: any) => { r.panel.rows = 3; },
      (r: any) => { r.artifacts.reverse(); },
    ];
    for (const [index, change] of changes.entries()) {
      const fixture = semanticFixture((r, _csv, runIndex) => { if (runIndex === 0) change(r); });
      expect(() => semanticPreview(fixture.inputs, fixture.root), `recommitted context mutation ${index}`).to.throw();
    }
    const supported = semanticFixture((r, _csv, index) => {
      if (index === 0) {
        r.metrics.fixture.sharpe = null;
        r.stop_loss = { threshold: "0.100000", cooldown_sessions: 1 };
      }
    });
    expect(semanticPreview(supported.inputs, supported.root).package_validated).to.equal(true);
  });

  it("rejects missing/extra inventory, traversal, secret and device paths without disk writes", function () {
    for (const path of ["unexpected.json", "../outside.json", "records/.env.json", "records/NUL.csv", "records/CONIN$.json", "records/private_key.json", "records/a\\b.json"]) {
      const inputs = structuredClone(semantic.inputs);
      (inputs.files as Record<string, Uint8Array>)[path] = Buffer.from("{}");
      expect(() => semanticPreview(inputs), path).to.throw();
    }
    expect(() => semanticPreview({ files: semantic.inputs.files, directories: [...semantic.inputs.directories, "extra"] })).to.throw("directory inventory");
    expect(() => semanticPreview({ files: semantic.inputs.files, directories: semantic.inputs.directories.slice(1) })).to.throw("directory inventory");
    const inputs = structuredClone(semantic.inputs);
    delete (inputs.files as Record<string, Uint8Array>)["sequences/logs/producer_like_00.csv"];
    expect(() => semanticPreview(inputs)).to.throw("missing");
    expect(() => runPreview({ MERKLE_TREE: resolve(repoRoot, "audit_ext/evidence/explicit/other.json"), MERKLE_CONTRACT: frozenReceipt.address, EXPECTED_ROOT: semantic.root })).to.throw("tree_v2.json");
  });

  it("loads the exact layout with no writes/network/private-env, and refuses symlinks/junctions/hardlinks/devices in ALL consumed path types", function () {
    this.timeout(40000);
    const moduleUrl = pathToFileURL(resolve(repoRoot, "onchain/scripts/register-merkle-root.ts")).href;
    // Virtual filesystem only: never create a package, link, receipt or temp file.
    // Patch built-in named exports after import, so the loader itself is exercised.
    const code = `
      import fs from "node:fs";
      import path from "node:path";
      import net from "node:net";
      import { syncBuiltinESMExports } from "node:module";
      const input = JSON.parse(fs.readFileSync(0, "utf8"));
      let networkCalls = 0, writes = 0;
      net.Socket.prototype.connect = function () { networkCalls++; throw new Error("network forbidden"); };
      globalThis.fetch = async function () { networkCalls++; throw new Error("fetch forbidden"); };
      process.env = new Proxy(process.env, {
        get(target, key) {
          if (typeof key === "string" && /PRIVATE|SECRET|KEY|RPC|SEPOLIA/i.test(key)) throw new Error("private environment forbidden");
          return Reflect.get(target, key);
        }
      });
      const module = await import(${JSON.stringify(moduleUrl)});
      const base = path.resolve(input.repo, "audit_ext/evidence/in-memory-only");
      const receiptPath = path.resolve(input.repo, "onchain/deployments/sepolia-merkle.json");
      const bytes = new Map(Object.entries(input.files).map(([name, data]) => [path.resolve(base, name), Buffer.from(data)]));
      bytes.set(receiptPath, Buffer.from(JSON.stringify(input.receipt)));
      const dirs = new Set(input.directories.map(name => path.resolve(base, name)));
      for (const name of [...bytes.keys(), ...dirs]) {
        for (let parent = path.dirname(name); ; parent = path.dirname(parent)) {
          dirs.add(parent);
          if (parent === path.dirname(parent)) break;
        }
      }
      let attack, kind, opened = [], serial = 10;
      const descriptors = new Map();
      const ids = new Map([...dirs, ...bytes.keys()].map((name, index) => [name, index + 1]));
      function stat(name) {
        if (!dirs.has(name) && !bytes.has(name)) throw new Error("missing virtual path: " + name);
        const attacked = name === attack;
        return {
          isSymbolicLink: () => attacked && kind === "symlink",
          isDirectory: () => dirs.has(name),
          isFile: () => bytes.has(name) && !(attacked && kind === "device"),
          nlink: attacked && kind === "hardlink" ? 2 : 1,
          dev: 1, ino: ids.get(name), size: bytes.get(name)?.length ?? 0, mtimeMs: 0
        };
      }
      fs.lstatSync = name => stat(String(name));
      fs.realpathSync = name => name === attack && kind === "junction" ? path.resolve(base, "redirect") : String(name);
      fs.readdirSync = name => [...new Set([...dirs, ...bytes.keys()].filter(child => child !== name && path.dirname(child) === name).map(child => path.basename(child)))];
      fs.openSync = (name, flags) => {
        if (flags !== "r") { writes++; throw new Error("write forbidden"); }
        opened.push(name);
        descriptors.set(++serial, name);
        return serial;
      };
      fs.fstatSync = fd => stat(descriptors.get(fd));
      fs.readFileSync = fd => Buffer.from(bytes.get(descriptors.get(fd)));
      fs.closeSync = fd => { descriptors.delete(fd); };
      for (const fn of ["writeFileSync", "appendFileSync", "mkdirSync", "renameSync", "unlinkSync"]) {
        fs[fn] = () => { writes++; throw new Error("write forbidden"); };
      }
      syncBuiltinESMExports();
      const env = { MERKLE_TREE: path.resolve(base, "tree_v2.json"), MERKLE_CONTRACT: input.receipt.address, EXPECTED_ROOT: input.root };
      const plan = module.runPreview(env);
      const targets = [
        "tree_v2.json", "semantic_policy.json", "semantic_manifest.json", "provenance_manifest.json", "provenance_manifest.sha256",
        "records/producer_like_00.json", "records/producer_like_00.sha256", "proofs/producer_like_00.proof.json",
        "sequences/daily/producer_like_00.csv", "sequences/logs/producer_like_00.csv",
        "records", "proofs", "sequences", "sequences/daily", "sequences/logs"
      ].map(name => path.resolve(base, name));
      targets.push(receiptPath, base, path.dirname(input.repo));
      let refusals = 0;
      for (const target of targets) {
        for (const type of bytes.has(target) ? ["symlink", "junction", "hardlink", "device"] : ["symlink", "junction"]) {
          attack = target; kind = type; opened = [];
          let refused = false;
          try { module.runPreview(env); } catch { refused = true; }
          if (!refused || opened.includes(target)) throw new Error("linked/device path consumed: " + target + " " + type);
          refusals++;
        }
      }
      attack = undefined;
      const extra = path.resolve(base, "unexpected_dir");
      dirs.add(extra);
      let refused = false;
      try { module.runPreview(env); } catch { refused = true; }
      if (!refused) throw new Error("unexpected directory accepted");
      dirs.delete(extra);
      console.log(JSON.stringify({ plan, networkCalls, writes, refusals }));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", code], {
      encoding: "utf8", timeout: 35000,
      env: { ELECTRON_RUN_AS_NODE: "1", SystemRoot: "C:\\Windows" },
      input: JSON.stringify({ repo: repoRoot, files: Object.fromEntries(Object.entries(semantic.inputs.files).map(([name, bytes]) => [name, Array.from(bytes)])), directories: semantic.inputs.directories, receipt: frozenReceipt, root: semantic.root }),
    });
    expect(child.error, child.stderr).to.equal(undefined);
    expect(child.status, child.stderr).to.equal(0);
    const result = JSON.parse(child.stdout);
    expect(result.networkCalls).to.equal(0);
    expect(result.writes).to.equal(0);
    expect(result.refusals).to.equal(58);
    const { tree_path, ...plan } = result.plan;
    expect(tree_path).to.equal(resolve(repoRoot, "audit_ext/evidence/in-memory-only/tree_v2.json"));
    expect(plan).to.deep.equal(semanticPreview());
  });
});

describe("Offline v2 tree-only registration preparation", function () {
  it("decodes exact root/count/label calldata and pins the frozen Sepolia address without claiming semantic validation", function () {
    const plan = preview();
    const decoded = new Interface(REGISTRY_ABI).decodeFunctionData("registerRoot", plan.calldata);
    expect(decoded[0]).to.equal(V2_ROOT);
    expect(decoded[1]).to.equal(64n);
    expect(decoded[2]).to.equal(LABEL);
    expect(plan.root).to.equal(V2_ROOT);
    expect(plan.address).to.equal(getAddress(frozenReceipt.address));
    expect(plan.chain_id).to.equal(CHAIN_ID);
    expect(plan.value).to.equal("0");
    expect(plan.registration_ready).to.equal(false);
    expect(plan.validation.generated_inclusion_proofs).to.equal(64);
    expect(plan.validation.canonical_records_normalized_csv_policy_sha_links).to.include("not_validated");
    expect(plan.warning).to.include("No transaction was signed or sent");
  });

  it("refuses invalid counts, depth, schema, label, zero or wrong declared/expected roots", function () {
    for (const count of [0, 63, 65, "64", true, null]) {
      expect(() => preview({ ...synthetic.tree, leaf_count: count })).to.throw("leaf_count");
    }
    expect(() => preview({ ...synthetic.tree, depth: 5 })).to.throw("depth");
    expect(() => preview(v1, V1_ROOT)).to.throw("no v1 fallback");
    expect(() => preview({ ...synthetic.tree, label: SYNTHETIC_LABEL })).to.throw("tree label");
    expect(() => preview({ ...synthetic.tree, root: "0".repeat(64) })).to.throw("zero root");
    expect(() => preview({ ...synthetic.tree, root: "1".repeat(64) })).to.throw("recomputed root");
    expect(() => preview(synthetic.tree, V1_ROOT)).to.throw("EXPECTED_ROOT");
    expect(() => preview(synthetic.tree, synthetic.tree.root)).to.throw("0x-prefixed");
    expect(() => preview(synthetic.tree, ZeroHash)).to.throw("EXPECTED_ROOT");
  });

  it("refuses missing, reordered, duplicate or malformed leaves and incomplete/tampered levels", function () {
    const mutations = [
      (tree: typeof synthetic.tree) => { tree.leaves.pop(); },
      (tree: typeof synthetic.tree) => { tree.leaves[1].index = 0; },
      (tree: typeof synthetic.tree) => { tree.leaves[1].run_id = tree.leaves[0].run_id; },
      (tree: typeof synthetic.tree) => { tree.leaves[1].sha256 = tree.leaves[0].sha256; },
      (tree: typeof synthetic.tree) => { tree.leaves[0].sha256 = "not-a-digest"; },
      (tree: typeof synthetic.tree) => { tree.leaves[0].run_id = "../outside"; },
      (tree: typeof synthetic.tree) => { tree.levels.pop(); },
      (tree: typeof synthetic.tree) => { tree.levels[0].pop(); },
      (tree: typeof synthetic.tree) => { tree.levels[0][0] = "1".repeat(64); },
      (tree: typeof synthetic.tree) => { tree.levels[3][2] = "2".repeat(64); },
      (tree: typeof synthetic.tree) => { tree.levels[6][0] = "3".repeat(64); },
    ];
    for (const mutate of mutations) {
      const tree = structuredClone(synthetic.tree);
      mutate(tree);
      expect(() => preview(tree)).to.throw();
    }
  });

  it("refuses incomplete, duplicate, wrong-identity, wrong-depth or tampered external proof sets", function () {
    const tree = validateTree(synthetic.tree);
    const mutations = [
      (proofs: InclusionProof[]) => { proofs.pop(); },
      (proofs: InclusionProof[]) => { proofs[1].index = 0; },
      (proofs: InclusionProof[]) => { proofs[0].index = 64; },
      (proofs: InclusionProof[]) => { proofs[0].run_id = "wrong_run"; },
      (proofs: InclusionProof[]) => { proofs[0].root = v1.root; },
      (proofs: InclusionProof[]) => { proofs[0].leaf = "1".repeat(64); },
      (proofs: InclusionProof[]) => { proofs[0].proof.pop(); },
      (proofs: InclusionProof[]) => { proofs[0].proof[0] = "2".repeat(64); },
    ];
    for (const mutate of mutations) {
      const proofs = structuredClone(synthetic.proofs);
      mutate(proofs);
      expect(() => validateProofSet(tree, proofs)).to.throw();
    }
  });

  it("validates canonical JSON bytes/SHA links and refuses duplicate keys, changed bytes, unsafe numbers or invalid UTF-8", function () {
    const canonical = Buffer.from('{"a":1,"b":"\\u00e9","nested":{"x":[true,null]}}');
    expect(validateCanonicalCommitment(canonical, hash(canonical))).to.deep.equal({ a: 1, b: "é", nested: { x: [true, null] } });
    for (const text of ['{"b":2,"a":1}', '{"a":1}\n', '{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"a":{"x":1,"x":2}}', '{"a":1.25}', '{"a":9007199254740993}', '{"a":NaN}']) {
      const bytes = Buffer.from(text);
      expect(() => validateCanonicalCommitment(bytes, hash(bytes))).to.throw();
    }
    expect(() => validateCanonicalCommitment(canonical, "1".repeat(64))).to.throw("SHA-256 mismatch");
    expect(() => parseLocalJson(Buffer.from([0xc3, 0x28]))).to.throw();
    expect(() => parseLocalJson(Buffer.from('\ufeff{"a":1}'))).to.throw();
    expect(() => parseLocalJson(Buffer.from('{"nested":[{"root":1,"root":2}]}'))).to.throw("duplicate JSON key");
    for (const token of ["64.0", "6.4e1", "-0", "9007199254740993"]) {
      expect(() => parseLocalJson(Buffer.from(`{"leaf_count":${token}}`))).to.throw("unsafe JSON number");
    }
    expect(parseLocalJson(Buffer.from('{"__proto__":{"x":1}}'))).to.have.own.property("__proto__");
  });

  it("refuses a mismatched contract or receipt chain/type and has no env defaults or broadcast flags", function () {
    expect(() => preview(synthetic.tree, V2_ROOT, "0x" + "11".repeat(20))).to.throw("frozen registry address");
    expect(() => preview(synthetic.tree, V2_ROOT, frozenReceipt.address, { ...frozenReceipt, chain_id: 1 })).to.throw("Sepolia");
    expect(() => preview(synthetic.tree, V2_ROOT, frozenReceipt.address, { ...frozenReceipt, contract: "DigestRegistry" })).to.throw("MerkleRegistry");
    expect(() => runPreview({})).to.throw("explicit MERKLE_TREE");
    expect(() => runPreview({}, ["--broadcast"])).to.throw("preview-only");
    expect(() => runPreview({ MERKLE_TREE: resolve(repoRoot, "merkle", "tree_v1.json"), MERKLE_CONTRACT: frozenReceipt.address, EXPECTED_ROOT: V2_ROOT })).to.throw("audit_ext/evidence");
    expect(() => runPreview({ MERKLE_TREE: resolve(repoRoot, "audit_ext", "evidence", "preview-fixture", ".env.json"), MERKLE_CONTRACT: frozenReceipt.address, EXPECTED_ROOT: V2_ROOT })).to.throw();
  });

  it("imports and generates a preview in a managed-Node child with sockets/fetch blocked and private env access forbidden", function () {
    const moduleUrl = pathToFileURL(resolve(repoRoot, "onchain", "scripts", "register-merkle-root.ts")).href;
    const code = `
      import net from "node:net";
      import { readFileSync } from "node:fs";
      let networkCalls = 0;
      net.Socket.prototype.connect = function () { networkCalls++; throw new Error("network forbidden"); };
      globalThis.fetch = async function () { networkCalls++; throw new Error("fetch forbidden"); };
      process.env = new Proxy(process.env, {
        get(target, key) {
          if (typeof key === "string" && /PRIVATE|SECRET|KEY|RPC|SEPOLIA/i.test(key)) throw new Error("private environment forbidden");
          return Reflect.get(target, key);
        }
      });
      const module = await import(${JSON.stringify(moduleUrl)});
      const input = JSON.parse(readFileSync(0, "utf8"));
      const plan = module.prepareTreePreview(input.tree, input.address, input.root, input.receipt);
      console.log(JSON.stringify({ plan, networkCalls }));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", code], {
      encoding: "utf8",
      timeout: 20000,
      // Do not inherit or inspect the caller's private environment.
      env: { ELECTRON_RUN_AS_NODE: "1", SystemRoot: "C:\\Windows" },
      input: JSON.stringify({ tree: synthetic.tree, address: frozenReceipt.address, root: V2_ROOT, receipt: frozenReceipt }),
    });
    expect(child.error, child.stderr).to.equal(undefined);
    expect(child.status, child.stderr).to.equal(0);
    const result = JSON.parse(child.stdout);
    expect(result.networkCalls).to.equal(0);
    expect(result.plan).to.deep.equal(preview());
    const source = readFileSync(fileURLToPath(new URL("../scripts/register-merkle-root.ts", import.meta.url)), "utf8");
    expect(source).not.to.match(/(?:from\s+["']hardhat["']|network\.create\s*\(|getSigners\s*\(|new\s+(?:Wallet|JsonRpcProvider)|writeFileSync\s*\()/);
    expect(source.match(/process\.env\.\w+/g)).to.deep.equal([
      "process.env.MERKLE_TREE", "process.env.MERKLE_CONTRACT", "process.env.EXPECTED_ROOT",
    ]);
  });
});
