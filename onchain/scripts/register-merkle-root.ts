import { Interface, ZeroAddress, getAddress } from "ethers";
import { createHash } from "node:crypto";
import { closeSync, fstatSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, parse, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// Offline only: no Hardhat, provider, signer, secret configuration, or file writes.
// Package integrity is not numeric replay, live-chain validation or authorization.
export const SEMANTIC_POLICY_SHA256 = "955a27c5fc8076029e0eeba5f527c15d7845a0676464ddf5cb69be936c64c31a";
export const SEMANTIC_SCHEMA = "msbd5017.semantic_run.v2";
export const TREE_SCHEMA = "msbd5017.merkle_tree.v2";
export const LABEL = "msbd5017.merkle.v2";
export const CHAIN_ID = 11155111;
export const REGISTRY_ABI = [
  "function registerRoot(bytes32 root, uint256 leafCount, string label)",
];

export interface Leaf {
  index: number;
  run_id: string;
  sha256: string;
}

export interface InclusionProof {
  index: number;
  run_id: string;
  leaf: string;
  root: string;
  proof: string[];
}

export interface ValidatedTree {
  schema: string;
  label: string;
  root: string;
  leaf_count: number;
  depth: number;
  leaves: Leaf[];
  levels: string[][];
  proofs: InclusionProof[];
}

function requireValue(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function object(value: unknown, name: string): Record<string, unknown> {
  requireValue(value !== null && typeof value === "object" && !Array.isArray(value), `${name}: expected object`);
  return value as Record<string, unknown>;
}

function digest(value: unknown, name: string): string {
  requireValue(typeof value === "string" && /^[0-9a-f]{64}$/.test(value), `${name}: expected lowercase unprefixed SHA-256`);
  return value;
}

export function sha256Bytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function pair(left: string, right: string): string {
  return sha256Bytes(Buffer.concat([Buffer.from(left, "hex"), Buffer.from(right, "hex")]));
}

// JSON.parse alone silently accepts duplicate keys. Parse each container with its
// own key set, including escaped keys. UTF-8 decoding is fatal rather than lossy.
export function parseLocalJson(bytes: Uint8Array): unknown {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  JSON.parse(text); // Strict JSON grammar, no comments, BOM, NaN, or trailing data.
  let cursor = 0;
  function whitespace() {
    while (/\s/.test(text[cursor] ?? "") && cursor < text.length) cursor++;
  }
  function string(): string {
    const start = cursor++;
    while (cursor < text.length) {
      const char = text[cursor++];
      if (char === "\\") cursor++;
      else if (char === '"') return JSON.parse(text.slice(start, cursor));
    }
    throw new Error("unterminated JSON string");
  }
  function value(): unknown {
    whitespace();
    const char = text[cursor];
    if (char === '"') return string();
    if (char === "{") {
      cursor++;
      const result: Record<string, unknown> = Object.create(null);
      const keys = new Set<string>();
      whitespace();
      while (text[cursor] !== "}") {
        const key = string();
        requireValue(!keys.has(key), `duplicate JSON key: ${key}`);
        keys.add(key);
        whitespace();
        cursor++; // colon; syntax was already validated
        result[key] = value();
        whitespace();
        if (text[cursor] !== ",") break;
        cursor++;
        whitespace();
      }
      cursor++;
      return result;
    }
    if (char === "[") {
      cursor++;
      const result: unknown[] = [];
      whitespace();
      while (text[cursor] !== "]") {
        result.push(value());
        whitespace();
        if (text[cursor] !== ",") break;
        cursor++;
      }
      cursor++;
      return result;
    }
    const start = cursor;
    while (cursor < text.length && !/[\s,\]}]/.test(text[cursor])) cursor++;
    const token = text.slice(start, cursor);
    const result = JSON.parse(token);
    requireValue(typeof result !== "number" || (
      /^-?(?:0|[1-9][0-9]*)$/.test(token) && Number.isSafeInteger(result) && !Object.is(result, -0)
    ), "unsafe JSON number: use plain safe integers or decimal strings");
    return result;
  }
  return value();
}

// Python ensure_ascii sorted canonical encoding for the producer's ASCII keys.
// Decimal quantities remain strings; no binary rounding or unsafe JSON numbers.
export function canonicalBytes(payload: unknown): Buffer {
  function canonical(value: unknown): string {
    if (typeof value === "string") {
      return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
    }
    if (value === null || typeof value === "boolean") return JSON.stringify(value);
    if (typeof value === "number") {
      requireValue(Number.isSafeInteger(value) && !Object.is(value, -0), "canonical numbers must be safe integers; decimals must be strings");
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    const record = object(value, "canonical object");
    const keys = Object.keys(record).sort();
    requireValue(keys.every((key) => /^[\x20-\x7e]*$/.test(key)), "canonical object keys must be ASCII until the semantic adapter defines their encoding");
    return `{${keys.map((key) => `${canonical(key)}:${canonical(record[key])}`).join(",")}}`;
  }
  return Buffer.from(canonical(payload), "utf8");
}

export function validateCanonicalCommitment(bytes: Uint8Array, expectedSha256: string): unknown {
  const expected = digest(expectedSha256, "canonical commitment");
  const payload = parseLocalJson(bytes);
  requireValue(Buffer.from(bytes).equals(canonicalBytes(payload)), "noncanonical JSON bytes");
  requireValue(sha256Bytes(bytes) === expected, "canonical JSON SHA-256 mismatch");
  return payload;
}

export function validateTree(input: unknown): ValidatedTree {
  const tree = object(input, "tree");
  requireValue(tree.schema === TREE_SCHEMA, `tree schema must be ${TREE_SCHEMA}; no v1 fallback`);
  requireValue(tree.label === LABEL, `tree label must be ${LABEL}`);
  requireValue(tree.leaf_count === 64, "leaf_count must be integer 64");
  requireValue(tree.depth === 6, "depth must be integer 6");
  const root = digest(tree.root, "root");
  requireValue(root !== "0".repeat(64), "zero root is forbidden");
  requireValue(Array.isArray(tree.leaves) && tree.leaves.length === 64, "expected exactly 64 leaves");
  const runs = new Set<string>();
  const hashes = new Set<string>();
  const leaves = tree.leaves.map((value, index): Leaf => {
    const leaf = object(value, `leaves[${index}]`);
    requireValue(leaf.index === index, `leaves[${index}]: indices must be consecutive and ordered`);
    requireValue(typeof leaf.run_id === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(leaf.run_id), `leaves[${index}]: invalid run_id`);
    requireValue(!runs.has(leaf.run_id), `duplicate run_id: ${leaf.run_id}`);
    runs.add(leaf.run_id);
    const hash = digest(leaf.sha256, `leaves[${index}].sha256`);
    requireValue(!hashes.has(hash), `duplicate leaf SHA-256 at index ${index}`);
    hashes.add(hash);
    return { index, run_id: leaf.run_id, sha256: hash };
  });
  const levels = [leaves.map((leaf) => leaf.sha256)];
  while (levels[levels.length - 1].length > 1) {
    const previous = levels[levels.length - 1];
    const next: string[] = [];
    for (let index = 0; index < previous.length; index += 2) next.push(pair(previous[index], previous[index + 1]));
    levels.push(next);
  }
  requireValue(Array.isArray(tree.levels) && tree.levels.length === 7, "expected seven complete levels");
  for (let depth = 0; depth < levels.length; depth++) {
    const declared = tree.levels[depth];
    requireValue(Array.isArray(declared) && declared.length === levels[depth].length, `levels[${depth}]: wrong width`);
    for (let index = 0; index < levels[depth].length; index++) {
      requireValue(digest(declared[index], `levels[${depth}][${index}]`) === levels[depth][index], `levels[${depth}][${index}]: SHA-256 recomputation mismatch`);
    }
  }
  requireValue(levels[6][0] === root, "declared root does not match recomputed root");
  const proofs = leaves.map((leaf): InclusionProof => {
    let position = leaf.index;
    const proof: string[] = [];
    for (let depth = 0; depth < 6; depth++) {
      proof.push(levels[depth][position ^ 1]);
      position = Math.floor(position / 2);
    }
    return { index: leaf.index, run_id: leaf.run_id, leaf: leaf.sha256, root, proof };
  });
  const validated = { schema: TREE_SCHEMA, label: LABEL, root, leaf_count: 64, depth: 6, leaves, levels, proofs };
  validateProofSet(validated, proofs);
  return validated;
}

// Explicit in-memory adapter: callers may map producer proof files to this shape.
// No guessed proof filenames or schema declarations are read from disk.
export function validateProofSet(tree: ValidatedTree, input: unknown): void {
  requireValue(Array.isArray(input) && input.length === 64, "expected exactly 64 inclusion proofs");
  const indices = new Set<number>();
  for (const value of input) {
    const p = object(value, "proof");
    requireValue(typeof p.index === "number" && Number.isInteger(p.index) && p.index >= 0 && p.index < 64, "proof index out of range");
    requireValue(!indices.has(p.index), "duplicate proof index");
    indices.add(p.index);
    const leaf = tree.leaves[p.index];
    requireValue(p.run_id === leaf.run_id && p.leaf === leaf.sha256 && p.root === tree.root, "proof identity mismatch");
    requireValue(Array.isArray(p.proof) && p.proof.length === 6, "proof depth must be 6");
    let current = leaf.sha256;
    let index = p.index;
    for (let depth = 0; depth < 6; depth++) {
      const sibling = digest(p.proof[depth], `proof[${depth}]`);
      requireValue(sibling === tree.levels[depth][index ^ 1], "proof sibling does not match complete tree");
      current = index % 2 === 0 ? pair(current, sibling) : pair(sibling, current);
      index = Math.floor(index / 2);
    }
    requireValue(current === tree.root, "proof inclusion failed");
  }
}

export function prepareTreePreview(input: unknown, contract: string, expectedRoot: string, frozenReceipt: unknown) {
  const tree = validateTree(input); // Validate locally before address/calldata handling.
  requireValue(typeof expectedRoot === "string" && /^0x[0-9a-f]{64}$/.test(expectedRoot), "EXPECTED_ROOT must be explicit 0x-prefixed lowercase bytes32");
  requireValue(expectedRoot === `0x${tree.root}`, "EXPECTED_ROOT does not match independently recomputed root");
  const receipt = object(frozenReceipt, "frozen deployment receipt");
  requireValue(receipt.schema === "msbd5017.merkle_deployment.v1" && receipt.contract === "MerkleRegistry" && receipt.chain_id === CHAIN_ID, "frozen receipt must describe MerkleRegistry on Sepolia 11155111");
  const address = getAddress(contract);
  requireValue(address !== ZeroAddress && typeof receipt.address === "string" && address === getAddress(receipt.address), "MERKLE_CONTRACT does not match frozen registry address");
  const calldata = new Interface(REGISTRY_ABI).encodeFunctionData("registerRoot", [expectedRoot, tree.leaf_count, tree.label]);
  return {
    mode: "offline-tree-only-preview",
    registration_ready: false,
    chain_id: CHAIN_ID,
    root: expectedRoot,
    leaf_count: tree.leaf_count,
    depth: tree.depth,
    label: tree.label,
    address,
    calldata,
    value: "0",
    validation: {
      ordered_unique_leaves: true,
      complete_levels_sha256: true,
      generated_inclusion_proofs: tree.proofs.length,
      expected_root: true,
      frozen_registry_address: true,
      external_proof_files: "not_validated: producer adapter required",
      canonical_records_normalized_csv_policy_sha_links: "not_validated: producer adapter required",
      onchain_state: "not_checked: offline",
    },
    warning: "TREE ONLY: do not submit until semantic records, normalized CSVs, policy hashes and external proof files are independently validated. No transaction was signed or sent.",
  };
}

const CONTEXT_FIELDS = ["run_id", "strategy", "params", "cost_bps", "execution_lag", "stop_loss", "execution", "trading_days", "evaluation", "panel", "data", "code"];
const METRIC_FLOATS = ["total_return", "cagr", "volatility", "sharpe", "max_drawdown", "annual_turnover", "avg_cash", "calmar"];
const METRIC_INTS = ["n_days", "n_rebalances", "n_stop_losses", "n_reentries"];
const CODE_FILES = [
  "anchor_sepolia.py", "download_data.py", "engine/__init__.py", "engine/backtest.py",
  "experiment_config.json", "prices.py", "records.py", "requirements.txt", "run_experiments.py",
  "strategies/__init__.py", "strategies/common.py", "strategies/equal_weight.py",
  "strategies/inverse_volatility.py", "strategies/time_series_momentum.py", "test_audit.py", "verify_run.py",
];
const PACKAGE_DIRS = ["records", "proofs", "sequences", "sequences/daily", "sequences/logs"];
const TREE_HASH = "sha256(left || right), leaves in manifest order, no sorting";

// All inputs are explicit bytes and inventory, never inferred paths or claimed hashes.
export interface SemanticPackageInputs {
  files: Readonly<Record<string, Uint8Array>>;
  directories: readonly string[];
}

function exactKeys(value: unknown, keys: readonly string[], name: string): Record<string, unknown> {
  const result = object(value, name);
  requireValue(Object.keys(result).length === keys.length && keys.every((key) => Object.hasOwn(result, key)), `${name}: field set mismatch`);
  return result;
}

function equal(actual: unknown, expected: unknown, name: string): void {
  requireValue(canonicalBytes(actual).equals(canonicalBytes(expected)), `${name}: context/manifest mismatch`);
}

function integer(value: unknown, minimum: number, name: string): number {
  requireValue(typeof value === "number" && Number.isSafeInteger(value) && !Object.is(value, -0) && value >= minimum, `${name}: invalid integer`);
  return value;
}

function fixed(value: unknown, places: number, name: string, finiteFloat = false): string {
  requireValue(typeof value === "string" && new RegExp(`^-?(?:0|[1-9][0-9]*)\\.[0-9]{${places}}$`).test(value), `${name}: expected fixed ${places}-place decimal text`);
  requireValue(!new RegExp(`^-0\\.0{${places}}$`).test(value), `${name}: signed zero must be positive`);
  requireValue(!finiteFloat || Number.isFinite(Number(value)), `${name}: nonfinite sequence float`);
  return value;
}

function isoDate(value: unknown, name: string): string {
  requireValue(typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value), `${name}: invalid ISO date`);
  const [year, month, day] = value.split("-").map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  requireValue(year >= 1 && month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1], `${name}: invalid ISO date`);
  return value;
}

function span(section: Record<string, unknown>, name: string): void {
  requireValue(isoDate(section.start, name) <= isoDate(section.end, name), `${name}: invalid date span`);
}

function safeComponent(part: string): void {
  requireValue(part.length > 0 && part !== "." && part !== ".." && !/[<>:"|?*\\/\x00-\x1f]/.test(part) && !/[. ]$/.test(part), "unsafe path component");
  requireValue(!/^(?:\.env.*|.*keystore.*|.*private.*key.*|.*\.key|.*\.pem|credentials\.json|secrets\.json)$/i.test(part), "secret path refused");
  requireValue(!/^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(part), "Windows device path refused");
}

function safeRelative(path: string): void {
  requireValue(typeof path === "string" && !isAbsolute(path) && !path.includes("\\"), "unsafe relative package path");
  for (const part of path.split("/")) safeComponent(part);
}

function validateParams(value: unknown): void {
  if (typeof value === "string") {
    requireValue(value !== "-0.000000", "params: signed zero must be positive");
  } else if (Array.isArray(value)) {
    value.forEach(validateParams);
  } else if (value !== null && typeof value === "object") {
    Object.values(value).forEach(validateParams);
  } else {
    requireValue(value === null || typeof value === "boolean" || (typeof value === "number" && Number.isSafeInteger(value) && !Object.is(value, -0)), "params: unsupported context type");
  }
}

// Faithful semantic._context / normalize_metrics rules. No economic replay is implied.
function validateSemanticRecord(input: unknown, runId: string): Record<string, unknown>[] {
  const record = exactKeys(input, ["schema", "policy_sha256", ...CONTEXT_FIELDS, "metrics", "artifacts"], "semantic record");
  requireValue(record.schema === SEMANTIC_SCHEMA && record.policy_sha256 === SEMANTIC_POLICY_SHA256, "semantic record schema/policy mismatch");
  requireValue(record.run_id === runId, "semantic record run identity mismatch");
  safeRelative(`records/${runId}.json`);
  requireValue(typeof record.strategy === "string" && record.strategy.length > 0, "invalid strategy");
  object(record.params, "params");
  validateParams(record.params);
  requireValue(!fixed(record.cost_bps, 4, "cost_bps").startsWith("-"), "cost_bps must be nonnegative");
  integer(record.execution_lag, 0, "execution_lag");
  integer(record.trading_days, 1, "trading_days");
  if (record.stop_loss !== null) {
    const stop = exactKeys(record.stop_loss, ["threshold", "cooldown_sessions"], "stop_loss");
    const threshold = fixed(stop.threshold, 6, "stop_loss.threshold");
    requireValue(!threshold.startsWith("-") && BigInt(threshold.replace(".", "")) > 0n && BigInt(threshold.replace(".", "")) < 1000000n, "invalid stop loss threshold");
    integer(stop.cooldown_sessions, 1, "cooldown_sessions");
    requireValue(record.execution_lag === 1, "stop loss requires lag one");
  }
  const execution = exactKeys(record.execution, ["signal", "trade", "new_position_return_start", "cash_daily_return", "stop_loss"], "execution");
  requireValue(Object.values(execution).every((item) => typeof item === "string"), "execution values must be text");
  fixed(execution.cash_daily_return, 6, "cash_daily_return");
  const panel = exactKeys(record.panel, ["columns", "rows", "start", "end"], "panel");
  span(panel, "panel");
  integer(panel.rows, 1, "panel.rows");
  requireValue(Array.isArray(panel.columns) && panel.columns.length > 0 && panel.columns.every((item) => typeof item === "string" && /^[A-Z][A-Z0-9.-]*$/.test(item)) && new Set(panel.columns).size === panel.columns.length, "invalid panel tickers");
  const tickers = panel.columns as string[];
  const evaluation = exactKeys(record.evaluation, ["primary_window", "windows"], "evaluation");
  const windows = object(evaluation.windows, "evaluation.windows");
  requireValue(Object.keys(windows).length > 0 && Object.keys(windows).every((key) => key.length > 0) && typeof evaluation.primary_window === "string" && Object.hasOwn(windows, evaluation.primary_window), "invalid primary/evaluation windows");
  for (const [name, value] of Object.entries(windows)) {
    const window = exactKeys(value, ["start", "end", "role", "first_session", "last_session"], `window ${name}`);
    span(window, name);
    requireValue(typeof window.role === "string" && window.role.length > 0 && (window.start as string) <= isoDate(window.first_session, name) && (window.first_session as string) <= isoDate(window.last_session, name) && (window.last_session as string) <= (window.end as string), "invalid window session bounds");
  }
  for (const kind of ["data", "code"]) {
    const section = exactKeys(record[kind], kind === "data" ? ["files", "sha256", "hash_input", "tickers"] : ["files", "sha256", "hash_input"], kind);
    digest(section.sha256, `${kind}.sha256`);
    const expected = kind === "data" ? tickers.map((ticker) => `${ticker}.csv`) : CODE_FILES;
    equal(section.files, expected, `${kind}.files`);
    if (kind === "data") equal(section.tickers, tickers, "data.tickers");
    requireValue(section.hash_input === (kind === "data" ? "raw file bytes, labeled by filename, in ticker order" : "raw file bytes, labeled by relative path with forward slashes"), `${kind}: invalid fingerprint framing`);
    expected.forEach((name) => safeRelative(kind === "data" ? `data/${name}` : name));
  }
  const metrics = exactKeys(record.metrics, Object.keys(windows), "metrics windows");
  for (const [name, value] of Object.entries(metrics)) {
    const metric = exactKeys(value, [...METRIC_FLOATS, ...METRIC_INTS, "max_drawdown_date"], `metrics.${name}`);
    METRIC_FLOATS.forEach((key) => { if (metric[key] !== null) fixed(metric[key], 6, `metrics.${name}.${key}`); });
    METRIC_INTS.forEach((key) => integer(metric[key], key === "n_days" ? 1 : 0, `metrics.${name}.${key}`));
    isoDate(metric.max_drawdown_date, "max_drawdown_date");
  }
  requireValue(Array.isArray(record.artifacts) && record.artifacts.length === 2, "exactly daily and full log artifacts required");
  const primary = evaluation.primary_window as string;
  const window = object(windows[primary], "primary window");
  return record.artifacts.map((value, index) => {
    const artifact = exactKeys(value, ["path", "scope", "rows", "columns", "start", "end", "normalization_policy", "sequence_sha256"], "artifact");
    const kind = index === 1 ? "logs" : "daily";
    const columns = ["Date", "net_return", "nav", "drawdown", "turnover", index === 1 ? "scheduled_rebalance" : "rebalance", "risk_event", "cash", ...tickers.map((ticker) => `weight_${ticker}`), ...(index === 1 ? tickers.map((ticker) => `scheduled_target_${ticker}`) : [])];
    const metadata = index === 1 ? { rows: panel.rows, start: panel.start, end: panel.end } : { rows: object(metrics[primary], "primary metrics").n_days, start: window.first_session, end: window.last_session };
    equal({ path: artifact.path, scope: artifact.scope, rows: artifact.rows, columns: artifact.columns, start: artifact.start, end: artifact.end, normalization_policy: artifact.normalization_policy }, { path: `sequences/${kind}/${runId}.csv`, scope: index === 1 ? "full_price_panel" : "primary_window", columns, ...metadata, normalization_policy: "msbd5017.semantic_csv.v2" }, "artifact");
    digest(artifact.sequence_sha256, "artifact.sequence_sha256");
    return artifact;
  });
}

// In the normalized producer grammar every allowed token/header is unquoted:
// no commas, quotes, CRs or newlines occur inside fields. Requiring this exact
// serialization is equivalent to parsing and re-emitting csv.QUOTE_MINIMAL here.
function validateNormalizedCsv(bytes: Uint8Array, artifact: Record<string, unknown>): void {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  requireValue(text.endsWith("\n") && !/[\r"\ufeff]/.test(text), "noncanonical normalized CSV grammar");
  const lines = text.slice(0, -1).split("\n");
  const columns = artifact.columns as string[];
  requireValue(lines[0] === columns.join(","), "CSV header mismatch");
  requireValue(lines.length - 1 === artifact.rows && lines.length > 1, "CSV rows mismatch");
  let previous = "";
  for (const line of lines.slice(1)) {
    const tokens = line.split(",");
    requireValue(tokens.length === columns.length, "CSV row shape mismatch");
    const date = isoDate(tokens[0], "CSV Date");
    requireValue(date > previous, "CSV dates must be unique and increasing");
    previous = date;
    for (let i = 1; i < columns.length; i++) {
      if (["rebalance", "scheduled_rebalance"].includes(columns[i])) {
        requireValue(tokens[i] === "0" || tokens[i] === "1", "CSV invalid integer flag");
      } else if (columns[i] === "risk_event") {
        requireValue(["", "stop_liquidation", "stop_reentry"].includes(tokens[i]), "CSV invalid event");
      } else {
        requireValue(["net_return", "nav", "drawdown", "turnover", "cash"].includes(columns[i]) || columns[i].startsWith("weight_") || columns[i].startsWith("scheduled_target_"), "CSV unknown column");
        fixed(tokens[i], 6, `CSV ${columns[i]}`, true);
      }
    }
  }
  requireValue(lines[1].split(",")[0] === artifact.start && previous === artifact.end, "CSV date bounds mismatch");
  requireValue(sha256Bytes(bytes) === artifact.sequence_sha256, "normalized CSV SHA-256 mismatch");
}

export function prepareSemanticPreview(inputs: SemanticPackageInputs, contract: string, expectedRoot: string, frozenReceipt: unknown) {
  const files = object(inputs.files, "package files") as Record<string, Uint8Array>;
  requireValue(Array.isArray(inputs.directories), "explicit directory inventory required");
  Object.keys(files).forEach(safeRelative);
  inputs.directories.forEach(safeRelative);
  equal([...inputs.directories].sort(), [...PACKAGE_DIRS].sort(), "package directory inventory");
  const read = (path: string): Uint8Array => {
    requireValue(Object.hasOwn(files, path) && files[path] instanceof Uint8Array, `package file missing/invalid: ${path}`);
    return files[path];
  };
  const json = (path: string) => { const bytes = read(path); return validateCanonicalCommitment(bytes, sha256Bytes(bytes)); };
  const policy = object(validateCanonicalCommitment(read("semantic_policy.json"), SEMANTIC_POLICY_SHA256), "policy");
  requireValue(policy.schema === "msbd5017.semantic_policy.v2" && policy.record_schema === SEMANTIC_SCHEMA && policy.tree_label === LABEL, "unsupported policy");
  const treeInput = exactKeys(json("tree_v2.json"), ["schema", "label", "hash", "leaf_count", "depth", "leaves", "levels", "root"], "package tree");
  requireValue(treeInput.hash === TREE_HASH, "tree hash algorithm mismatch");
  const tree = validateTree(treeInput);
  tree.leaves.forEach((leaf, index) => exactKeys((treeInput.leaves as unknown[])[index], ["index", "run_id", "sha256"], `leaf ${leaf.run_id}`));
  const expectedFiles = ["semantic_policy.json", "semantic_manifest.json", "tree_v2.json", "provenance_manifest.json", "provenance_manifest.sha256"];
  const proofs: unknown[] = [];
  for (const leaf of tree.leaves) {
    const recordPath = `records/${leaf.run_id}.json`;
    const record = validateCanonicalCommitment(read(recordPath), leaf.sha256);
    const artifacts = validateSemanticRecord(record, leaf.run_id);
    requireValue(Buffer.from(read(`records/${leaf.run_id}.sha256`)).equals(Buffer.from(`${leaf.sha256}\n`, "ascii")), "record SHA-256 sidecar mismatch");
    artifacts.forEach((artifact) => validateNormalizedCsv(read(artifact.path as string), artifact));
    const proofPath = `proofs/${leaf.run_id}.proof.json`;
    const proof = exactKeys(json(proofPath), ["schema", "index", "run_id", "leaf", "root", "proof"], "external proof");
    requireValue(proof.schema === "msbd5017.merkle_proof.v2", "external proof schema mismatch");
    equal(proof, { schema: "msbd5017.merkle_proof.v2", ...tree.proofs[leaf.index] }, "external proof");
    proofs.push(proof);
    expectedFiles.push(recordPath, `records/${leaf.run_id}.sha256`, proofPath, ...artifacts.map((artifact) => artifact.path as string));
  }
  validateProofSet(tree, proofs);
  equal(json("semantic_manifest.json"), { schema: "msbd5017.semantic_manifest.v2", record_schema: SEMANTIC_SCHEMA, label: LABEL, policy_sha256: SEMANTIC_POLICY_SHA256, n_records: 64, records: tree.leaves, root: tree.root }, "semantic manifest");
  // Separate self-contained byte integrity only: provenance is not a leaf input,
  // not authenticated historical evidence, and its source paths are never opened.
  const provenance = object(json("provenance_manifest.json"), "provenance");
  requireValue(provenance.schema === "msbd5017.semantic_provenance.v2" && provenance.cross_machine === "not_verified" && provenance.broadcast === "none", "provenance invalid: local evidence only");
  requireValue(Buffer.from(read("provenance_manifest.sha256")).equals(Buffer.from(`${sha256Bytes(read("provenance_manifest.json"))}\n`, "ascii")), "provenance SHA-256 sidecar mismatch");
  equal(Object.keys(files).sort(), expectedFiles.sort(), "package file inventory (325 required)");
  const plan = prepareTreePreview(treeInput, contract, expectedRoot, frozenReceipt);
  return {
    ...plan,
    mode: "offline-semantic-package-preview",
    package_validated: true,
    transaction_authorized: false,
    registration_ready: false,
    policy_sha256: SEMANTIC_POLICY_SHA256,
    validation: {
      ...plan.validation,
      external_proof_files: 64,
      canonical_records_normalized_csv_policy_sha_links: true,
      record_context_and_artifact_scope: true,
      normalized_csv_grammar_header_rows_dates_flags_events_finite_float6_positive_zero: true,
      canonical_semantic_manifest_tree_proofs: true,
      provenance_canonical_bytes_and_sidecar: true,
      inventory_files: 325,
      inventory_directories: 5,
      numeric_replay: "not_checked: no engine execution or metric/return/NAV/weight economic recomputation",
      shared_input_fingerprints: "not_checked: code/data digests are committed context; original input bytes are not in this package",
      provenance_authenticity: "not_verified: separate self-hash, not semantic commitment",
      source_manifest_order: "not_verified: package order checked internally, source v1 manifest not consumed",
      cross_machine: "not_verified",
      external_authorization_and_live_gates: "not_checked: offline",
    },
    warning: "Offline semantic package integrity only, NOT numeric replay or authorization. Registration remains disabled pending external authorization and live-chain gates. No transaction was signed or sent.",
  };
}

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

// Check every ancestor, including parents above the repository. Junctions and
// other reparse redirects are refused both by lstat and realpath identity.
function safeAbsolute(path: string): string {
  requireValue(isAbsolute(path) && !path.startsWith("\\\\") && !path.startsWith("//"), "explicit local absolute path required");
  const root = parse(path).root;
  const rawParts = path.slice(root.length).split(/[\\/]/);
  rawParts.forEach(safeComponent); // Before resolve: never erase traversal tokens.
  const target = resolve(path);
  let current = root;
  requireValue(!lstatSync(current).isSymbolicLink() && realpathSync(current) === current, "linked path ancestor refused");
  for (const [index, part] of rawParts.entries()) {
    current = resolve(current, part);
    const stat = lstatSync(current);
    requireValue(!stat.isSymbolicLink() && realpathSync(current) === current, "linked paths/junctions refused");
    requireValue(index === rawParts.length - 1 || stat.isDirectory(), "path parent must be directory");
    requireValue(stat.isDirectory() || (stat.isFile() && stat.nlink === 1), "nonregular device/hard-linked path refused");
  }
  return target;
}

function readSafeFile(path: string): Buffer {
  const target = safeAbsolute(path);
  const initial = lstatSync(target);
  requireValue(initial.isFile(), "package input must be a regular file");
  const fd = openSync(target, "r"); // Read-only; no creation or writes.
  try {
    const before = fstatSync(fd);
    requireValue(before.isFile() && before.nlink === 1 && before.dev === initial.dev && before.ino === initial.ino, "file changed or linked while opening");
    const bytes = readFileSync(fd);
    const after = fstatSync(fd);
    safeAbsolute(target);
    const final = lstatSync(target);
    requireValue(after.size === bytes.length && before.size === after.size && before.mtimeMs === after.mtimeMs && final.dev === after.dev && final.ino === after.ino && final.size === after.size && final.mtimeMs === after.mtimeMs, "package input changed during read");
    return bytes;
  } finally {
    closeSync(fd);
  }
}

function safeEvidenceFile(path: string): string {
  requireValue(isAbsolute(path), "MERKLE_TREE must be an explicit absolute path");
  const base = resolve(repoRoot, "audit_ext", "evidence");
  const target = resolve(path);
  const rel = relative(base, target);
  requireValue(rel.length > 0 && !rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel), "MERKLE_TREE must be inside audit_ext/evidence");
  requireValue(rel.split(sep).length >= 2 && basename(path) === "tree_v2.json", "MERKLE_TREE must name tree_v2.json in an explicit evidence subfolder");
  return safeAbsolute(path);
}

export function loadSemanticPackage(treePath: string): SemanticPackageInputs {
  const path = safeEvidenceFile(treePath);
  const base = dirname(path);
  const treeBytes = readSafeFile(path);
  const tree = validateTree(validateCanonicalCommitment(treeBytes, sha256Bytes(treeBytes)));
  const expected = new Set(["tree_v2.json", "semantic_policy.json", "semantic_manifest.json", "provenance_manifest.json", "provenance_manifest.sha256"]);
  for (const leaf of tree.leaves) {
    for (const name of [`records/${leaf.run_id}.json`, `records/${leaf.run_id}.sha256`, `sequences/daily/${leaf.run_id}.csv`, `sequences/logs/${leaf.run_id}.csv`, `proofs/${leaf.run_id}.proof.json`]) {
      safeRelative(name);
      expected.add(name);
    }
  }
  const files: Record<string, Uint8Array> = Object.create(null);
  const directories: string[] = [];
  function walk(directory: string): void {
    safeAbsolute(directory);
    for (const name of readdirSync(directory)) {
      safeComponent(name);
      const target = resolve(directory, name);
      safeAbsolute(target);
      const rel = relative(base, target).split(sep).join("/");
      const stat = lstatSync(target);
      if (stat.isDirectory()) {
        requireValue(PACKAGE_DIRS.includes(rel), `unexpected package directory: ${rel}`);
        directories.push(rel);
        walk(target);
      } else {
        requireValue(expected.has(rel), `unexpected package file: ${rel}`);
        files[rel] = readSafeFile(target);
      }
    }
  }
  walk(base);
  equal(Object.keys(files).sort(), [...expected].sort(), "package file inventory (325 required)");
  equal(directories.slice().sort(), PACKAGE_DIRS.slice().sort(), "package directory inventory");
  requireValue(Buffer.from(files["tree_v2.json"]).equals(treeBytes), "tree changed during package read");
  return { files, directories };
}

export function runPreview(env: { MERKLE_TREE?: string; MERKLE_CONTRACT?: string; EXPECTED_ROOT?: string }, args: readonly string[] = []) {
  requireValue(args.length === 0, "preview-only: no CLI flags or broadcast mode are supported");
  requireValue(env.MERKLE_TREE && env.MERKLE_CONTRACT && env.EXPECTED_ROOT, "explicit MERKLE_TREE, MERKLE_CONTRACT and EXPECTED_ROOT are required; no defaults");
  const inputs = loadSemanticPackage(env.MERKLE_TREE);
  // No receipt root/digest is used as a v2 commitment or expected-root default.
  const receipt = parseLocalJson(readSafeFile(resolve(repoRoot, "onchain", "deployments", "sepolia-merkle.json")));
  return { ...prepareSemanticPreview(inputs, env.MERKLE_CONTRACT, env.EXPECTED_ROOT, receipt), tree_path: resolve(env.MERKLE_TREE) };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    // Read only these non-secret, explicit inputs. Never load .env or RPC settings.
    const preview = runPreview({
      MERKLE_TREE: process.env.MERKLE_TREE,
      MERKLE_CONTRACT: process.env.MERKLE_CONTRACT,
      EXPECTED_ROOT: process.env.EXPECTED_ROOT,
    }, process.argv.slice(2));
    console.log(JSON.stringify(preview, null, 2));
  } catch (error) {
    console.error(`Offline preview refused: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
