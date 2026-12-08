# Blockchain-Anchored Portfolio Backtesting

MSBD5017 Track–Trade, Topic 1. Group 31: WU XINYI, LI XINYA and XIONG SI.

The framework runs simulated portfolio strategies off-chain and commits their published records to Sepolia. Its purpose is integrity, reproducibility and reviewer due diligence, not a guarantee of profitability or correct market assumptions.

## Architecture and scope

```text
Frozen adjusted-close prices + experiment plan + engine
                         |
                         v
          Simulated strategies and execution
                         |
             daily CSV + full execution log
                         |
              canonical run records (64)
                   /             \
         manifest digest       SHA-256 Merkle tree
                   \             /
                Sepolia commitment registries
                         |
        local integrity + independent numerical replay
```

Six ETFs (SPY, QQQ, IWM, EFA, TLT, GLD) share 5,282 sessions from 2005-01-03 to 2025-12-30. The frozen batch has four strategies, four transaction-cost levels and four stop-loss variants: 64 runs, 128 CSVs and 256 reporting-window rows. Signals at close execute at the following close. Positions are long-only and unleveraged; cash earns zero. Execution is simulated, with no broker, wallet trading or real funds. Inverse-volatility allocation is not covariance-aware risk parity.

## Files

| Location | Role |
| --- | --- |
| `data/`, `experiment_config.json`, `engine/`, `strategies/` | Frozen shared inputs and engine |
| `results/records/`, `results/daily/`, `results/logs/` | Published byte-level evidence |
| `results/manifest_v1.json`, `results/audit_bundle_v3.zip` | Frozen batch commitment and archive |
| `merkle/tree_v1.json`, `merkle/proofs/` | Frozen 64-leaf tree and inclusion proofs |
| `onchain/contracts/`, `onchain/deployments/` | Solidity contracts and historical receipts |
| `audit_ext/` | Strict schema, typed replay, tamper matrix and local extensions |
| `audit_ext/evidence/` | Create-only reports, regenerated candidates and isolated experiments |
| `interim/evidence/macos_replay_2026-11-14/` | Historical independent macOS replay |

Historical output directories, receipts and the 16-file `records.CODE_FILES` fingerprint remain unchanged. New implementation fingerprints are recorded separately; an old Git HEAD alone does not identify uncommitted audit code.

## Runtime

The core numerical baseline is Python 3.12.4, NumPy 1.26.4 and pandas 2.2.2; the audit extension also requires Pydantic 2 and web3. Use Python 3.12 and Node.js 24. The existing author workspace continues to use `D:\VirtualEnvs\msbd5017\Scripts\python.exe` and its installed `onchain/node_modules/`; do not recreate or reinstall that frozen environment.

### Fresh reviewer installation

Clone the public repository, then run installation commands from its root:

```sh
git clone https://github.com/msbd5017/group31-trade1-backtest.git
cd group31-trade1-backtest
```

Create a new isolated environment outside the checkout, using an unused destination. On Windows, the Python 3.12 launcher must already be installed; the example keeps the environment on drive D:

```powershell
py -3.12 -m venv D:\VirtualEnvs\msbd5017-review
$py = 'D:\VirtualEnvs\msbd5017-review\Scripts\python.exe'
& $py -m pip install --no-cache-dir -r requirements.txt 'pydantic==2.14.3'
& $py -m pip check
```

On macOS/Linux with Python 3.12 installed:

```sh
python3.12 -m venv "$HOME/.venvs/msbd5017-review"
PY="$HOME/.venvs/msbd5017-review/bin/python"
"$PY" -m pip install --no-cache-dir -r requirements.txt 'pydantic==2.14.3'
"$PY" -m pip check
```

`requirements.txt` pins NumPy and pandas and includes web3; Pydantic is installed explicitly because the historical requirements file does not list it. The Pydantic version above matches the recorded acceptance environment.

### Offline smoke checks

Keep `$py` set to the reviewer interpreter above (or `"$PY"` on macOS/Linux). From the repository root in PowerShell:

```powershell
& $py -B -m audit_ext.regression --suite core
& $py -B merkle.py check
& $py -B build_stop_loss_comparison.py --check
```

Scratch defaults to `D:\tmp` on Windows and the native temporary directory on POSIX. Before running audits, ensure the scratch directory exists and is separate from the checkout (for example, `New-Item -ItemType Directory -Force D:\tmp | Out-Null`, or set `MSBD5017_AUDIT_TMP` to an existing empty directory outside the checkout).

## Offline audit and numerical replay

Original published files must match their byte hashes. Regenerated candidates are compared separately: six-place metric text must match, while finite sequence values use

```text
abs(saved - rebuilt) <= 1e-9 + 1e-9 * abs(rebuilt)
```

Dates, flags and risk-event tokens compare exactly. Nonfinite or missing sequence floats are rejected. The original engine's historical handling of metric signed zero and `nan` is preserved. JSON Schema exports identify runtime-only constraints; lexical schema checks do not open files or establish filesystem safety.

```powershell
& $py -B -m audit_ext original `
  --expected-manifest 8531dd814dc22c008042e030763faa19886fc8026e595767509b4a99b9515692 `
  --expected-root 10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5 `
  --trust-source '/path/to/external_pinned_commitments.txt'
& $py -B -m audit_ext.regression --suite all `
  --json evidence/tests_new.json --csv evidence/tests_new.csv
```

A trustworthy expected commitment comes from outside the package under review. `--trust-source` records a caller-selected external file containing the supplied commitment(s); neither an internal receipt nor an internal tree is an independent trust root. Full tamper-matrix acceptance includes the fixed-external-commitment contrast and therefore needs external values and their recorded source.

Retain a regenerated candidate without touching `results/`:

```powershell
& $py -B -m audit_ext.candidate --root (Get-Location).Path `
  --output evidence/candidate_new
& $py -B -m audit_ext compare `
  --candidate audit_ext/evidence/candidate_new
```

Candidates contain copied frozen code/data plus newly generated records and CSVs. Their Python files are not imported. This is local shared-engine replay, not independent-machine evidence.

## Semantic v2 prototype

The separate v2 policy commits strategy context, the frozen code/data fingerprints, all window metrics, the primary-window daily trace and the full-panel execution log. CSV decimal tokens are quantized directly with Decimal/ROUND_HALF_EVEN to six places; negative zero becomes positive zero. Only the exact legacy undefined metric `nan` becomes JSON null. Dates, flags and events stay exact. Source v1 hashes, environments and generation provenance are retained outside semantic leaves.

```powershell
& $py -B -m audit_ext.semantic build --root (Get-Location).Path `
  --source published --output audit_ext/evidence/semantic_published_new
& $py -B -m audit_ext.semantic build --root (Get-Location).Path `
  --source replay --output audit_ext/evidence/semantic_replay_new
& $py -B -m audit_ext.semantic check `
  --root audit_ext/evidence/semantic_published_new
& $py -B -m audit_ext.semantic compare `
  --left audit_ext/evidence/semantic_published_new `
  --right audit_ext/evidence/semantic_replay_new
```

Build outputs are new directories only. Checking independently recomputes normalized CSV bytes, record hashes, the complete tree and all external proofs. Six-place quantization is **not** tolerance equivalence: two values within the replay tolerance can straddle a rounding boundary and hash differently. Equal semantic roots therefore mean exact equality of the declared quantized scope, not equality of original CSV bytes or a general cross-platform guarantee. The independent macOS replay regenerated the candidate and semantic package from scratch: all 64 six-place metric comparisons match, both semantic packages produce the same declared-scope root, 103/128 CSV files and 64/64 raw records differ at the byte level as expected across platforms, and the receiver deliberately leaves `cross_machine` unset. That root is now registered on Sepolia (see below).

## Independent macOS acceptance procedure

Transfer the frozen code/data/results/tree/receipts plus the current `audit_ext` implementation, policies and schemas, without secret files or `node_modules`. The original archive alone predates these extensions. Use an existing isolated Python environment with the declared dependencies; record the actual interpreter and package versions.

```sh
PY=/absolute/path/to/existing/environment/bin/python
"$PY" -B -m audit_ext.regression --suite core
"$PY" -B -m audit_ext.candidate --root . --output evidence/candidate_mac_new
"$PY" -B -m audit_ext compare --candidate audit_ext/evidence/candidate_mac_new \
  --json evidence/compare_mac_new.json --csv evidence/compare_mac_new.csv
"$PY" -B -m audit_ext.semantic build --root . --source replay \
  --output audit_ext/evidence/semantic_mac_new
```

Return the generated Mac candidate, semantic package and reports, including their generation provenance. On either machine, check both complete semantic packages and compare their roots. Report a mismatch rather than weakening or changing the committed precision policy after seeing results. These commands were executed on the independent macOS replay package and the returned artifacts were re-verified on Windows; a Windows run does not by itself establish Mac acceptance.

## Isolated execution-lag sensitivity

```powershell
& $py -B -m audit_ext.execution_lag --output evidence/execution_lag_new
```

This compares lag 1 and lag 2 with no stop overlay, four strategies, four costs and four windows: 32 runs, 128 rows and 64 pairs. All declared outputs are retained. Differences are lag2 minus lag1; percentage metrics in CSVs are ratios. This is post-hoc descriptive analysis on previously examined data, not preregistration or a fresh unseen holdout.

## Compile and test contracts locally

The installed Qoder runtime provides Node without relying on shell PATH:

```powershell
$node = 'D:\Softwares\Qoder\Qoder.exe'
$env:ELECTRON_RUN_AS_NODE = '1'
Push-Location onchain
& $node node_modules/hardhat/dist/src/cli.js compile
& $node node_modules/hardhat/dist/src/cli.js --network hardhatMainnet test mocha --no-compile
& $node node_modules/typescript/bin/tsc --noEmit --allowImportingTsExtensions
Pop-Location
```

Compilation uses the pinned local Hardhat configuration (Solidity 0.8.34; optimization with 200 runs is enabled in the production profile). Tests deploy contracts only to local EDR, check append-only behavior and verify proof sets. Source compilation is not Sepolia deployment or explorer source verification.

Outside this desktop workspace, use an existing isolated Python environment with `requirements.txt` and Pydantic 2, plus Node.js 24. The equivalent contract commands from `onchain/` are:

```sh
npm ci
node node_modules/hardhat/dist/src/cli.js compile
node node_modules/hardhat/dist/src/cli.js --network hardhatMainnet test mocha --no-compile
node node_modules/typescript/bin/tsc --noEmit --allowImportingTsExtensions
```

The public snapshot includes the actual published semantic package required by the append test. Repeated local candidate/replay artifacts and the external handoff snapshot are not published; they can be regenerated using the commands above. The full local acceptance manifest inventories both published and local-only artifacts, so it is not an inventory of the public clone alone. Replace desktop-specific interpreter and external trust-source paths with reviewer-controlled paths; do not treat a repository-internal copy as an independent trust anchor.

## Offline semantic registration preview

The actual published-artifact semantic package can be checked again and encoded for the existing registry, without RPC, keys, file writes or broadcast:

```powershell
$env:ELECTRON_RUN_AS_NODE = '1'
$env:MERKLE_TREE = (Resolve-Path 'audit_ext/evidence/semantic_published_local_2026-12-04/tree_v2.json').Path
$env:MERKLE_CONTRACT = '0x2ccc1d9914b14299ec6b5916e6951056fd47c20a'
$env:EXPECTED_ROOT = '0xf6cfe013cc1bd19981cc3f4c90e28c95431a7f390013c1d2ec80bbe59161240f'
& $node onchain/scripts/register-merkle-root.ts
```

All three inputs must be explicit. The loader checks the exact 325-file/5-directory producer inventory, canonical policy and record hashes, actual normalized CSV grammar and digest links, all external proofs and the manifest. Links, junctions, devices, hardlinks and secret paths are refused. `package_validated: true` means offline package integrity only: numerical replay, original code/data authenticity, provenance authenticity and live chain state are separate checks. `registration_ready` and `transaction_authorized` remain false in the preview, and no broadcast mode exists.

The root was appended to the existing registry after a transaction-specific authorization: tx `0xa5cb35da81d0186fa720c00780d9dbb02037c98b3d87e96ad06e9b7561031c3b`, block 12268537, label `msbd5017.merkle.v2`, 64 leaves. `rootExists`, `getRoot` and all 64 on-chain `verifyInclusion` calls pass, and the v1 root remains present. The wallet executed it as an EIP-7702 smart-account batch: the authorized `registerRoot` call is nested and byte-identical, but gas (685,360) includes wrapper overhead and exceeds the plain authorization figure, while the paid fee stayed below the authorized maximum; the account also gained delegation code. Record: `onchain/deployments/sepolia-merkle-v2.json`.

## Existing deployment and authorization boundary

Sepolia chain ID: 11155111.

| Contract | Existing address |
| --- | --- |
| DigestRegistry | `0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E` |
| MerkleRegistry | `0x2ccc1d9914b14299ec6b5916e6951056fd47c20a` |

The frozen v1 root is `10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5`. Both registries are ownerless, nonupgradeable and append-only. No redeployment or replacement of v1 is needed. See [the independent deployment demonstration](onchain/README.md#independent-deployment-demonstration) for step-by-step deployment, registration and queries for both contracts on a local simulated chain, plus an optional new-Sepolia-deployment procedure that does not overwrite historical receipts. Deployment commands are not offline or read-only verification commands.

Read-only checks, requiring RPC connectivity but no private key:

```powershell
& $py -B onchain/verify_commitments.py
& $py -B onchain/verify_merkle.py `
  --expected-root 0x10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5 `
  --registry-address 0x2ccc1d9914b14299ec6b5916e6951056fd47c20a `
  --deploy-tx 0x0755730e1ac8cba5130d17e825d367ca5727ba1a0e19946678c7b72197211f6d `
  --register-tx 0x8d9c5c5621b2e06709dcbea8b0eaf6096e3d916e809d683b981a88dd9c350b05
```

`verifyInclusion` via `eth_call` sends no transaction and pays no transaction gas. Offline reports do not assert current chain state. Any new Sepolia transaction requires individual explicit authorization after reviewing its exact root/count/label/address and fees. Explorer source publication and GitHub visibility changes need separate authorization. No private keys, seed phrases, keystores or secret environment values are needed for local auditing.

## Public delivery

The repository is public at [GitHub](https://github.com/msbd5017/group31-trade1-backtest), published to `main` after credential-pattern checks of tracked files. The inherited uncommitted interim presentation and local-only duplicate output packages were not included. These checks are not a guarantee that every possible sensitive string is absent.

Both existing Sepolia contracts now display **Source Code Verified — Exact Match**:

- [DigestRegistry](https://sepolia.etherscan.io/address/0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E#code)
- [MerkleRegistry](https://sepolia.etherscan.io/address/0x2ccc1d9914b14299ec6b5916e6951056fd47c20a#code)

Verification used the prepared Standard JSON inputs, Solidity `v0.8.34+commit.80d5c536`, optimizer disabled, Osaka EVM and MIT license, with no constructor arguments. It published source/compiler information only: no redeployment, registration, signing or transaction occurred. Explorer bytecode matching is not a fresh audit of registry state or inclusion proofs. The independent Mac replay and the semantic v2 registration are complete; the registration required and received transaction-specific approval, and its receipt is recorded separately. The delivery record for source publication is `audit_ext/evidence/publication_2026-12-04.json`.

## Current local acceptance

The current implementation passed 236 Python tests (34 legacy and 202 extension), all 64 baseline replay checks, the 22-case tamper matrix, the retained 64-run candidate comparison and 30 local EDR contract tests. Both complete 64-record semantic packages have the same declared-scope root. The 32-run execution-lag experiment and local source-verification materials were separately checked. The full scope, actual invocations, source fingerprints and unverified work are recorded in [the local evidence index](audit_ext/evidence/README.md).

All 445 historically protected file hashes remain unchanged. Only the new root README, offline registration script and its tests were added within that protection scope; audit-extension source is separately fingerprinted. The historical protection baseline is preserved, and a new current baseline is stored separately. That offline acceptance run performed no new Sepolia transaction, source publication, commit or push; subsequent authorized public delivery is a separate phase.

## Evidence limits

The initial historical macOS replay matched all 64 runs' six-place metrics, while 103 of 128 CSV byte strings and 53 of 64 record hashes differed. It predates the Merkle and audit-extension work and does not validate them. A copied Windows output hashed on Mac is not independent execution. The later macOS replay repeated the pattern for the semantic scope: 64/64 metric comparisons matched and both semantic packages produced the same declared-scope root, while 103/128 CSV files and 64/64 record files remained byte-different. Commitments establish byte/declared-scope integrity and registration metadata; they do not prove calculation correctness, data quality, profitability, undisclosed experiment absence or permanent file availability.
