# Local evidence index

## Authoritative repaired-code acceptance

The 2026-12-04 local implementation passed its final acceptance. Frozen v1 results and historical chain receipts were not replaced. During that acceptance run, Git HEAD was `637bfb7ea6f313187bf955a586faf973b57bcfa1`; the implementation, then uncommitted, is identified by fingerprint `7f0f4820a29379a2337bff55526305ad0d6380739c744ba4046746d120298bcf`, not by Git HEAD alone.

| Evidence | Observed acceptance |
| --- | --- |
| `acceptance_tests_2026-12-04.json` and `.csv` | 34 legacy + 202 extension tests = 236; no failures, errors, skips or expected failures; protected inventory unchanged during execution |
| `acceptance_python_tests_2026-12-04.txt` | Retained actual regression transcript; an intentionally extreme finite-input test produces a NumPy overflow warning, while its failure diagnostic and JSON serialization checks pass |
| `acceptance_all_2026-12-04.json` and `.csv` | All 64 replay attempts, 128 CSVs, 64 proofs, three local receipt types and 22 tamper-matrix cases; all required checks pass with external manifest/root pins |
| `acceptance_compare_2026-12-04.json` and `.csv` | All 64 retained local candidates compared against the published baseline; all required checks pass |
| `acceptance_semantic_preview_2026-12-04.json` | Both complete semantic packages independently checked and compared; exact 325-file/5-directory offline producer preview; corrected no-emit TypeScript check; actual child invocations and final implementation provenance retained |
| `acceptance_hardhat_2026-12-04.txt` | 30 passing local EDR tests, including actual v1 and actual published semantic v2 appended to the same registry and 64 external proofs for each; no compilation or Sepolia call |
| `acceptance_materials_2026-12-04.json` | Reverified all experiment hashes, canonical strict records, typed CSVs, all summary fields, all paired differences, lag1 selected metrics against v1, and both cached contract source/artifact packages |
| `acceptance_protection_2026-12-04.json` | Final historical-baseline comparison: all 445 original hashes unchanged, no missing files, exactly three approved additions |
| `protection_current_2026-12-04.json` | New 448-file baseline after approved additions and final documentation edits; historical baseline remains intact |
| `acceptance_manifest_2026-12-04.json` | Local evidence inventory, report and artifact SHA-256 bindings, implementation/policy/schema fingerprints, frozen commitments, documentation hashes and explicit unverified scope |

The final consolidated manifest is a local integrity index, not a signed or chain-anchored attestation. Documentation is outside the implementation fingerprint; the root README's TypeScript flag was corrected after regression completed, and final documentation hashes are recorded separately. All acceptance reports retain their actual tested implementation snapshot.

The public GitHub delivery contains current source/policies/tests, repaired-code acceptance reports, the complete published semantic package, the complete execution-lag experiment and source-verification preparation. Duplicate candidate/replay packages, the external handoff snapshot and older unversioned reports remain local-only. Consequently, the local acceptance manifest includes files absent from a public clone; regenerate those outputs rather than assuming every local inventory path was published. Public-delivery wording was added after local acceptance, without rewriting its byte-bound reports or historical documentation hashes. Publication and current explorer status belong to a separate delivery phase, not the earlier offline acceptance claim.

## Audit coverage and precision

The repair adds strict summary-to-record relationships, exact headers and row identity, finite numeric input handling, explicitly undefined metric handling, local receipt chronology and distinct transaction checks, linked-path protection, portable scratch behavior and regression coverage. Typed CSV checks enforce real ordered dates, finite floats, exact flags and allowed events. Frozen file integrity remains byte-exact; regenerated numerical replay uses the declared reference-directed `rtol=atol=1e-9` rule, independently of file hashes.

Pydantic runtime validation and exported-schema assertions passed. A separate generic Draft 2020-12 JSON Schema validator was not installed or run; exported annotations identify runtime-only filesystem, lexical and cross-field constraints. No independent generic-validator acceptance is claimed.

## Verified execution-lag experiment

`execution_lag_local_2026-12-04/` contains the create-only plan, 32 records with sidecars, 64 raw CSVs, 128-row summary, 64-row paired comparison and generation provenance. `execution_lag_verification_2026-12-04.json` is the earlier concise verification record. The authoritative `acceptance_materials_2026-12-04.json` additionally retains final-source provenance and its actual verifier invocation. All 131 listed artifact hashes, 32 canonical strict records, 64 typed CSVs, 128 unique summary rows and 64 paired rows passed. Every lag1 strategy/cost/window selected metric matches frozen v1.

At 5 bp, full-window CAGR differences (lag2 minus lag1, percentage points) are 0.0000 for buy-and-hold SPY, -0.0312 for equal weight, -0.0132 for time-series momentum and -0.1159 for inverse volatility. These are post-hoc descriptive sensitivity results, not evidence of profitability, preregistration or fresh unseen holdout validation.

## Local replay and semantic packages

- `candidate_local_2026-12-04/`: 64 locally regenerated run records and both CSVs, copied frozen shared code/data, and `generation.json`. No candidate manifest, Merkle tree or chain claim. Complete cross-directory acceptance passed.
- `semantic_published_local_2026-12-04/`: normalized published-artifact package; complete build and independent checks passed.
- `semantic_replay_local_2026-12-04/`: normalized original shared-engine local replay package; complete build and independent checks passed.

Both semantic packages have root `f6cfe013cc1bd19981cc3f4c90e28c95431a7f390013c1d2ec80bbe59161240f`, with no mismatched record hashes. The fixed canonical policy digest is `955a27c5fc8076029e0eeba5f527c15d7845a0676464ddf5cb69be936c64c31a`. Each package contains 64 canonical records and sidecars, 128 normalized CSVs, a full depth-6 tree, 64 external proofs, a policy commitment and separate v1/provenance metadata: 325 files and five directories.

Equal quantized roots mean exact equality of the declared quantized scope, not original CSV bytes or all `rtol`/`atol`-close values being hash-identical. A rounding-boundary counterexample is tested. These are Windows local results, not a new Mac result or a registered root. Offline preview explicitly leaves numerical replay, original shared-input authenticity, provenance authenticity, transaction authorization and live chain state as separate checks.

## Source verification preparation and subsequent publication

`source_verification_local_2026-12-04/` contains exact standard-JSON compiler inputs extracted from existing cached build information and `preparation.json`. Both current source files, ABIs, creation bytecode and runtime bytecode match cached outputs and artifacts. The observed compiler is 0.8.34+commit.80d5c536, EVM Osaka, optimizer disabled in these default-profile artifacts, with empty constructor arguments. At local acceptance, compilation, live deployed-bytecode comparison and explorer submission had not been performed.

The earlier preparation report's invocation field used a descriptive module label, not an executable module. The final materials acceptance records the actual one-shot re-verification invocation and correct scope; the earlier file is preserved rather than silently rewritten.

In the separately authorized delivery phase, both prepared inputs were uploaded to Etherscan and both existing contract address pages displayed **Source Code Verified — Exact Match**, with the same compiler, disabled optimizer, Osaka EVM and MIT license. `publication_2026-12-04.json` records the observed pages, input digests and public GitHub status. Technical delivery commit `2dddd57` was pushed and the repository made public. This was source publication only, with no new chain transaction or v1 replacement; it does not establish fresh registry-state or inclusion-proof acceptance.

## Historical evidence and frozen protection

The unversioned `original_audit.*`, `compare_local_regenerated.*`, `tests_legacy.*`, `tests_core.*`, `tests_validation.*`, `tests_matrix.*`, `tamper_matrix.*` and historical `_final` variants predate the repair set. They describe their own implementation snapshot, not acceptance of later changes, and are retained.

`protection_before.json` is the historical 445-file baseline. The only approved additions relative to it are `README.md`, `onchain/scripts/register-merkle-root.ts` and `onchain/test/MerkleAppend.ts`. Every original hash remains unchanged. `audit_ext/`, dependencies and secret names are excluded by the documented protection scope; implementation fingerprints separately bind audit-extension source. The new current baseline does not replace or weaken historical protection.

`acceptance_external_trust_source_2026-12-04.txt` preserves the exact external handoff bytes used by both pin-based reports, SHA-256 `33909beb720843601db6269c743a5b2bc4092935fd4e966084b944d676c94110`. The live handoff was subsequently updated. This internal copy documents historical source bytes but is not itself an independent trust anchor. Caller-selected authority is not established merely by recording or copying a file.

## Outstanding scope

At the time of local acceptance, new independent macOS replay, current live Sepolia state, v2 registration, explorer source publication and public GitHub delivery were outside the completed scope. Public GitHub delivery and both explorer source verifications have since been completed in a separately authorized phase; the earlier reports are not rewritten to imply those actions occurred during offline testing. The new Mac execution, fresh registry-state/proof checks and the semantic v2 registration were completed on 2026-12-04, with evidence kept outside this repository in `final_reproduction/mac_returns/` and `final_reproduction/chain_checks_2026-12-04/`; the single registration transaction was separately authorized, and its wallet wrapper deviation is recorded there. PPT has not been prepared or submitted; the user's latest deadline clarification is the evening of 2026-12-04, with no exact time supplied. Member-specific contributions for individual reports remain unconfirmed. The offline acceptance workflow read no secret, signed or sent no transaction, published no source and performed no commit or push.
