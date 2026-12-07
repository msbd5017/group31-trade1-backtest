# Second-machine replay, macOS, 14 November 2026

Independent reproduction of the frozen audit bundle on a second physical computer. The replay was run from an offline copy of `audit_bundle_v3.zip`; no repository clone was used.

## Environment

- macOS 26.6.2 (25G83), arm64
- Python 3.12.4, NumPy 1.26.4, pandas 2.2.2, web3 7.16.0
- Node v22.22.2, npm 10.9.7

## Bundle

`audit_bundle_v3.zip` SHA-256 `bcb5160fc652110339982bffd061a94cdf8d86e40e24e87992a004c7418e5221`, identical to the published value.

## Results

| Check | Result |
| --- | --- |
| In-place replay (Check A) | 64 of 64 records passed; 6 of 6 tamper demonstrations detected |
| Manifest and calldata (Check B-1) | `8531dd…5692` matched the Sepolia transaction at block 12124523 |
| Registry state (Check B-2) | `exists` true, block 12125188, label `msbd5017.manifest.v1`, registrant `0xfc49…C350` |
| From-scratch regeneration (Check C) | 64 runs, 256 window results; all metrics identical at six decimal places |
| Rebuilt manifest (Check C) | `f11660b5f6cd5ac3b855ca7a292932a0f847e626094efd89466393da0dda27fd` |
| Contract tests (Check D) | 6 passing; local simulated register gas 93,962 |

## Byte-level difference

The rebuilt manifest is 36,468 bytes, the same size as the original, but differs in content:

- 11 of 64 record digests unchanged (all `buy_and_hold_SPY` runs, whose drawdown stays at zero)
- 53 of 64 record digests changed
- 25 of 128 CSV files byte-identical; 103 differ
- all 64 metric blocks identical (CAGR, Sharpe, maximum drawdown, turnover, Calmar)

The differences occur only in the `drawdown` column: negative zero (`-0.0000000000`) versus positive zero, and one unit in the tenth decimal place (1e-10). Metrics are stored as fixed-point text at six decimals and are unaffected; the CSVs print floating-point values directly. This is a cross-CPU/BLAS output difference, not a computation error.

## Interpretation

Numeric reproduction holds across platforms at the tolerance enforced by `verify_run.py` (1e-9) and at the published six-decimal precision. Byte-level reproduction holds on the same platform only. The on-chain digest commits to the exact bytes of the published artefact, so it fixes that artefact and its timing, not a platform-independent numerical fingerprint.

## Files

- `verify_mac.log` — environment, bundle hash, Check A, tamper output, Check B, Check D
- `regen_mac.log` — 64 regeneration lines, manifest mismatch and per-file diff summary
- `hardhat_test.log` — contract test output
- `MSBD5017_复现验收回执_macOS.docx` — acceptance record with the failing item explained
- `MSBD5017_Trade1_Reproduction_Guide_macOS_已填写.docx` — guide with the actual-result column completed
- `回传材料说明.md` — covering note from the second machine
- `replay_summary.json` — machine-readable summary

The files are copied unchanged from the second machine's return package.
