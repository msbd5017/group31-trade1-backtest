# -*- coding: utf-8 -*-
"""Build the interim report from verified result tables and figures."""

import json
from pathlib import Path

import pandas as pd
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
FIGURES = ROOT / "interim" / "figures"
OUTPUT = ROOT / "interim" / "MSBD5017_Trade1_Interim_Report.docx"

summary = pd.read_csv(RESULTS / "summary.csv")
comparison = pd.read_csv(RESULTS / "stop_loss_comparison.csv")
diagnostics = json.loads((ROOT / "interim" / "analysis" / "diagnostics.json").read_text(encoding="utf-8"))
strategies = ["buy_and_hold_SPY", "equal_weight_monthly", "tsmom_12m", "inverse_volatility"]
labels = {
    "buy_and_hold_SPY": "SPY buy-and-hold",
    "equal_weight_monthly": "Equal weight",
    "tsmom_12m": "Time-series momentum",
    "inverse_volatility": "Inverse volatility",
}

doc = Document()
section = doc.sections[0]
section.page_width = Mm(210)
section.page_height = Mm(297)
section.top_margin = Mm(20)
section.bottom_margin = Mm(20)
section.left_margin = Mm(22)
section.right_margin = Mm(22)
section.different_first_page_header_footer = True

styles = doc.styles
styles["Normal"].font.name = "Times New Roman"
styles["Normal"].font.size = Pt(10.5)
styles["Normal"].paragraph_format.space_after = Pt(6)
styles["Normal"].paragraph_format.line_spacing = 1.12
for name, size, color in [("Title", 24, "17365D"), ("Heading 1", 16, "17365D"), ("Heading 2", 12, "2F5597")]:
    styles[name].font.name = "Times New Roman"
    styles[name].font.size = Pt(size)
    styles[name].font.color.rgb = RGBColor.from_string(color)
    styles[name].font.bold = True
    styles[name].paragraph_format.keep_with_next = True
styles["Heading 1"].paragraph_format.space_before = Pt(12)
styles["Heading 1"].paragraph_format.space_after = Pt(6)
styles["Heading 2"].paragraph_format.space_before = Pt(9)
styles["Heading 2"].paragraph_format.space_after = Pt(4)

header = section.header.paragraphs[0]
header.text = "MSBD5017  |  Track – Trade, Topic 1  |  Interim Report"
header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
header.runs[0].font.size = Pt(8.5)
header.runs[0].font.color.rgb = RGBColor(100, 100, 100)
footer = section.footer.paragraphs[0]
footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
run = footer.add_run()
begin = OxmlElement("w:fldChar")
begin.set(qn("w:fldCharType"), "begin")
instr = OxmlElement("w:instrText")
instr.set(qn("xml:space"), "preserve")
instr.text = "PAGE"
end = OxmlElement("w:fldChar")
end.set(qn("w:fldCharType"), "end")
run._r.extend([begin, instr, end])

doc.core_properties.title = "Blockchain-Anchored Multi-Strategy Portfolio Back-testing and Execution Framework"
doc.core_properties.subject = "MSBD5017 Interim Project Report"
doc.core_properties.author = "LI XINYA; WU XINYI; XIONG SI"


def add_text(text, bold_lead=None):
    p = doc.add_paragraph()
    if bold_lead and text.startswith(bold_lead):
        p.add_run(bold_lead).bold = True
        p.add_run(text[len(bold_lead):])
    else:
        p.add_run(text)
    return p


def add_bullets(items):
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def shade(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def add_table(headers, rows, widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.autofit = True
    for i, text in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = str(text)
        shade(cell, "D9EAF7")
        for run in cell.paragraphs[0].runs:
            run.bold = True
            run.font.size = Pt(9)
    for row in rows:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = str(value)
            for run in cells[i].paragraphs[0].runs:
                run.font.size = Pt(9)
    if widths:
        for row in table.rows:
            for i, width in enumerate(widths):
                row.cells[i].width = Inches(width)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return table


def add_figure(filename, caption, width=6.55):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(FIGURES / filename), width=Inches(width))
    cap = doc.add_paragraph(caption)
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.runs[0].italic = True
    cap.runs[0].font.size = Pt(9)
    cap.paragraph_format.space_after = Pt(8)


def pct(value):
    return f"{value * 100:.2f}%"


def pp(value):
    return f"{value * 100:+.2f}"


for _ in range(3):
    doc.add_paragraph()
p = doc.add_paragraph("MSBD5017")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(16)
p.runs[0].font.bold = True
p.runs[0].font.color.rgb = RGBColor.from_string("2F5597")
p = doc.add_paragraph("Interim Project Report")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(18)
p.runs[0].font.bold = True
p = doc.add_paragraph("Blockchain-Anchored Multi-Strategy Portfolio\nBack-testing and Execution Framework")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.style = styles["Title"]
p = doc.add_paragraph("Track – Trade, Topic 1")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(13)
doc.add_paragraph()
add_table(["Team member", "Student ID"], [["LI, XINYA", "21322528"], ["WU, XINYI", "21316684"], ["XIONG, SI", "21312547"]], [2.8, 2.0])
p = doc.add_paragraph("November 2026")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(11)
doc.add_page_break()

doc.add_heading("Executive Summary", level=1)
add_text("This project investigates whether a conventional multi-strategy portfolio back-test can be made independently reproducible and tamper-evident by combining deterministic run records with blockchain-anchored SHA-256 digests. The primary research object is the audit framework, not the identification of a trading strategy with the highest in-sample return.")
add_text("The current implementation contains a daily long-only back-testing engine, three rule-based portfolio strategies and a SPY benchmark, transaction-cost and stop-loss experiments, canonical JSON records, data and code fingerprints, an independent reproduction script, a Sepolia anchoring script, ownerless commitment contracts and per-run Merkle inclusion proofs. Sixty-four experiment configurations have been run across four evaluation windows, producing 256 window-level result sets. All 64 records reproduce exactly in a fresh-directory process on the development machine, and an independent replay on a second physical computer reproduced every performance metric. Six types of in-memory tampering produce different digests.")
add_text("The financial results are deliberately treated as controlled test cases. Inverse volatility has the highest point-estimate baseline Sharpe ratio among the three portfolio rules, while time-series momentum has the lowest baseline drawdown; a paired block-bootstrap interval for the leading comparison, however, includes zero. Stop-loss overlays do not show a universal benefit: they sometimes reduce drawdowns, but can also reduce returns, increase turnover, deepen subsequent drawdowns, or sit out rebounds during the 20-session cooldown. The complete result set is committed by one confirmed Sepolia calldata transaction, and the same digest is registered in a deployed registry contract. A complementary Merkle root, registered on 17 November 2026, allows any one canonical run record to be proved against the public root with six sibling hashes. The independent replay on a second computer (macOS, Apple Silicon, 14 November 2026) matched all 64 record metrics and all 256 window results, but produced a different manifest digest because the daily CSV text differs in the last printed decimal and in the sign of negative zero; this limit is documented rather than hidden.")

doc.add_heading("1. Research Question and Scope", level=1)
doc.add_heading("1.1 Core research question", level=2)
add_text("When every back-test run is represented by a structured record whose cryptographic hash is anchored on a public blockchain, can a third party use the published code, frozen input data and on-chain digest to reproduce the reported results and detect post-hoc modification of the specification or metrics?")
doc.add_heading("1.2 Research boundaries", level=2)
add_bullets([
    "Daily, long-only portfolios without leverage, short selling, derivatives or intraday execution.",
    "Six liquid US ETFs: SPY, QQQ, IWM, EFA, TLT and GLD.",
    "Three portfolio rules: equal weight, 12-month time-series momentum and inverse-volatility weighting. SPY buy-and-hold is the external benchmark.",
    "Simulated rebalancing only; no brokerage connectivity, real capital, exchange order routing or mainnet deployment.",
    "Off-chain storage of full data, code, daily series and run records. The 32-byte manifest digest is published as calldata and as DigestRegistry state; a separate 32-byte Merkle root in MerkleRegistry commits the ordered record-file digests.",
    "The blockchain is used to establish the existence, integrity and set membership of run records, not to prove that the data are accurate, the code is correct or a strategy is profitable.",
])

doc.add_heading("2. Data and Experimental Protocol", level=1)
doc.add_heading("2.1 Data and evaluation windows", level=2)
add_text("The frozen input files contain Yahoo Finance dividend-adjusted daily closing prices. The aligned panel has 5,282 common trading sessions from 3 January 2005 to 30 December 2025. Data before 2014 provide signal warm-up history. The full descriptive evaluation window is 2014–2025, with 3,017 daily return observations.")
add_table(["Window", "Requested dates", "Role"], [
    ["Full", "2014-01-01 to 2025-12-31", "Descriptive full-sample results"],
    ["Development", "2014-01-01 to 2019-12-31", "Rule development and diagnostics"],
    ["Validation", "2020-01-01 to 2022-12-31", "Stress and robustness comparison"],
    ["Holdout", "2023-01-01 to 2025-12-31", "Final reserved evaluation"],
], [1.2, 2.4, 2.7])
add_text("All experiment configurations were defined in a single JSON plan before the stop-loss results were generated. The full factorial design covers four portfolios, four one-way cost assumptions (0, 5, 10 and 25 bp), and four stop-loss settings (off, 10%, 15% and 20%). This gives 64 runs and 256 window-level evaluations.")
doc.add_heading("2.2 Execution and accounting assumptions", level=2)
add_bullets([
    "A signal computed at the close of session t is executed at the close of session t+1. The new position begins earning returns in the following session.",
    "Holdings drift with asset returns between rebalances. Turnover is the sum of absolute differences between target and drifted weights.",
    "Transaction cost is deducted multiplicatively as turnover multiplied by the one-way cost rate. Stop-loss liquidation and re-entry also incur this cost.",
    "Uninvested weights are held as cash with a zero return. The Sharpe ratio uses a zero risk-free rate and annualises daily statistics by 252 sessions.",
    "Reported metrics include CAGR, annualised volatility, Sharpe ratio, maximum drawdown, annual turnover, average actual cash weight, Calmar ratio and stop-event counts.",
])

doc.add_heading("3. Strategy Definitions and System Design", level=1)
doc.add_heading("3.1 Portfolio rules", level=2)
add_table(["Portfolio", "Rule"], [
    ["Equal weight", "Each ETF receives 1/6 at inception and at each month-end signal."],
    ["Time-series momentum", "An ETF receives 1/6 when its 252-session return is positive; otherwise that allocation remains in cash."],
    ["Inverse volatility", "Weights are proportional to 1 divided by the 63-session standard deviation of daily returns and sum to one."],
    ["SPY benchmark", "Buy SPY at inception and hold without subsequent rebalancing."],
], [1.55, 4.95])
add_text("Inverse-volatility weighting is not full risk parity. It uses only each asset's own volatility and ignores the covariance matrix; full risk parity would instead target equal risk contributions while accounting for correlations.")
doc.add_heading("3.2 Audit workflow", level=2)
add_figure("verification_workflow.png", "Figure 1. Deterministic back-test, run-record hashing and independent verification workflow.")
add_text("Each run record stores the strategy and parameters, execution and stop-loss rules, cost assumption, evaluation windows, input-panel dimensions, per-file data fingerprint, code and configuration fingerprint, Python and package versions, and rounded performance metrics. JSON keys are sorted, separators are fixed and numeric metrics are stored as fixed-precision strings before SHA-256 hashing. The same digest can additionally be registered in an ownerless contract, which stores the registrant, block number and timestamp and rejects a second registration of the same digest.")

doc.add_heading("4. Baseline Results", level=1)
add_text("The baseline uses a one-day execution delay and a 5 bp one-way transaction cost, with no stop-loss. These results describe the fixed test cases and are not evidence of a universally superior investment strategy.")
baseline = summary[(summary["cost_bps"] == 5.0) & summary["stop_threshold"].isna() & (summary["window"] == "full")].set_index("strategy")
rows = []
for strategy in strategies:
    row = baseline.loc[strategy]
    rows.append([labels[strategy], pct(row["cagr"]), pct(row["volatility"]), f"{row['sharpe']:.3f}", pct(row["max_drawdown"]), f"{row['annual_turnover']:.2f}", pct(row["avg_cash"])])
add_table(["Portfolio", "CAGR", "Volatility", "Sharpe", "Max DD", "Turnover", "Cash"], rows, [1.45, 0.7, 0.75, 0.65, 0.75, 0.75, 0.65])
add_figure("baseline_nav.png", "Figure 2. Baseline NAV over the full descriptive window.")
add_text("SPY has the highest full-sample CAGR but also the deepest drawdown. Inverse volatility has the highest point-estimate Sharpe ratio among the three portfolio rules, but its paired difference from equal weight is not statistically separated in Section 7.5. Time-series momentum has the shallowest baseline drawdown and the lowest volatility, but its CAGR is substantially lower and its average cash allocation is approximately 29.35%.")
add_figure("baseline_drawdown.png", "Figure 3. Baseline drawdowns over the full descriptive window.")

doc.add_heading("5. Transaction-Cost Sensitivity", level=1)
add_figure("cost_sensitivity.png", "Figure 4. Full-sample CAGR under alternative one-way transaction costs.")
full = summary[(summary["window"] == "full") & summary["stop_threshold"].isna()]
pivot = full.pivot(index="strategy", columns="cost_bps", values="cagr")
cost_rows = [[labels[strategy], pp(pivot.loc[strategy, 25.0] - pivot.loc[strategy, 0.0])] for strategy in strategies]
add_table(["Portfolio", "CAGR change from 0 to 25 bp (percentage points)"], cost_rows, [2.0, 4.0])
add_text("The ordering of cost drag is consistent with turnover. Moving from zero to 25 bp reduces CAGR by approximately 0.09 percentage points for equal weight, 0.26 for inverse volatility and 0.38 for time-series momentum. The SPY benchmark is unchanged because its only purchase occurred before the 2014 evaluation window and the evaluation NAV is re-normalised at the window boundary.")

doc.add_heading("6. Stop-Loss Experiments", level=1)
doc.add_heading("6.1 Pre-specified overlay", level=2)
add_text("The overlay observes post-cost portfolio NAV at each close. A drawdown from the current investment-cycle peak that reaches the specified threshold generates a liquidation signal. The portfolio moves to cash at the next close, remains in cash for 20 complete trading sessions, and re-enters at the following close using the latest available strategy target. The high-water mark is reset after re-entry. Thresholds of 10%, 15% and 20% are reported without selecting a single winner.")
doc.add_heading("6.2 Paired results", level=2)
stop10 = comparison[(comparison["cost_bps"] == 5.0) & (comparison["stop_threshold"] == 0.10) & comparison["window"].isin(["validation", "holdout"])]
stop_rows = []
for strategy in strategies:
    validation = stop10[(stop10["strategy"] == strategy) & (stop10["window"] == "validation")].iloc[0]
    holdout = stop10[(stop10["strategy"] == strategy) & (stop10["window"] == "holdout")].iloc[0]
    stop_rows.append([labels[strategy], pp(validation["mdd_improvement"]), pp(validation["cagr_change"]), pp(holdout["mdd_improvement"]), pp(holdout["cagr_change"])])
add_table(["Portfolio", "Val. MDD improvement", "Val. CAGR change", "Holdout MDD improvement", "Holdout CAGR change"], stop_rows, [1.45, 1.25, 1.15, 1.35, 1.25])
add_text("Values are percentage-point changes relative to the same strategy, cost and window without a stop. Positive drawdown improvement means a shallower maximum drawdown; negative CAGR change means a return loss.")
add_figure("stop_loss_tradeoff.png", "Figure 5. Validation and holdout trade-offs for all stop-loss thresholds.", width=6.7)
add_text("The 10% stop improves both CAGR and maximum drawdown for SPY in the validation and holdout windows, but this pattern does not generalise to the portfolio rules. Equal weight loses return with little drawdown benefit. Time-series momentum and inverse volatility reduce validation drawdowns at a return cost, while their holdout drawdowns are almost unchanged and their holdout CAGRs are lower. In the full sample, the 15% and 20% overlays can deepen maximum drawdowns for equal weight, and the 15% overlay also deepens the inverse-volatility drawdown.")
add_text("The appropriate interim conclusion is therefore negative and methodologically useful: a stop-loss cannot be assumed to improve risk-adjusted performance. Its effect depends on the return path, re-entry rule, threshold, costs and evaluation window.")

doc.add_heading("7. Reproducibility and Blockchain Verification", level=1)
doc.add_heading("7.1 Completed checks", level=2)
add_table(["Check", "Current evidence", "Status"], [
    ["Engine accounting", "Hand-calculated paths for drift, costs, delayed execution, liquidation and re-entry", "Passed"],
    ["Strategy constraints", "Weight bounds, unchanged targets between decisions and truncation checks", "Passed"],
    ["Deterministic reproduction", "64 of 64 records recomputed field by field", "Passed"],
    ["Fresh-directory process", "64 of 64 records reproduced after copying the package to a new local directory", "Passed"],
    ["Tamper detection", "Metric, cost, data fingerprint, strategy parameter, execution-log commitment and stop-loss parameter changes", "All six detected"],
    ["Sepolia connectivity", "Read-only RPC returned chain ID 11155111", "Passed"],
    ["Manifest coverage", "One digest covers 64 records, 128 CSV artifacts, code and data fingerprints", "Passed"],
    ["Sepolia anchor", "Zero-value transaction 0x0cbd…6cfd at block 12124523; calldata and receipt verified", "Passed"],
    ["Registry deployment", "DigestRegistry at 0x139D…3F0E; runtime code byte-identical to the compiled artifact", "Passed"],
    ["Registry registration", "Digest 8531dd…5692 registered in block 12125188; exists and get verified", "Passed"],
    ["Strict commitment check", "Read-only script re-derives the digest, then checks the anchor input, deploy bytecode, register calldata, runtime code, the register event and get(digest) on a Sepolia archive RPC", "Passed"],
    ["Merkle inclusion proofs", "64 of 64 disk proofs pass locally and through verifyInclusion eth_call; a modified record fails its original proof", "Passed"],
    ["MerkleRegistry deployment", "Root 101203…7b87b5 registered at block 12155292; deployment and registration calldata, receipts, event and runtime code verified", "Passed"],
    ["Second-computer audit", "macOS arm64 replay of the frozen bundle on 14 November 2026: 64 of 64 records passed, 6 of 6 tamper cases detected", "Passed"],
    ["Cross-machine metric equality", "All 64 records and 256 window results identical at six decimal places to summary.csv", "Passed"],
    ["Cross-machine byte equality", "103 of 128 CSVs numerically equal but byte-different; rebuilt manifest f11660b5…27fd", "Not met"],
], [1.45, 4.15, 0.85])
doc.add_heading("7.2 Interpretation of the evidence", level=2)
add_text("The completed checks demonstrate deterministic recomputation and digest sensitivity within the current development environment. The manifest digest 8531dd…5692 is recorded in Sepolia transaction 0x0cbdbe4813ef47cddf95348f9535d431a8874fb768145193edd1a45c56ab6cfd, confirmed in block 12124523 with zero value and the digest as calldata. This establishes that the published package existed by that block. It does not independently establish the truth of Yahoo Finance prices, the correctness of the code, or the economic value of a strategy. The same digest is also stored in the DigestRegistry contract at 0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E, where exists and get answer directly from contract state, so a reader does not need to replay transaction input.")
add_text("The second-computer audit was completed on 14 November 2026 on macOS 26.6.2 (arm64) with Python 3.12.4, NumPy 1.26.4 and pandas 2.2.2, using an offline copy of the frozen bundle. The bundle hash matched the published value. In-place replay passed for all 64 records and detected all six tamper cases. A from-scratch regeneration of all 64 runs produced performance metrics and window results identical at six decimal places to the committed summary. The rebuilt manifest, however, is 36,468 bytes with digest f11660b5…27fd rather than 8531dd…5692, because 103 of the 128 CSV files differ in bytes: the drawdown column prints negative zero on one platform and positive zero on the other, and some values differ by one unit in the tenth decimal place.")
add_text("The evidence therefore supports two distinct levels of reproduction. Numeric reproduction, which is what the reported results depend on, holds across platforms to the 1e-9 tolerance enforced by the verification script and to six decimal places in the published metrics. Byte-level reproduction holds between runs on the same platform but not across CPU and linear-algebra implementations. The on-chain digest commits to the exact bytes of the published package, so it remains a valid timestamped commitment to that artefact; it is not a platform-independent fingerprint of the numerical results. The limitation is recorded in Section 8 and in the second-machine acceptance record rather than concealed by weakening the check.")
doc.add_heading("7.3 Deployed registry contract", level=2)
add_text("The calldata anchor proves that a transaction carrying the digest was included, but it does not offer a direct query. DigestRegistry stores the commitment in contract state instead. The contract has no owner, no fees and no upgrade path; a digest can be registered once, with the registrant, block number and timestamp bound permanently, and a second registration of the same digest reverts with a custom error.")
add_text("The contract was deployed to Sepolia in transaction 0xac8adf3df1d09730cccf024bc767548827108a84037185c78838ef3260cad33b (block 12125187, 4,845,716 gas) at address 0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E. The manifest digest 8531dd…5692 was then registered in transaction 0x171978015c652e279de779381706bb703f8f52d7841f479f4d6e44998e9e1477 (block 12125188, 352,022 gas) under the label msbd5017.manifest.v1. The registrant is 0xfc49…C350, the same account that sent the calldata anchor.")
add_text("The deployed runtime code is 3,000 bytes and matches the compiled artifact byte for byte. A read-only call returns exists(digest) equal to true, and get(digest) returns the registrant, block number and timestamp recorded in the receipt. The registry is economically heavier than the calldata anchor: one registration costs 352,022 gas against 17,048 for the anchor transaction, a factor of 20.6, and deployment adds a one-time 4,845,716 gas. Sepolia's current gas schedule priced state creation well above the local simulated chain, which reports 93,962 and 700,552 for the same bytecode; the on-chain values are the ones actually paid. The registry therefore adds queryable state and enforced uniqueness, not lower cost, and it records only the digest and its metadata rather than the truth of the underlying results.")
add_text("A separate read-only entry point, onchain/verify_commitments.py, makes the whole commitment chain fail-closed. It rebuilds the manifest from all 64 records and their 128 CSV artifacts, checks the anchor calldata, the deployment calldata against the compiled bytecode, the runtime code, the register calldata, the DigestRegistered event and get(digest), and exits non-zero on any mismatch. It selects a Sepolia archive endpoint that still serves the old receipts, reads no private key and sends no transaction.")
doc.add_heading("7.4 Per-run Merkle inclusion proofs", level=2)
add_text("The manifest digest commits the collection as a whole. The Merkle layer adds a complementary commitment over the same frozen run records: each leaf is the SHA-256 digest of one canonical record JSON in manifest order, and each parent is SHA-256(left || right) without pair sorting. The resulting 64-leaf, depth-six tree has root 10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5. A reviewer with a trusted root, one record, its index and six sibling hashes can prove that the record belongs to the committed collection without downloading the other 63 records. This proves membership of the record file, not the accuracy of its data, the correctness of the back-test or the profitability of the strategy.")
add_text("MerkleRegistry was deployed at 0x2ccc1d9914b14299ec6b5916e6951056fd47c20a in transaction 0x0755730e1ac8cba5130d17e825d367ca5727ba1a0e19946678c7b72197211f6d (block 12155290, 7,432,121 gas). The root was registered in transaction 0x8d9c5c5621b2e06709dcbea8b0eaf6096e3d916e809d683b981a88dd9c350b05 (block 12155292, 462,964 gas) under the label msbd5017.merkle.v1. All 64 disk proofs pass locally and all 64 verifyInclusion calls return true on Sepolia; a modified temporary record fails its original proof. The new deployment and registration are additive: the frozen records, manifest, calldata anchor and DigestRegistry entry remain unchanged.")
add_text("onchain/verify_merkle.py rebuilds the tree, checks every disk proof and the source-manifest digest, then verifies deployment and registration calldata and receipts, the RootRegistered event, runtime bytecode, getRoot state and every on-chain inclusion proof. The root, contract address and transaction hashes can also be pinned with command-line values saved independently of the working tree; a wrong external root fails before any chain read. These checks were run on the development machine on 18 November 2026 and were not part of the earlier 14 November second-machine replay.")
doc.add_heading("7.5 Post-hoc diagnostics on frozen outputs", level=2)
add_text("The diagnostics below read only the committed daily CSVs and summary table. They are post-hoc, are not part of the pre-registered 64-run grid, and do not change the manifest or any on-chain commitment.")
diag_base = {row["strategy"]: row for row in diagnostics["baseline"]}
diag_stop = {row["strategy"]: row for row in diagnostics["stop_loss_10pct"]}
diag_cost = {row["strategy"]: row for row in diagnostics["cost_drag"]}
diag_conc = {row["strategy"]: row for row in diagnostics["concentration"]}
diag_boot = {row["role"]: row for row in diagnostics["bootstrap"]}
diag_rows = []
for strategy in strategies:
    base = diag_base[strategy]
    stop = diag_stop[strategy]
    forward = "n/a" if stop["mean_forward_20_baseline"] is None else pct(stop["mean_forward_20_baseline"])
    positive = "n/a" if stop["share_forward_positive"] is None else f"{stop['share_forward_positive']:.0%}"
    diag_rows.append([
        labels[strategy],
        f"{base['annual_turnover']:.2f}",
        pct(base["avg_cash"]),
        str(stop["n_liquidations"]),
        forward,
        positive,
    ])
add_table(["Portfolio", "Turnover", "Avg cash", "10% stops", "Forward 20 sessions without stop", "Positive share"], diag_rows, [1.35, 0.65, 0.65, 0.65, 1.45, 0.75])
add_text("Cash exposure is a first-order difference. Time-series momentum holds 29.35% cash on average, so under the zero-cash-return convention its Sharpe ratio is not directly comparable with the fully invested rules. The 10% overlay triggers four times for momentum, six times for inverse volatility, eight times for equal weight and ten times for SPY over twelve years. For the three portfolio rules, the same strategy without the stop would have gained 3.65% to 4.07% on average, in cumulative 20-session terms, after those liquidation dates; the positive share is 88% for equal weight, 100% for momentum and 67% for inverse volatility. The cooldown therefore often sat out a rebound rather than avoiding a decline. SPY is the exception: its average forward return is only +0.13%, and the February 2020 liquidation avoided a 14% decline.")
add_text("Cost drag at 25 bp is -0.085, -0.377 and -0.258 percentage points for equal weight, momentum and inverse volatility, close to the turnover-implied -0.077, -0.355 and -0.235. Concentration is modest: inverse volatility's largest single-asset weight averages 22.3% and peaks at 29.4%, with no day above 40%, so a maximum-weight cap would not bind in this sample.")
primary = diag_boot["primary"]
add_text(f"The comparison shown as primary is inverse volatility minus equal weight at 5 bp; it was designated as the single primary comparison before the bootstrap, but because the point estimates had already been observed, it remains a post-hoc choice rather than a pre-registered test. The observed Sharpe difference is {primary['observed_difference']:+.3f} ({primary['observed_sharpe_left']:.3f} against {primary['observed_sharpe_right']:.3f}); the 95% circular block-bootstrap interval with 20-session blocks, 10,000 paired replications and seed 5017 is [{primary['ci95_low']:+.3f}, {primary['ci95_high']:+.3f}], with {primary['share_draws_positive']:.1%} of draws positive. Because the interval includes zero, the report treats the Sharpe ranking as a point estimate rather than a statistically separated result. The two secondary comparisons are descriptive and also include zero.")

doc.add_heading("8. Limitations", level=1)
add_bullets([
    "Adjusted-close execution is a transparent daily proxy rather than a full open, VWAP, bid–ask spread or market-impact model.",
    "Cash earns zero and the Sharpe ratio uses a zero risk-free rate; alternative cash-rate conventions may change comparisons, especially for time-series momentum.",
    "The six-ETF universe is fixed using currently liquid instruments and does not model historical universe selection or survivorship.",
    "The stop-loss grid creates multiple comparisons. One paired block-bootstrap interval is reported in Section 7.5; it is a post-hoc comparison, not a multiple-testing correction across the 64 runs, and the secondary comparisons are descriptive.",
    "Inverse volatility is only a simple risk-weighting baseline; it does not establish the performance of full covariance-based risk parity.",
    "Byte-level reproducibility depends on the platform: the macOS replay produced identical metrics but a different manifest digest (f11660b5…27fd) because CSV text differs in printed decimals and negative-zero signs. The v1 Merkle proofs likewise bind the original Windows record bytes, not regenerated macOS bytes.",
    "The on-chain commitments record only 32-byte digests and metadata; they establish existence, timing and set membership, not the accuracy of the underlying data or code.",
    "Sepolia's current gas schedule priced state creation well above the local simulated estimate, so the registries are economically heavier than the calldata anchor rather than cheaper.",
    "The deployed contract sources are not verified on the public explorer; the exact sources, ABIs and runtime-code comparisons are included in the package.",
])

doc.add_heading("9. Work Plan to the Final Report", level=1)
add_table(["Priority", "Task", "Expected output"], [
    ["1", "Decide whether to bind metrics in canonical fixed-point text so that the manifest digest is platform-independent, or to keep byte-level binding and state the platform scope explicitly", "Revised record and manifest specification, if adopted"],
    ["2", "Extend robustness checks beyond the single post-hoc bootstrap comparison without optimising for the holdout window", "Execution and stop-loss sensitivity tables"],
    ["3", "Consolidate figures, negative results, limitations and the second-machine evidence", "Final report and reproducible result package"],
], [0.65, 3.9, 2.0])
add_text("The second machine has already replayed all 64 records and independently re-checked the calldata anchor and DigestRegistry commitment available on 14 November 2026. The Merkle layer was added and verified separately on the development machine on 17–18 November. Full risk parity, additional execution models and agent-based automation remain optional extensions. They will not displace the final report and the resolution of the byte-level binding question, which are the central deliverables of this project.")

doc.add_heading("10. Interim Conclusion", level=1)
add_text("The project now has a functioning deterministic back-test and audit pipeline with a broad, pre-specified experiment set. The main engineering and methodological foundations are in place: delayed execution, drift-aware accounting, cost and stop-loss overlays, canonical records, code and data fingerprints, exact local reproduction and tamper detection. The audit trail now has three complementary on-chain commitment channels: a confirmed calldata anchor, an ownerless DigestRegistry holding the same manifest digest, and an ownerless MerkleRegistry supporting per-run inclusion proofs. They are complementary rather than independent witnesses because they commit related artifacts from the same account. The second machine re-checked the first two channels and reproduced all 64 records and all 256 window results at the reported precision, and detected all six tamper cases; the Merkle layer was verified separately on the development machine. The one remaining bound is byte-level: the same numbers printed on different hardware produce a different manifest digest, so the on-chain commitments fix the published artefact rather than a platform-independent number. The preliminary financial experiments show why result credibility should not be confused with favourable performance: several stop-loss configurations produce adverse or unstable outcomes, and all of these outcomes remain reproducible and auditable. The final stage will focus on the binding specification and the final report rather than expanding the strategy search.")

doc.add_heading("Appendix A. Reproduction Commands", level=1)
add_text("The experiment package uses Python 3.12.4, NumPy 1.26.4 and pandas 2.2.2 for the recorded runs. The core commands are:")
commands = [
    "python run_experiments.py",
    "python verify_run.py",
    "python build_stop_loss_comparison.py --check",
    "python manifest.py --tx 0x0cbdbe4813ef47cddf95348f9535d431a8874fb768145193edd1a45c56ab6cfd",
    "python onchain/verify_commitments.py",
    "python onchain/query_registry.py",
    "python merkle.py build",
    "python merkle.py prove-all",
    "python merkle.py check",
    "python merkle.py demo-tamper",
    "python onchain/verify_merkle.py --expected-root 0x10120357661d764684e5490ac63f47e5b870bc9b053b67b00e2ac5c7047b87b5 --registry-address 0x2ccc1d9914b14299ec6b5916e6951056fd47c20a --deploy-tx 0x0755730e1ac8cba5130d17e825d367ca5727ba1a0e19946678c7b72197211f6d --register-tx 0x8d9c5c5621b2e06709dcbea8b0eaf6096e3d916e809d683b981a88dd9c350b05",
    "cd onchain && npx hardhat test",
]
for command in commands:
    p = doc.add_paragraph()
    run = p.add_run(command)
    run.font.name = "Courier New"
    run.font.size = Pt(10)
add_text("The original commands regenerate the frozen experiment set, recompute records, check the derived stop-loss table and verify the calldata and DigestRegistry commitments. The Merkle commands rebuild the tree and all 64 proofs, check them locally, demonstrate tamper failure and verify the externally pinned Sepolia commitment. The final command runs all 13 contract tests on a local simulated chain. Verification is read-only: no private key is loaded and no transaction is broadcast.")
add_text("The second-machine audit on 14 November 2026 used the original reproduction and commitment commands available in its frozen offline bundle, preceded by a SHA-256 check of the bundle itself and followed by a full regeneration in a new directory. The later Merkle build, proof and verification commands were run on the development machine on 17–18 November and are not claimed as second-machine evidence. The second-machine logs, environment record and acceptance record are stored in interim/evidence/macos_replay_2026-11-14/.")

doc.add_heading("Appendix B. Result Package", level=1)
add_bullets([
    "64 canonical run-record JSON files and 64 SHA-256 sidecar files.",
    "64 primary-window daily CSV files and 64 full-panel log CSV files containing NAV, returns, drawdowns, turnover, rebalance flags, stop events, cash and asset weights.",
    "One 256-row window-level summary table and one paired stop-loss comparison table, plus a generator that rebuilds the comparison from summary.csv.",
    "A frozen experiment configuration, dependency specification, data and code fingerprints, verification script and Sepolia anchoring script.",
    "One all-experiment manifest digest, its confirmed Sepolia receipt and the verification commands.",
    "The DigestRegistry source, ABI, tests and deployment receipt with both Sepolia transactions, plus a fail-closed commitment verifier and a read-only query script for the registered digest.",
    "The 64-leaf Merkle tree, 64 per-run proof files, MerkleRegistry source, ABI and deployment receipt, plus Python and TypeScript proof checks and an externally pinnable read-only Sepolia verifier.",
    "The second-machine evidence: environment record, verification log, regeneration log, contract-test log, acceptance record and a summary JSON, all under interim/evidence/macos_replay_2026-11-14/.",
    "A derived post-hoc diagnostics script, JSON and Markdown table under interim/analysis/; these are not covered by the manifest and make no on-chain claim.",
])

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUTPUT)
print(OUTPUT)
