# -*- coding: utf-8 -*-
"""Build the macOS second-machine reproduction guide as a Word document."""

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "interim" / "MSBD5017_Trade1_Reproduction_Guide_macOS.docx"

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


def set_style_fonts(style, latin, east, size=None, bold=None, color=None):
    style.font.name = latin
    if size is not None:
        style.font.size = Pt(size)
    if bold is not None:
        style.font.bold = bold
    if color is not None:
        style.font.color.rgb = RGBColor.from_string(color)
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), latin)
    rfonts.set(qn("w:hAnsi"), latin)
    rfonts.set(qn("w:eastAsia"), east)


set_style_fonts(styles["Normal"], "Times New Roman", "宋体", 10.5)
styles["Normal"].paragraph_format.space_after = Pt(6)
styles["Normal"].paragraph_format.line_spacing = 1.15

for name, size in [("Title", 22), ("Heading 1", 15), ("Heading 2", 11.5)]:
    set_style_fonts(styles[name], "Times New Roman", "宋体", size, True, "17365D")
    styles[name].paragraph_format.keep_with_next = True
styles["Heading 1"].paragraph_format.space_before = Pt(14)
styles["Heading 1"].paragraph_format.space_after = Pt(6)
styles["Heading 2"].paragraph_format.space_before = Pt(10)
styles["Heading 2"].paragraph_format.space_after = Pt(4)

header = section.header.paragraphs[0]
header.text = "MSBD5017  |  Trade 1  |  第二台设备独立复现说明（macOS）"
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

doc.core_properties.title = "MSBD5017 Trade 1 第二台设备独立复现说明（macOS）"
doc.core_properties.subject = "只读复现与链上承诺核对流程"
doc.core_properties.author = "MSBD5017 Trade 1"


def add_text(text, bold_lead=None, italic=False):
    p = doc.add_paragraph()
    if bold_lead and text.startswith(bold_lead):
        p.add_run(bold_lead).bold = True
        p.add_run(text[len(bold_lead):])
    else:
        run = p.add_run(text)
        run.italic = italic
    return p


def add_bullets(items):
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def shade(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def _row_properties(row, header=False):
    tr_pr = row._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:cantSplit"))
    if header:
        tr_pr.append(OxmlElement("w:tblHeader"))


def add_table(headers, rows, widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _row_properties(table.rows[0], header=True)
    for i, text in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = str(text)
        shade(cell, "D9EAF7")
        for run in cell.paragraphs[0].runs:
            run.bold = True
            run.font.size = Pt(9)
    for row in rows:
        added = table.add_row()
        _row_properties(added)
        cells = added.cells
        for i, value in enumerate(row):
            cells[i].text = str(value)
            for paragraph in cells[i].paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(9)
    if widths:
        for row in table.rows:
            for i, width in enumerate(widths):
                row.cells[i].width = Mm(width)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return table


def add_code(text, size=8.8):
    lines = text.split("\n")
    for index, line in enumerate(lines):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(0)
        pf.space_after = Pt(0)
        pf.left_indent = Mm(4)
        pf.line_spacing = 1.05
        pf.keep_with_next = index < len(lines) - 1
        p_pr = p._p.get_or_add_pPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:fill"), "F4F5F7")
        p_pr.append(shd)
        run = p.add_run(line if line else " ")
        run.font.name = "Courier New"
        run.font.size = Pt(size)
        rpr = run._r.get_or_add_rPr()
        rfonts = rpr.find(qn("w:rFonts"))
        if rfonts is None:
            rfonts = OxmlElement("w:rFonts")
            rpr.append(rfonts)
        rfonts.set(qn("w:eastAsia"), "宋体")
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.space_before = Pt(0)


def add_note(label, text):
    p = doc.add_paragraph()
    lead = p.add_run(label + "  ")
    lead.bold = True
    lead.font.color.rgb = RGBColor.from_string("9C3D00")
    p.add_run(text)


for _ in range(2):
    doc.add_paragraph()
p = doc.add_paragraph("MSBD5017")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(15)
p.runs[0].font.bold = True
p.runs[0].font.color.rgb = RGBColor.from_string("2F5597")
p = doc.add_paragraph("第二台设备独立复现说明")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.style = styles["Title"]
p = doc.add_paragraph("macOS · 只读审计与链上承诺核对")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(13)
p.runs[0].font.color.rgb = RGBColor.from_string("404040")
doc.add_paragraph()
add_table(
    ["项目", "内容"],
    [
        ["文档版本", "1.0（2026-11-14）"],
        ["交付包", "audit_bundle_v3.zip，299 个文件，24,575,503 字节"],
        ["交付包 SHA-256", "bcb5160f…8e5221"],
        ["审计对象", "64 份运行记录、128 个 CSV 产物、256 个窗口结果"],
        ["核心承诺", "manifest 摘要 8531dd81…5692"],
        ["目标系统", "macOS 12 及以上，Apple Silicon 或 Intel"],
        ["需要网络", "安装依赖、核对 Sepolia 链上交易时需要"],
        ["预计耗时", "约 15–30 分钟，含依赖下载"],
        ["不需要", "私钥、测试币、任何钱包操作、Git"],
    ],
    [38, 122],
)
p = doc.add_paragraph("本说明按顺序执行第 1–4 节即可完成核心审计；第 5、6 节为可选加强项。")
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.runs[0].font.size = Pt(9.5)
p.runs[0].italic = True
doc.add_page_break()

doc.add_heading("1. 审计目的与边界", level=1)
add_text("本流程用于在另一台独立计算机上核对：冻结的回测结果能否由同一份原始数据与代码逐项重算，以及公布的摘要是否与 Sepolia 上的两处承诺一致。核心结论只涉及可复现性与防篡改，不评价策略收益。")
add_text("审计能够证明的事项：")
add_bullets([
    "64 份运行记录中的策略参数、成本假设、窗口、数据与代码指纹、绩效指标，均可由包内文件重新计算并逐字段匹配。",
    "128 个逐日 CSV 产物可重放；字节不同时按 1e-9 容差比较，日期索引、持仓、调仓标记与风险事件完全一致。",
    "manifest 摘要与链上 calldata 交易、合约登记状态一致，说明该结果集合在锚定区块之前已经存在。",
    "对指标、成本、数据指纹、策略参数、日志承诺、止损参数的任何修改都会改变摘要。",
])
add_text("审计不能证明的事项：")
add_bullets([
    "Yahoo Finance 原始价格的准确性；本流程核对的是“数据未被改动”，不是“数据绝对正确”。",
    "回测代码与策略逻辑的经济价值；结果可复现不等于策略有效。",
    "合约源码已在区块浏览器完成源代码验证；本包提供源码、ABI 与运行时字节比对，但不依赖浏览器验证状态。",
])

doc.add_heading("2. 交付包与环境准备", level=1)
doc.add_heading("2.1 交付内容", level=2)
add_text("只需要传输一个文件：audit_bundle_v3.zip。包内已包含复现所需的全部输入与脚本，不包含 node_modules、报告文档或任何私钥。")
add_table(
    ["路径", "内容", "用途"],
    [
        ["data/", "6 个 ETF 的日线 CSV", "唯一的价格输入"],
        ["engine/", "回测引擎", "延迟执行、漂移、成本与止损核算"],
        ["strategies/", "4 个组合规则", "目标权重生成"],
        ["results/records/", "64 份 JSON 与 .sha256", "逐次运行的承诺"],
        ["results/daily/、results/logs/", "128 个 CSV", "逐日净值、持仓与事件"],
        ["results/manifest_v1.json", "全实验清单", "单一摘要的来源"],
        ["results/anchors/", "calldata 锚定回执", "第一处链上承诺"],
        ["onchain/", "合约、测试、ABI、部署回执、查询脚本", "第二处链上承诺"],
        ["run_experiments.py 等根目录脚本", "生成与校验入口", "第 3–5 节使用"],
        ["requirements.txt", "固定依赖版本", "环境一致性的前提"],
    ],
    [50, 66, 44],
)
doc.add_heading("2.2 传输与解压", level=2)
add_text("U 盘、网盘、文件传输工具均可，不需要克隆 Git 仓库。传输完成后先校验字节：")
add_code(
    "shasum -a 256 ~/Downloads/audit_bundle_v3.zip\n"
    "# 预期：bcb5160fc652110339982bffd061a94cdf8d86e40e24e87992a004c7418e5221\n"
    "\n"
    "unzip -q ~/Downloads/audit_bundle_v3.zip -d ~/msbd5017_audit\n"
    "cd ~/msbd5017_audit\n"
    "ls"
)
add_text("解压后根目录应出现 data、engine、strategies、results、onchain 五个目录，以及 anchor_sepolia.py、manifest.py、records.py、run_experiments.py、verify_run.py、requirements.txt 等文件。若网盘自动解压导致无法校验 zip，不能跳过外部承诺检查：第 3 节的指纹比对只能证明包内文件彼此自洽，无法证明它们就是当初公布的那一版。此时必须改用独立保存的原 manifest 摘要、原记录摘要或 Sepolia 交易哈希作为对照，否则本次核对只能算“本地自洽”，不能算“历史承诺已核对”。")
add_note("不要修改包内文件。", "文件字节本身是承诺的一部分：用 Excel 或 Numbers 打开并保存 CSV、用编辑器重存 Python 文件，都可能改变摘要并导致校验失败。")

doc.add_heading("2.3 安装 Python 3.12.4", level=2)
add_text("每份记录都写有 environment 字段，并参与逐字段比对。因此必须安装完全一致的 Python 3.12.4、NumPy 1.26.4 与 pandas 2.2.2，不能用其他补丁版本代替。")
add_text("从 python.org 下载 3.12.4 的 macOS 安装包（Universal2，Apple Silicon 与 Intel 通用）：")
add_code(
    "https://www.python.org/downloads/release/python-3124/\n"
    "\n"
    "python3.12 --version\n"
    "# 预期：Python 3.12.4"
)
add_text("如果提示找不到命令，可先关闭并重新打开终端；仍找不到时直接使用安装路径 /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12。")
doc.add_heading("2.4 创建虚拟环境并安装依赖", level=2)
add_code(
    "cd ~/msbd5017_audit\n"
    "python3.12 -m venv .venv\n"
    "source .venv/bin/activate\n"
    "python -m pip install --upgrade pip\n"
    "python -m pip install -r requirements.txt\n"
    "\n"
    "python -V\n"
    "python -m pip show numpy pandas | grep -E '^(Name|Version)'\n"
    "# 预期：Python 3.12.4；numpy 1.26.4；pandas 2.2.2"
)
add_text("之后每打开一个新终端，都需要先执行 source .venv/bin/activate 再运行后续命令。若 pip 报 SSL 证书错误，执行一次 /Applications/Python\\ 3.12/Install\\ Certificates.command。")
doc.add_heading("2.5 Node.js（仅第 6 节需要）", level=2)
add_text("合约测试需要 Node.js 22 或更高版本。可用官方安装包或 nvm 安装，然后确认：")
add_code("node -v\n# 预期：v22 或更高")

doc.add_heading("3. 检查 A：就地重算（必做）", level=1)
add_text("在包根目录运行 verify_run.py。它会用 data/ 的原始字节与当前代码，对每份记录重新执行回测，比较全部字段与两个 CSV 产物，并在内存中演示 6 类篡改。该命令只读，不写入任何文件。")
add_code(
    "cd ~/msbd5017_audit\n"
    "source .venv/bin/activate\n"
    "python verify_run.py | tee ~/verify_mac.log"
)
add_text("预期输出：")
add_bullets([
    "64 行“记录与日志复现通过”，每行附带该记录的 SHA-256。",
    "末尾 6 行篡改演示，全部为 MATCH=False。",
    "最后一行提示本地重算不等于历史真实性。",
    "退出码为 0。",
])
add_text("输出片段示例：")
add_code(
    "记录与日志复现通过  buy_and_hold_SPY__lag1__cost5p0000.json  49d7f231…75c8cb，仅本地校验\n"
    "…\n"
    "记录与日志复现通过  tsmom_12m__lag1__cost5p0000.json  2370baf3…5baa1，仅本地校验\n"
    "\n"
    "篡改演示：buy_and_hold_SPY__lag1__cost0p0000.json，正式文件未修改\n"
    "  绩效指标: MATCH=False  981a14f4…3109\n"
    "  成本参数: MATCH=False  2ecb74b7…0be37\n"
    "  数据指纹: MATCH=False  8a2b6065…ae175a\n"
    "  策略参数: MATCH=False  f11f30c8…87ead8\n"
    "  执行日志承诺: MATCH=False  736acab2…187d8a\n"
    "  止损参数: MATCH=False  279fab0f…05015b8"
)
add_text("注意：检查 A 的“复现通过”只说明包内记录与当前数据、代码彼此自洽，并能检测记录被单方面修改。若有人把整组实验（代码、数据、记录和摘要）一起替换成另一套自洽结果，本地重算仍会通过。只有把记录摘要与独立保存的原摘要或原 Sepolia 交易对照，才能识别这种整体替换。")
add_text("如果出现“重放数值一致（rtol/atol 1e-9），字节不同”的提示，说明重算结果与保存的 CSV 在浮点末位上存在跨平台差异，按既定规则属于通过；绩效指标以 6 位小数固定字符串存储，是否一致会严格比对。")

doc.add_heading("4. 检查 B：链上承诺核对（必做）", level=1)
doc.add_heading("4.1 calldata 锚定交易", level=2)
add_text("该命令先重建 manifest 并与包内保存的字节比较，再检查 Sepolia 交易的输入是否等于摘要、链 ID 是否为 11155111、交易是否成功确认。全过程只读。")
add_code(
    "TX=0x0cbdbe4813ef47cddf95348f9535d431a8874fb768145193edd1a45c56ab6cfd\n"
    "python manifest.py --tx \"$TX\" | tee -a ~/verify_mac.log"
)
add_text("预期输出：")
add_code(
    "manifest 校验通过  8531dd814dc22c008042e030763faa19886fc8026e595767509b4a99b9515692，链上已核对",
    size=8.2,
)
add_text("该交易位于区块 12124523，发送方为 0xfc49a3FFFF36c69Da6f081d6d1389a15Af54C350，金额为 0，32 字节摘要作为 calldata。")
doc.add_heading("4.2 合约登记状态", level=2)
add_text("同一摘要还登记在无所有者、不可升级的 DigestRegistry 合约中。下面的脚本从部署回执读取地址，通过 eth_call 查询 exists 与 get，不发送交易。")
add_code(
    "python onchain/query_registry.py | tee -a ~/verify_mac.log"
)
add_text("预期输出：")
add_code(
    "RPC       https://ethereum-sepolia-rpc.publicnode.com\n"
    "chain id  11155111\n"
    "digest    8531dd…5692\n"
    "calldata anchor  tx 0x0cbd…6cfd block 12124523\n"
    "deployment  0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E\n"
    "已登记\n"
    "registrant  0xfc49a3FFFF36c69Da6f081d6d1389a15Af54C350\n"
    "block       12125188\n"
    "timestamp   1794563508\n"
    "label       msbd5017.manifest.v1"
)
add_text("实际输出会在地址后注明来源文件 onchain/deployments/sepolia.json。")
add_note("RPC 备选。", "若默认公共节点不可用，可换用其他 Sepolia 端点：export SEPOLIA_RPC_URL=https://rpc.sepolia.org。链 ID 必须为 11155111，否则脚本会主动停止。")

doc.add_heading("5. 检查 C：从零重跑并重建承诺（建议）", level=1)
add_text("检查 A 证明“保存的记录可以被重算”，检查 C 进一步检验“原始数据与代码能否重新生成同一承诺”。这里有两层标准：数值级要求 64 份记录的指标与 256 个窗口结果一致；字节级要求重建的 manifest 摘要与公布值完全相同。同一平台通常两层都成立，跨平台则可能只在数值级成立，这不等于重算错误。本步骤必须在副本中进行，避免覆盖冻结文件。")
add_text("run_experiments.py 一旦检测到 results/anchors/ 中存在链上回执，就会拒绝运行，这是为了防止覆盖已冻结的结果。因此在副本中先把已生成的结果移到 frozen/，保留 manifest_v1.json 与 manifest_v1.sha256 原位作为对照。")
add_code(
    "cd ~\n"
    "cp -R msbd5017_audit msbd5017_regen\n"
    "cd msbd5017_regen\n"
    "mkdir -p frozen\n"
    "mv results/records results/daily results/logs frozen/\n"
    "mv results/anchors results/summary.csv frozen/\n"
    "\n"
    "python run_experiments.py | tee ~/regen_mac.log\n"
    "python manifest.py | tee -a ~/regen_mac.log"
)
add_text("预期输出：")
add_bullets([
    "逐行打印 64 次运行的 CAGR、Sharpe、最大回撤、止损次数与记录摘要。",
    "“已保存 64 次运行和 256 个窗口结果。”",
    "同一平台：最后一行“manifest 校验通过  8531dd81…5692”。",
    "macOS / Apple Silicon（2026-11-14 实测）：64 份记录的指标与 256 个窗口结果全部相同（六位小数），但 manifest 重建为“不一致”，重建摘要为 f11660b5…27fd，原摘要为 8531dd…5692。128 个 CSV 中 103 个逐字节不同，差异只在 drawdown 列的负零写法与第十位小数（1e-10）。",
])
add_text("本机参考耗时约 19 秒。manifest.py 会从新生成的记录、CSV 与 summary.csv 重建清单，并与包内保存的原文件做字节级比较。摘要一致说明重建结果与链上承诺在字节层面完全相同；摘要不同但指标一致，说明数值级复现成立，差异来自平台浮点输出。")
add_note("不要使用 --write。", "如果重建摘要与 8531dd…5692 不同，应作为审计发现记录并停止，不能用新摘要覆盖原承诺。若在第 5 节看到“不一致”，先核对 64 行指标是否与 summary.csv 相同，再按附录 B 的格式记录字节差异。")

doc.add_heading("6. 检查 D：合约测试（可选）", level=1)
add_text("该步骤在本地内存模拟链上运行 6 个合约测试，不连接 Sepolia，不读取私钥。首次编译会下载 solc 0.8.34。")
add_code(
    "cd ~/msbd5017_audit/onchain\n"
    "npm ci\n"
    "npx hardhat test"
)
add_text("预期输出：6 passing，并显示 register gas 为 93962。测试会读取 results/manifest_v1.sha256 与 results/anchors/manifest_v1.anchor.json，因此应在原始解压目录运行，不要在第 5 节的副本中运行。")

doc.add_heading("7. 结果记录与回传", level=1)
doc.add_heading("7.1 环境与输入记录", level=2)
add_code(
    "{\n"
    "  date\n"
    "  uname -m\n"
    "  sw_vers\n"
    "  python -V\n"
    "  python -m pip show numpy pandas | grep -E '^(Name|Version)'\n"
    "  shasum -a 256 ~/Downloads/audit_bundle_v3.zip\n"
    "} | tee -a ~/verify_mac.log"
)
doc.add_heading("7.2 验收清单", level=2)
add_text("逐项填写下表。第 1–7 项通过即可判定核心复现成立；第 8 项分数值级与字节级两层，第 9 项为可选加强项。任一项失败时，保留原始输出并停止后续步骤。")
add_table(
    ["序号", "检查项", "通过标准", "实际结果"],
    [
        ["1", "Python 版本", "3.12.4", ""],
        ["2", "依赖版本", "numpy 1.26.4、pandas 2.2.2", ""],
        ["3", "交付包摘要", "bcb5160f…8e5221", ""],
        ["4", "就地重算", "64 份记录全部通过", ""],
        ["5", "篡改检测", "6 类改动全部 MATCH=False", ""],
        ["6", "calldata 核对", "manifest 8531dd…5692，链上已核对", ""],
        ["7", "合约登记", "exists 为真，区块 12125188，标签正确", ""],
        ["8", "从零重跑", "64 份指标与 256 个窗口一致；同平台摘要应为 8531dd…5692，跨平台摘要可不同，须记录实际值", ""],
        ["9", "合约测试", "6 passing", ""],
    ],
    [12, 32, 70, 46],
)
add_text("第 8 项的判定依据是数值而非字节。2026-11-14 在 macOS 26.6.2（arm64）上的实测结果是：64 份记录的指标与 256 个窗口结果全部相同（六位小数），但重建摘要为 f11660b5…27fd，与原摘要 8531dd…5692 不同。原因是 drawdown 列的负零写法与第十位小数（1e-10），属于跨 CPU / BLAS 的浮点输出差异；记录中的指标使用定点六位小数，因此不受影响。这种差异应如实记录，不能通过修改包内文件或使用 --write 消除。")
doc.add_heading("7.3 回传材料", level=2)
add_text("回传 verify_mac.log；若执行第 5 节，再附上 regen_mac.log；若执行第 6 节，附上测试输出。日志中不应出现任何私钥或助记词，本流程也不需要这些信息。若第 8 项摘要不一致，在回传说明中同时给出重建摘要、原摘要、相同与不同的 CSV 数量以及指标是否全部一致。")

doc.add_heading("8. 常见问题", level=1)
add_table(
    ["现象", "原因与处理"],
    [
        ["提示 environment.python 保存值 3.12.4、重算值不同", "Python 版本不一致。重新用 python.org 的 3.12.4 建虚拟环境。"],
        ["提示 code 指纹不一致", "包内文件被改动或换行符变化。重新解压原始 zip，不要用编辑器保存 .py 文件。"],
        ["大量提示日志字节与记录承诺不一致", "同上，先确认代码与数据未被改动，再重新解压重跑。"],
        ["提示存在链上回执，不能覆盖已冻结的结果", "在原始目录直接运行了 run_experiments.py。改到副本，并先移走 results/records 等目录。"],
        ["重建 manifest 摘要与 8531dd…5692 不同", "跨平台浮点输出差异。先确认 64 行指标与 summary.csv 相同；若相同，属数值级通过、字节级不通过，记录实际摘要与差异数量，不要用 --write 覆盖。"],
        ["提示连上的不是 Sepolia", "RPC 端点不是 Sepolia。换回默认端点或设置 SEPOLIA_RPC_URL。"],
        ["出现重放数值一致的容差提示", "跨平台浮点末位差异，规则允许，不影响通过。"],
        ["pip 安装失败或证书错误", "运行 Install Certificates.command，并确认虚拟环境已激活。"],
        ["shasum 结果不符", "传输不完整或被自动解压。重新传输 zip。若确实无法恢复 zip，不能用包内指纹自行替代外部摘要；必须改与原 manifest 摘要或原 Sepolia 交易对照，否则只能声明“本地自洽”，不能声明“历史承诺已核对”。"],
    ],
    [62, 98],
)

doc.add_heading("附录 A  承诺摘要一览", level=1)
add_table(
    ["项目", "值"],
    [
        ["交付包 SHA-256", "bcb5160fc652110339982bffd061a94cdf8d86e40e24e87992a004c7418e5221"],
        ["manifest 摘要", "8531dd814dc22c008042e030763faa19886fc8026e595767509b4a99b9515692"],
        ["数据指纹", "2a05cdeca55ab97d49ae491907604c44f788df2c6a197449d0e56ccdd39f5640"],
        ["代码指纹", "1dbb8cdb9c1bb385b2f440eeb18c60be8ac91d3c068baa615adaebf7bdde8d51"],
        ["calldata 交易", "0x0cbdbe4813ef47cddf95348f9535d431a8874fb768145193edd1a45c56ab6cfd"],
        ["calldata 区块", "12124523"],
        ["DigestRegistry 地址", "0x139D8d14bFCFe5895cde818d0693bD946BaF3F0E"],
        ["部署交易 / 区块 / gas", "0xac8adf3df1d09730cccf024bc767548827108a84037185c78838ef3260cad33b / 12125187 / 4,845,716"],
        ["登记交易 / 区块 / gas", "0x171978015c652e279de779381706bb703f8f52d7841f479f4d6e44998e9e1477 / 12125188 / 352,022"],
        ["代表记录：SPY 买入持有", "49d7f23132fbb8fdd55864664f9505eb393603963c87633838ae8e22ca75c8cb"],
        ["代表记录：等权 + 10% 止损", "1390e971832531c6e34512fb0cfe206d969925cd650436a4e46c3608767e42ff"],
        ["代表记录：12 个月动量", "2370baf388e5f385f76330cc331a26530e218b25a629f37a22f0af01cc05baa1"],
    ],
    [55, 105],
)

doc.add_heading("附录 B  复现日志模板", level=1)
add_text("将下列内容保存为 ~/verify_mac.log，并在每一步后追加命令输出。")
add_code(
    "日期：\n"
    "机器架构：uname -m\n"
    "系统版本：sw_vers\n"
    "Python：3.12.4\n"
    "NumPy：1.26.4\n"
    "pandas：2.2.2\n"
    "交付包 SHA-256：\n"
    "\n"
    "检查 A：64 份记录通过 / 失败数量\n"
    "检查 A：6 类篡改是否全部 MATCH=False\n"
    "检查 B：manifest 摘要与链上核对结果\n"
    "检查 B：合约 exists / get 返回的 registrant、block、timestamp、label\n"
    "检查 C（可选）：重建后的 manifest 摘要\n"
    "检查 D（可选）：合约测试通过数量\n"
    "结论：通过 / 不通过（附失败项与原始输出）"
)

while doc.paragraphs and not doc.paragraphs[-1].text.strip():
    trailing = doc.paragraphs[-1]._element
    trailing.getparent().remove(trailing)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUTPUT)
print(f"saved {OUTPUT}  paragraphs={len(doc.paragraphs)}  tables={len(doc.tables)}")
