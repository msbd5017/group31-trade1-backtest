# -*- coding: utf-8 -*-
"""
下载 6 只美股 ETF 的日度行情数据（2005-01-01 ~ 2025-12-31），
每只 ETF 生成一个 CSV 文件，每行包含标准日线字段：
Date, Open, High, Low, Close, Adj Close, Volume

数据来源：Yahoo Finance v8 chart API（通过 requests 直接调用）
标的：SPY, QQQ, IWM, EFA, TLT, GLD
"""

import os
import sys
import time
import datetime

import pandas as pd
import requests

# ------------------------------------------------------------------
# 配置
# ------------------------------------------------------------------
WORKSPACE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(WORKSPACE, "data")
os.makedirs(DATA_DIR, exist_ok=True)

TICKERS = ["SPY", "QQQ", "IWM", "EFA", "TLT", "GLD"]
START_DATE = "2005-01-01"
END_DATE = "2025-12-31"

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}


def to_unix(date_str: str) -> int:
    """将 'YYYY-MM-DD' 转为 Unix 时间戳（秒）。"""
    dt = datetime.datetime.strptime(date_str, "%Y-%m-%d")
    return int(time.mktime(dt.timetuple()))


def download_one(ticker: str) -> pd.DataFrame:
    """下载单只标的的日度数据，返回含 Date/Open/High/Low/Close/Adj Close/Volume 的 DataFrame。"""
    period1 = to_unix(START_DATE)
    period2 = to_unix(END_DATE)
    url = (
        f"https://query1.finance.yahoo.com/v8/finance/chart/{ticker}"
        f"?period1={period1}&period2={period2}&interval=1d"
    )

    print(f"正在下载 {ticker} ...")
    resp = requests.get(url, headers=HEADERS, timeout=60)
    resp.raise_for_status()
    payload = resp.json()

    result = payload["chart"]["result"]
    if not result:
        err = payload["chart"].get("error")
        raise RuntimeError(f"{ticker} 接口返回错误: {err}")

    res = result[0]
    timestamps = res["timestamp"]
    quote = res["indicators"]["quote"][0]  # open/high/low/close/volume
    adjclose = res["indicators"]["adjclose"][0]["adjclose"]

    rows = []
    for i, ts in enumerate(timestamps):
        ac = adjclose[i]
        op = quote["open"][i]
        hi = quote["high"][i]
        lo = quote["low"][i]
        cl = quote["close"][i]
        vol = quote["volume"][i]
        # 跳过核心价格缺失的日子（如停牌）
        if cl is None or ac is None:
            continue
        date_str = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
        rows.append((date_str, op, hi, lo, cl, ac, vol))

    if not rows:
        raise RuntimeError(f"{ticker} 下载结果为空。")

    df = pd.DataFrame(
        rows,
        columns=["Date", "Open", "High", "Low", "Close", "Adj Close", "Volume"],
    )
    # 严格限制在 [2005-01-01, 2025-12-31] 区间内
    df = df[(df["Date"] >= START_DATE) & (df["Date"] <= END_DATE)]
    # 去重（同一日期只保留一条）并按日期升序
    df = df.drop_duplicates(subset="Date").sort_values("Date").reset_index(drop=True)
    return df


def main() -> int:
    failed = []
    for ticker in TICKERS:
        try:
            df = download_one(ticker)
            out_path = os.path.join(DATA_DIR, f"{ticker}.csv")
            df.to_csv(out_path, index=False)
            print(
                f"  {ticker}: {len(df)} 行, "
                f"{df['Date'].iloc[0]} ~ {df['Date'].iloc[-1]} -> {out_path}"
            )
        except Exception as e:
            print(f"  {ticker} 下载失败: {e}")
            failed.append(ticker)

    if failed:
        print(f"\n以下标的下载失败: {failed}")
        return 1
    print("\n全部下载完成。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
