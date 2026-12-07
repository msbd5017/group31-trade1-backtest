# -*- coding: utf-8 -*-
"""读取已经下载好的复权收盘价，并按共同交易日对齐。"""

import os

import numpy as np
import pandas as pd

DEFAULT_TICKERS = ["SPY", "QQQ", "IWM", "EFA", "TLT", "GLD"]


def load_adj_close(data_dir: str, tickers: list[str] | None = None) -> pd.DataFrame:
    """每个标的一个 CSV，使用 Date 与 Adj Close，内连接成一张价格表。"""
    names = list(DEFAULT_TICKERS if tickers is None else tickers)
    frames = []
    if not names:
        raise ValueError("至少需要一个 ticker。")
    for ticker in names:
        path = os.path.join(data_dir, f"{ticker}.csv")
        df = pd.read_csv(path, usecols=["Date", "Adj Close"])
        df["Date"] = pd.to_datetime(df["Date"], errors="raise")
        if df["Date"].duplicated().any():
            raise ValueError(f"{ticker}.csv 存在重复日期。")
        values = df["Adj Close"].to_numpy(dtype=float)
        if not np.isfinite(values).all() or (values <= 0).any():
            raise ValueError(f"{ticker}.csv 的 Adj Close 必须为正且不能缺失。")
        series = df.set_index("Date")["Adj Close"].astype(float)
        series.name = ticker
        frames.append(series)
    prices = pd.concat(frames, axis=1, join="inner").sort_index()
    if prices.empty:
        raise ValueError("价格文件没有共同交易日。")
    return prices
