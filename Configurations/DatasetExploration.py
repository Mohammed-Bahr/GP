#!/usr/bin/env python3
"""
explore_dataset.py
==================

A friendly, one-command explorer for the CICIDS2017 CSV files in `Dataset/`.

It answers the questions you usually ask before training a model:

    1. How big is the data, and how clean is it?      (rows, NaNs, infs, duplicates)
    2. What classes do we have, and how imbalanced?   (counts, shares, per-file split)
    3. What do the features look like?                (distributions, ranges, correlation)
    4. Which features actually separate the classes?  (random-forest importance, PCA)
    5. Which features are weird / constant / broken?  (quality report)

Everything is written to `reports/eda/` as PNG figures plus a single
`report.html` you can open in a browser.

Usage
-----
    python3 explore_dataset.py                        # defaults, ~2-4 min
    python3 explore_dataset.py --sample 60000         # faster / lighter
    python3 explore_dataset.py --data-dir Dataset --outdir reports/eda

Only numpy / pandas / matplotlib / seaborn / scikit-learn are required.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
import time
import warnings
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless: write PNGs, never open a window

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from matplotlib.ticker import FuncFormatter

warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=RuntimeWarning)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

LABEL_COL = "Label"

# Friendly, plain-English names for the features that matter most.
# Used in plot titles and in the glossary of the HTML report.
FEATURE_GLOSSARY = {
    "Destination Port": "Port the flow is aimed at (443 = HTTPS, 80 = HTTP, 22 = SSH ...)",
    "Flow Duration": "How long the flow lasted, in microseconds",
    "Total Fwd Packets": "Packets sent from client to server",
    "Total Backward Packets": "Packets sent from server back to client",
    "Total Length of Fwd Packets": "Total bytes sent client -> server",
    "Total Length of Bwd Packets": "Total bytes sent server -> client",
    "Flow Bytes/s": "Throughput of the flow (bytes per second)",
    "Flow Packets/s": "Packet rate of the flow (packets per second)",
    "Flow IAT Mean": "Average gap between two packets (inter-arrival time)",
    "Flow IAT Std": "Variation in the gaps between packets",
    "Fwd Packet Length Mean": "Average size of client -> server packets",
    "Bwd Packet Length Mean": "Average size of server -> client packets",
    "Packet Length Mean": "Average packet size in the flow",
    "Average Packet Size": "Average bytes per packet",
    "SYN Flag Count": "Number of TCP SYN flags (connection attempts)",
    "ACK Flag Count": "Number of TCP ACK flags",
    "PSH Flag Count": "Number of TCP PSH flags (push data immediately)",
    "RST Flag Count": "Number of TCP RST flags (connection resets)",
    "FIN Flag Count": "Number of TCP FIN flags (normal connection close)",
    "Down/Up Ratio": "Download / upload ratio of the flow",
    "Init_Win_bytes_forward": "Initial TCP window size advertised by the client",
    "Init_Win_bytes_backward": "Initial TCP window size advertised by the server",
    "Active Mean": "Average time the flow was active before going idle",
    "Idle Mean": "Average time the flow stayed idle",
    "Subflow Fwd Bytes": "Bytes carried by client -> server sub-flows",
    "min_seg_size_forward": "Smallest TCP segment size seen from the client",
}

# Short explanation shown on each figure (also reused in the HTML report).
FIGURE_NOTES = {
    "01_class_distribution.png": "How many network flows exist per label. Note the log scale: Benign dominates by orders of magnitude.",
    "02_class_by_file.png": "What share of each capture file belongs to each class. A class living in one file can leak into train/test splits.",
    "03_data_quality.png": "Columns with missing or infinite values. These must be imputed or dropped before training.",
    "04_feature_distributions.png": "Shape of the main numeric features (clipped to the 1st-99th percentile so outliers don't hide the shape).",
    "05_boxplots_by_class.png": "How a handful of key features differ between Benign traffic and each attack family.",
    "06_correlation_heatmap.png": "Redundant features: dark red/blue pairs carry almost the same information.",
    "07_feature_importance.png": "Which features a Random Forest uses most to tell Benign from Attack, and to tell classes apart.",
    "08_pca_scatter.png": "All features squashed into 2 dimensions. Well-separated clouds mean the classes are easy to distinguish.",
    "09_class_profile.png": "Average feature value per class (z-scored). Bright cells = that class is unusual for that feature.",
}

FIGURE_TITLES = {
    "01_class_distribution.png": "Class distribution",
    "02_class_by_file.png": "Class distribution per capture file",
    "03_data_quality.png": "Data quality",
    "04_feature_distributions.png": "Feature shapes",
    "05_boxplots_by_class.png": "Key features per class",
    "06_correlation_heatmap.png": "Feature correlation",
    "07_feature_importance.png": "Which features matter",
    "08_pca_scatter.png": "PCA: can the classes be separated?",
    "09_class_profile.png": "Attack signatures",
}

PALETTE = [
    "#4C72B0", "#DD8452", "#55A868", "#C44E52", "#8172B3",
    "#937860", "#DA8BC3", "#8C8C8C", "#CCB974", "#64B5CD",
    "#B07AA1", "#FF9DA7", "#9C755F", "#BAB0AC", "#59A14F",
]

BENIGN = "BENIGN"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def human_int(n: float) -> str:
    """1234567 -> '1.23M' (keeps big numbers readable on a slide)."""
    n = float(n)
    for unit, div, fmt in (("B", 1e9, ".2f"), ("M", 1e6, ".2f"), ("K", 1e3, ".1f")):
        if abs(n) >= div:
            return f"{n / div:{fmt}}{unit}"
    return f"{n:.0f}"


def normalize_columns(columns) -> list[str]:
    """CICIDS headers are messy: leading spaces, doubles, a duplicated name."""
    seen: dict[str, int] = {}
    clean: list[str] = []
    for raw in columns:
        name = " ".join(str(raw).split())  # strip + collapse inner whitespace
        if name in seen:
            seen[name] += 1
            name = f"{name}.{seen[name]}"
        else:
            seen[name] = 0
        clean.append(name)
    return clean


def clean_label(value: str) -> str:Intent
    """'Web Attack \x96 Brute Force' -> 'Web Attack - Brute Force'."""
    text = str(value).replace("\ufffd", "-").replace("\x96", "-").replace("\u2013", "-")
    text = " ".join(text.split())
    return text if text else "Unknown"


def display_name(label: str) -> str:
    """BENIGN -> Benign, DDoS -> DDoS, 'Web Attack - XSS' stays readable."""
    return "Benign" if label.upper() == BENIGN else label


def ordered_labels(counts: pd.Series) -> list[str]:
    """Benign first, then attacks from most to least frequent."""
    labels = list(counts.index)
    benign = [l for l in labels if l.upper() == BENIGN]
    attacks = sorted([l for l in labels if l.upper() != BENIGN], key=lambda l: -counts[l])
    return benign + attacks


def class_colors(labels: list[str]) -> dict[str, str]:
    colors = {}
    attack_i = 0
    for label in labels:
        if label.upper() == BENIGN:
            colors[label] = "#8C8C8C"  # neutral grey for normal traffic
        else:
            colors[label] = PALETTE[attack_i % len(PALETTE)]
            attack_i += 1
    return colors


def style_axes(ax, title: str, subtitle: str | None = None):
    """Title + subtitle placed above the axes in *points*, so they never overlap."""
    ax.annotate(
        title, xy=(0, 1), xycoords="axes fraction",
        xytext=(0, 27 if subtitle else 9), textcoords="offset points",
        fontsize=13, fontweight="bold", ha="left", va="bottom", color="#1f2430",
    )
    if subtitle:
        ax.annotate(
            subtitle, xy=(0, 1), xycoords="axes fraction",
            xytext=(0, 9), textcoords="offset points",
            fontsize=9, ha="left", va="bottom", color="#555555",
        )


def save(fig, outdir: Path, name: str) -> Path:
    path = outdir / name
    fig.savefig(path, dpi=140, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"  saved {path.name}")
    return path


# ---------------------------------------------------------------------------
# Loading & profiling
# ---------------------------------------------------------------------------

def read_header(path: Path) -> list[str]:
    return normalize_columns(pd.read_csv(path, nrows=0, encoding="utf-8", encoding_errors="replace").columns)


def load_csv(path: Path, columns: list[str]) -> pd.DataFrame:
    """Read one CSV with compact dtypes (float32 keeps 2.8M rows manageable)."""
    dtypes = {c: np.float32 for c in columns if c != LABEL_COL}
    df = pd.read_csv(
        path,
        encoding="utf-8",
        encoding_errors="replace",  # a few labels contain U+FFFD already
        dtype=dtypes,
        low_memory=False,
        na_values=["", " ", "NaN", "nan"],
        keep_default_na=True,
    )
    df.columns = columns
    if LABEL_COL in df.columns:
        df[LABEL_COL] = df[LABEL_COL].map(clean_label)
    return df


def profile_dataset(paths: list[Path], sample_size: int, cap_per_label_file: int,
                    seed: int) -> dict:
    """One pass over every file: quality stats + a stratified sample."""
    print("\n[1/3] Profiling files and drawing a stratified sample ...")
    rng = np.random.default_rng(seed)

    file_rows: dict[str, int] = {}
    file_cols: dict[str, int] = {}
    label_counts = pd.Series(dtype="int64")
    file_label_counts: dict[str, pd.Series] = {}
    missing = pd.Series(dtype="int64")
    infinite = pd.Series(dtype="int64")
    duplicates = 0
    numeric_cols: list[str] = []

    # running numeric moments (float64 accumulators, float32 storage)
    n_obs: dict[str, float] = {}
    s1: dict[str, float] = {}
    s2: dict[str, float] = {}
    vmin: dict[str, float] = {}
    vmax: dict[str, float] = {}
    zeros: dict[str, float] = {}
    negatives: dict[str, float] = {}

    reservoirs: dict[str, list[pd.DataFrame]] = {}

    for path in paths:
        t0 = time.time()
        cols = read_header(path)
        df = load_csv(path, cols)
        df["file"] = path.name
        numeric_cols = [c for c in cols if c != LABEL_COL]

        file_rows[path.name] = len(df)
        file_cols[path.name] = len(cols)

        counts = df[LABEL_COL].value_counts()
        label_counts = label_counts.add(counts, fill_value=0).astype("int64")
        file_label_counts[path.name] = counts

        miss = df.isna().sum()
        missing = missing.add(miss, fill_value=0).astype("int64")

        num = df[numeric_cols].to_numpy(dtype=np.float32, copy=True)
        inf_mask = np.isinf(num)
        infinite = infinite.add(
            pd.Series(inf_mask.sum(axis=0), index=numeric_cols), fill_value=0
        ).astype("int64")
        num[inf_mask] = np.nan

        duplicates += int(df.duplicated().sum())

        for j, col in enumerate(numeric_cols):
            col_data = num[:, j]
            valid = col_data[~np.isnan(col_data)].astype(np.float64)
            if valid.size == 0:
                continue
            n_obs[col] = n_obs.get(col, 0.0) + valid.size
            s1[col] = s1.get(col, 0.0) + valid.sum()
            s2[col] = s2.get(col, 0.0) + np.square(valid).sum()
            vmin[col] = min(vmin.get(col, np.inf), float(valid.min()))
            vmax[col] = max(vmax.get(col, -np.inf), float(valid.max()))
            zeros[col] = zeros.get(col, 0.0) + float((valid == 0).sum())
            negatives[col] = negatives.get(col, 0.0) + float((valid < 0).sum())

        # Stratified reservoir: keep up to cap_per_label_file rows per label.
        for label, group in df.groupby(LABEL_COL, sort=False):
            take = min(len(group), cap_per_label_file)
            if take == len(group):
                picked = group
            else:
                idx = rng.choice(len(group), size=take, replace=False)
                picked = group.iloc[np.sort(idx)]
            reservoirs.setdefault(label, []).append(picked)

        print(f"  {path.name:<58} {human_int(len(df)):>7} rows  ({time.time()-t0:4.1f}s)")
        del df, num

    # ---- combine reservoirs, then subsample each class to its fair share ----
    total_rows = int(sum(file_rows.values()))
    sample_parts = []
    for label, parts in reservoirs.items():
        pool = pd.concat(parts, ignore_index=True)
        share = label_counts[label] / total_rows
        target = int(round(sample_size * share))
        target = max(target, min(len(pool), 60))       # never lose a rare class
        target = min(target, len(pool))
        if target < len(pool):
            idx = rng.choice(len(pool), size=target, replace=False)
            pool = pool.iloc[np.sort(idx)]
        sample_parts.append(pool)
        print(f"  sample: {label:<32} {len(pool):>7} rows "
              f"(of {human_int(label_counts[label])})")
    sample = pd.concat(sample_parts, ignore_index=True)

    # ---- derived quality table ----
    stats = pd.DataFrame({
        "non_null": pd.Series(n_obs),
        "mean": pd.Series(s1) / pd.Series(n_obs),
        "std": np.sqrt(
            (pd.Series(s2) / pd.Series(n_obs))
            - (pd.Series(s1) / pd.Series(n_obs)) ** 2
        ),
        "min": pd.Series(vmin),
        "max": pd.Series(vmax),
        "zeros": pd.Series(zeros).astype("int64"),
        "negatives": pd.Series(negatives).astype("int64"),
    }).reindex(numeric_cols)
    stats["missing"] = missing.reindex(numeric_cols).fillna(0).astype("int64")
    stats["infinite"] = infinite.reindex(numeric_cols).fillna(0).astype("int64")
    stats["missing_pct"] = 100 * stats["missing"] / stats["non_null"].replace(0, np.nan)
    stats["unique_ok"] = stats["max"] > stats["min"]
    stats["constant"] = ~stats["unique_ok"]

    print(f"\n  total: {human_int(total_rows)} rows x {len(numeric_cols)} features, "
          f"{label_counts.size} classes, {human_int(duplicates)} duplicate rows")
    return {
        "paths": paths,
        "file_rows": file_rows,
        "file_cols": file_cols,
        "label_counts": label_counts.sort_values(ascending=False),
        "file_label_counts": file_label_counts,
        "missing": missing,
        "infinite": infinite,
        "stats": stats,
        "duplicates": duplicates,
        "sample": sample,
        "total_rows": total_rows,
        "numeric_cols": numeric_cols,
        "columns": read_header(paths[0]),
    }


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------

def plot_class_distribution(meta: dict, outdir: Path) -> Path:
    counts = meta["label_counts"]
    labels = ordered_labels(counts)
    colors = class_colors(labels)

    fig, ax = plt.subplots(figsize=(11, max(4.5, 0.5 * len(labels) + 1.6)))
    y = np.arange(len(labels))[::-1]
    values = [counts[l] for l in labels]
    ax.barh(y, values, color=[colors[l] for l in labels], edgecolor="white")
    ax.set_yticks(y)
    ax.set_yticklabels([display_name(l) for l in labels], fontsize=10)
    ax.set_xscale("log")
    ax.set_xlabel("Number of flows (log scale)")
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: human_int(v)))
    ax.grid(axis="x", alpha=0.25)
    ax.set_axisbelow(True)

    total = sum(values)
    for yi, v in zip(y, values):
        pct = 100 * v / total
        pct_text = "<0.01%" if 0 < pct < 0.01 else f"{pct:.2f}%"
        ax.text(v * 1.15, yi, f"{human_int(v)}  ({pct_text})",
                va="center", fontsize=9, color="#333333")
    ax.set_xlim(right=max(values) * 8)
    style_axes(ax, "Class distribution: one row = one network flow",
               f"{human_int(total)} flows total - imbalance ratio "
               f"{max(values) / max(min(values), 1):,.0f}:1 (largest vs smallest class)")
    sns.despine(ax=ax)
    return save(fig, outdir, "01_class_distribution.png")


def plot_class_by_file(meta: dict, outdir: Path) -> Path:
    counts = meta["label_counts"]
    labels = ordered_labels(counts)

    # Actual counts per file (not the sample) so the picture is honest.
    table = pd.DataFrame(meta["file_label_counts"]).T.reindex(columns=labels, fill_value=0)
    table = table.fillna(0).astype("int64")
    table = table.loc[table.sum(axis=1).sort_values(ascending=False).index]
    totals = table.sum(axis=1)

    log_values = np.log10(table.to_numpy(dtype=float) + 1)
    fig, ax = plt.subplots(figsize=(max(12, 0.85 * len(labels) + 4), 0.62 * len(table) + 2.4))
    im = ax.imshow(log_values, aspect="auto", cmap="YlGnBu")

    ax.set_xticks(np.arange(len(labels)))
    ax.set_xticklabels([display_name(l) for l in labels], rotation=40, ha="right", fontsize=8.5)
    ax.set_yticks(np.arange(len(table)))
    ax.set_yticklabels([f"{n}\n({human_int(totals[n])} flows)" for n in table.index], fontsize=8.5)

    # Write the real count in each cell; white text on dark cells.
    threshold = log_values.max() * 0.55
    for i in range(len(table)):
        for j in range(len(labels)):
            value = int(table.iat[i, j])
            if value == 0:
                continue
            ax.text(j, i, human_int(value), ha="center", va="center", fontsize=7.5,
                    color="white" if log_values[i, j] > threshold else "#1f2430")

    ax.set_xticks(np.arange(-0.5, len(labels), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(table), 1), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.2)
    ax.tick_params(which="minor", length=0)
    cbar = fig.colorbar(im, ax=ax, shrink=0.7, pad=0.015)
    cbar.set_label("log10(flows + 1)", fontsize=9)
    cbar.ax.tick_params(labelsize=8)
    style_axes(ax, "Where each class lives (rows = capture files, columns = classes)",
               "Colour is log-scaled so rare attacks stay visible; each cell shows the actual flow count")
    return save(fig, outdir, "02_class_by_file.png")


def plot_data_quality(meta: dict, outdir: Path) -> Path:
    stats = meta["stats"]
    quality = stats.assign(bad=stats["missing"] + stats["infinite"])
    quality = quality[quality["bad"] > 0].sort_values("bad", ascending=False).head(20)

    fig, axes = plt.subplots(1, 2, figsize=(14, max(4.2, 0.38 * max(len(quality), 6) + 2)),
                             gridspec_kw={"width_ratios": [1.15, 1]})

    ax = axes[0]
    if quality.empty:
        ax.text(0.5, 0.5, "No missing or infinite values found",
                ha="center", va="center", fontsize=12, color="#2E7D32")
        ax.axis("off")
    else:
        y = np.arange(len(quality))[::-1]
        ax.barh(y, quality["missing"], color="#DD8452", label="missing (NaN)")
        ax.barh(y, quality["infinite"], left=quality["missing"],
                color="#C44E52", label="infinite")
        ax.set_yticks(y)
        ax.set_yticklabels(quality.index, fontsize=8)
        ax.set_xlabel("Bad values")
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: human_int(v)))
        ax.legend(frameon=False, fontsize=9, ncol=2,
                  loc="upper center", bbox_to_anchor=(0.5, -0.14))
        ax.grid(axis="x", alpha=0.25)
        ax.set_axisbelow(True)
    style_axes(ax, "Columns that need cleaning",
               "Only columns with at least one NaN or infinite value are shown")
    sns.despine(ax=ax)

    # Right panel: a plain-language scoreboard
    ax = axes[1]
    ax.axis("off")
    total = meta["total_rows"]
    dup = meta["duplicates"]
    const = int(stats["constant"].sum())
    empty = int((stats["non_null"] == 0).sum())
    lines = [
        ("Files read", f"{len(meta['paths'])}"),
        ("Rows (flows)", f"{total:,}"),
        ("Features", f"{len(meta['numeric_cols'])} numeric + 1 label"),
        ("Classes", f"{meta['label_counts'].size}"),
        ("Duplicate rows", f"{dup:,}  ({100*dup/total:.2f}%)"),
        ("Constant columns", f"{const}"),
        ("All-NaN columns", f"{empty}"),
        ("Columns with NaN/inf", f"{int((stats['missing'] + stats['infinite'] > 0).sum())}"),
        ("Imbalance (max/min)", f"{meta['label_counts'].max() / max(meta['label_counts'].min(), 1):,.0f} : 1"),
    ]
    ax.text(0, 1.0, "Data-quality scoreboard", fontsize=13, fontweight="bold",
            va="top", transform=ax.transAxes)
    for i, (k, v) in enumerate(lines):
        yy = 0.86 - i * 0.093
        ax.text(0, yy, k, fontsize=10.5, color="#444444", transform=ax.transAxes)
        ax.text(1, yy, v, fontsize=10.5, fontweight="bold", ha="right",
                transform=ax.transAxes)
        ax.plot([0, 1], [yy - 0.032, yy - 0.032], color="#E0E0E0", lw=0.8,
                transform=ax.transAxes, clip_on=False)
    return save(fig, outdir, "03_data_quality.png")


def plot_feature_distributions(meta: dict, outdir: Path) -> Path:
    sample = meta["sample"]
    stats = meta["stats"]
    preferred = [
        "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
        "Fwd Packet Length Mean", "Bwd Packet Length Mean",
        "Average Packet Size", "Destination Port", "SYN Flag Count",
        "Init_Win_bytes_forward",
    ]
    cols = [c for c in preferred if c in sample.columns]
    cols += [c for c in stats.sort_values("std", ascending=False).index
             if c in sample.columns and c not in cols]
    cols = cols[:12]

    fig, axes = plt.subplots(3, 4, figsize=(16, 9.5))
    for ax, col in zip(axes.ravel(), cols):
        vals = pd.to_numeric(sample[col], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        if vals.empty:
            ax.axis("off")
            continue
        lo, hi = np.nanpercentile(vals, [1, 99])
        clipped = vals.clip(lo, hi)
        bins = np.linspace(lo, hi, 45) if hi > lo else 10
        ax.hist(clipped, bins=bins, color="#4C72B0", alpha=0.85, edgecolor="white", linewidth=0.3)
        ax.set_yscale("log")
        ax.set_title(col, fontsize=9.5, fontweight="bold")
        ax.tick_params(labelsize=7)
        ax.grid(alpha=0.2)
        skew = vals.skew()
        ax.text(0.97, 0.95, f"skew {skew:,.1f}", transform=ax.transAxes,
                ha="right", va="top", fontsize=7, color="#666666")
    for ax in axes.ravel()[len(cols):]:
        ax.axis("off")
    fig.suptitle("Feature shapes (1st-99th percentile, log frequency)",
                 fontsize=14, fontweight="bold", x=0.01, ha="left", y=1.0)
    fig.text(0.01, 0.965,
             "Most network features are heavily right-skewed - a log or rank transform usually helps models.",
             fontsize=9.5, color="#555555")
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    return save(fig, outdir, "04_feature_distributions.png")


def plot_boxplots(meta: dict, outdir: Path) -> Path:
    sample = meta["sample"].copy()
    counts = meta["label_counts"]
    labels = ordered_labels(counts)
    colors = class_colors(labels)

    key_features = [f for f in [
        "Flow Duration", "Flow Bytes/s", "Total Fwd Packets",
        "Flow IAT Mean", "Average Packet Size", "Flow Packets/s",
    ] if f in sample.columns]
    key_features = key_features[:6]

    # Keep the chart readable: Benign + up to 7 attacks.
    keep = labels[:8]
    sample = sample[sample[LABEL_COL].isin(keep)]
    sample[LABEL_COL] = pd.Categorical(sample[LABEL_COL], categories=keep, ordered=True)

    fig, axes = plt.subplots(2, 3, figsize=(16, 9))
    for ax, col in zip(axes.ravel(), key_features):
        data = sample[[col, LABEL_COL]].replace([np.inf, -np.inf], np.nan).dropna()
        if data.empty:
            ax.axis("off")
            continue
        lo, hi = np.nanpercentile(data[col], [1, 99])
        data = data[(data[col] >= lo) & (data[col] <= hi)]
        sns.boxplot(
            data=data, x=LABEL_COL, y=col, hue=LABEL_COL, ax=ax,
            palette=colors, order=keep, legend=False, width=0.65,
            fliersize=1.2, linewidth=0.8,
        )
        ax.set_title(col, fontsize=10.5, fontweight="bold")
        ax.set_xlabel("")
        ax.set_ylabel("")
        ax.tick_params(axis="x", rotation=35, labelsize=8)
        ax.tick_params(axis="y", labelsize=8)
        ax.grid(axis="y", alpha=0.2)
    fig.suptitle("Key features per class (1st-99th percentile)",
                 fontsize=14, fontweight="bold", x=0.01, ha="left", y=1.0)
    fig.text(0.01, 0.965,
             f"If the boxes sit at different heights, the feature separates those classes. "
             f"Showing Benign + the {len(keep) - 1} most common attacks.",
             fontsize=9.5, color="#555555")
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    return save(fig, outdir, "05_boxplots_by_class.png")


def plot_correlation(meta: dict, outdir: Path) -> Path:
    sample = meta["sample"]
    stats = meta["stats"]
    top = [c for c in stats.sort_values("std", ascending=False).index if c in sample.columns][:28]
    data = sample[top].replace([np.inf, -np.inf], np.nan)
    corr = data.corr(method="pearson")

    fig, ax = plt.subplots(figsize=(12.5, 10.5))
    mask = np.triu(np.ones_like(corr, dtype=bool), k=0)
    sns.heatmap(corr, mask=mask, cmap="RdBu_r", center=0, vmin=-1, vmax=1,
                square=True, linewidths=0.5, linecolor="white",
                cbar_kws={"shrink": 0.65, "label": "Pearson correlation"},
                ax=ax, xticklabels=True, yticklabels=True)
    ax.grid(False)
    ax.tick_params(labelsize=7.5)
    style_axes(ax, "Feature correlation (top 28 by spread)",
               "Near +1 / -1 = the two columns say the same thing; one of them can be dropped")
    return save(fig, outdir, "06_correlation_heatmap.png")


def plot_feature_importance(meta: dict, outdir: Path) -> Path | None:
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
    except Exception as exc:  # pragma: no cover
        print(f"  skipped (scikit-learn unavailable: {exc})")
        return None

    sample = meta["sample"].replace([np.inf, -np.inf], np.nan)
    cols = [c for c in meta["numeric_cols"] if c in sample.columns]
    X = sample[cols].fillna(0).to_numpy(dtype=np.float32)
    y_raw = sample[LABEL_COL].to_numpy()

    # Cap the training set so the script stays interactive.
    if len(X) > 100_000:
        idx = np.random.default_rng(0).choice(len(X), 100_000, replace=False)
        X, y_raw = X[idx], y_raw[idx]

    y_bin = np.where(np.char.upper(y_raw.astype(str)) == BENIGN, 0, 1)

    def fit_importance(y):
        model = RandomForestClassifier(
            n_estimators=160, max_depth=None, min_samples_leaf=2,
            n_jobs=-1, random_state=42, class_weight="balanced_subsample",
        )
        model.fit(X, y)
        return model.feature_importances_

    imp_bin = fit_importance(y_bin)
    # Multiclass only makes sense if there are enough distinct labels.
    classes, counts = np.unique(y_raw, return_counts=True)
    if len(classes) > 1:
        imp_multi = fit_importance(y_raw)
    else:
        imp_multi = None

    fig, axes = plt.subplots(1, 2 if imp_multi is not None else 1,
                             figsize=(15 if imp_multi is not None else 8, 7.5))
    axes = np.atleast_1d(axes)

    def draw(ax, imp, title, subtitle):
        order = np.argsort(imp)[-20:]
        names = [cols[i] for i in order]
        vals = imp[order]
        palette = sns.color_palette("viridis", len(vals))
        ax.barh(np.arange(len(vals)), vals, color=palette, edgecolor="white")
        ax.set_yticks(np.arange(len(vals)))
        ax.set_yticklabels(names, fontsize=9)
        ax.set_xlabel("Relative importance")
        ax.grid(axis="x", alpha=0.2)
        ax.set_axisbelow(True)
        style_axes(ax, title, subtitle)
        sns.despine(ax=ax)

    draw(axes[0], imp_bin, "Benign vs Attack (top 20)",
         "How much each feature helps separate normal traffic from any attack")
    if imp_multi is not None:
        draw(axes[1], imp_multi, "All classes at once (top 20)",
             "How much each feature helps tell the attack families apart")
    fig.tight_layout()
    return save(fig, outdir, "07_feature_importance.png")


def plot_pca(meta: dict, outdir: Path) -> Path | None:
    try:
        from sklearn.decomposition import PCA
        from sklearn.preprocessing import StandardScaler
    except Exception as exc:  # pragma: no cover
        print(f"  skipped (scikit-learn unavailable: {exc})")
        return None

    sample = meta["sample"].replace([np.inf, -np.inf], np.nan)
    cols = [c for c in meta["numeric_cols"] if c in sample.columns]
    data = sample[cols + [LABEL_COL]].dropna()
    if len(data) > 30_000:
        data = data.sample(30_000, random_state=42)

    # Heavy tails dominate PCA, so clip each column to its 1st-99th percentile
    # and standardise before projecting.
    arr = data[cols].to_numpy(dtype=np.float32)
    lo, hi = np.nanpercentile(arr, [1, 99], axis=0)
    arr = np.clip(np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0), lo, hi)
    X = StandardScaler().fit_transform(arr)
    pca = PCA(n_components=2, random_state=42)
    coords = pca.fit_transform(X)
    ev = pca.explained_variance_ratio_ * 100

    labels = ordered_labels(meta["label_counts"])
    colors = class_colors(labels)

    fig, ax = plt.subplots(figsize=(11, 8))
    for label in labels:
        mask = data[LABEL_COL].to_numpy() == label
        if not mask.any():
            continue
        ax.scatter(coords[mask, 0], coords[mask, 1], s=8, alpha=0.5,
                   color=colors[label], label=display_name(label), linewidths=0)
    ax.set_xlabel(f"PC 1 ({ev[0]:.1f}% of variance)")
    ax.set_ylabel(f"PC 2 ({ev[1]:.1f}% of variance)")
    ax.legend(markerscale=3, frameon=False, fontsize=8.5,
              loc="center left", bbox_to_anchor=(1.01, 0.5))
    ax.grid(alpha=0.2)
    style_axes(ax, "PCA projection of all features",
               f"2 components keep {ev.sum():.1f}% of the information; "
               "separated clouds = easy to classify")
    sns.despine(ax=ax)
    return save(fig, outdir, "08_pca_scatter.png")


def plot_class_profile(meta: dict, outdir: Path) -> Path:
    sample = meta["sample"].replace([np.inf, -np.inf], np.nan)
    cols = [c for c in meta["numeric_cols"] if c in sample.columns]

    # Pick the features that actually differ between classes (ANOVA F-score).
    top = None
    try:
        from sklearn.feature_selection import f_classif

        X = sample[cols].fillna(0).to_numpy(dtype=np.float32)
        scores, _ = f_classif(X, sample[LABEL_COL].to_numpy())
        scores = np.nan_to_num(scores, nan=0.0, posinf=0.0, neginf=0.0)
        top = [cols[i] for i in np.argsort(scores)[-16:][::-1]]
    except Exception:
        stats = meta["stats"]
        top = [c for c in stats.sort_values("std", ascending=False).index if c in sample.columns][:16]

    counts = meta["label_counts"]
    labels = ordered_labels(counts)

    means = sample.groupby(LABEL_COL)[top].mean().reindex(labels)
    std = sample[top].std().replace(0, np.nan)
    z = (means - sample[top].mean()) / std

    fig, ax = plt.subplots(figsize=(13, max(4, 0.55 * len(labels) + 2)))
    sns.heatmap(z, cmap="RdBu_r", center=0, vmin=-2.5, vmax=2.5,
                linewidths=0.5, linecolor="white",
                cbar_kws={"shrink": 0.7, "label": "z-score vs global mean"},
                ax=ax)
    ax.set_yticklabels([display_name(l) for l in labels], rotation=0, fontsize=9)
    ax.set_xticklabels(top, rotation=40, ha="right", fontsize=8)
    ax.set_ylabel("")
    ax.set_xlabel("")
    style_axes(ax, "Average feature profile per class",
               "Red = far above average, blue = far below average; gives each attack a signature")
    return save(fig, outdir, "09_class_profile.png")


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

CSS = """
:root { --ink:#1f2430; --muted:#6b7280; --line:#e5e7eb; --accent:#4C72B0; }
* { box-sizing: border-box; }
body { margin:0; padding:0 0 60px; background:#f7f8fa; color:var(--ink);
       font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
header { background:linear-gradient(120deg,#1f2937,#374151); color:white;
         padding:34px 40px 28px; }
header h1 { margin:0 0 6px; font-size:28px; letter-spacing:-.4px; }
header p { margin:0; color:#d1d5db; font-size:14px; }
.wrap { max-width:1180px; margin:0 auto; padding:0 24px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
         gap:14px; margin:-26px 0 30px; }
.card { background:white; border:1px solid var(--line); border-radius:12px;
        padding:16px 18px; box-shadow:0 2px 10px rgba(15,23,42,.05); }
.card .num { font-size:24px; font-weight:700; color:var(--accent); }
.card .lbl { font-size:12px; color:var(--muted); text-transform:uppercase;
             letter-spacing:.5px; margin-top:2px; }
section { background:white; border:1px solid var(--line); border-radius:12px;
          padding:22px 26px; margin:0 0 22px; box-shadow:0 1px 4px rgba(15,23,42,.04); }
section h2 { margin:0 0 4px; font-size:19px; }
section .note { color:var(--muted); font-size:13.5px; margin:0 0 16px; }
img { max-width:100%; border:1px solid var(--line); border-radius:8px; display:block; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line); }
th { color:var(--muted); font-weight:600; font-size:11.5px; text-transform:uppercase;
     letter-spacing:.4px; }
td.num { text-align:right; font-variant-numeric:tabular-nums; }
tr:last-child td { border-bottom:none; }
.bar { height:8px; border-radius:4px; background:var(--accent); display:inline-block; }
.two { display:grid; grid-template-columns:1fr 1fr; gap:24px; }
@media (max-width:800px){ .two{grid-template-columns:1fr;} }
footer { color:var(--muted); font-size:12px; text-align:center; margin-top:26px; }
code { background:#eef2f7; padding:1px 5px; border-radius:4px; font-size:12.5px; }
"""


def build_html(meta: dict, outdir: Path, figure_paths: list[Path]) -> Path:
    counts = meta["label_counts"]
    total = meta["total_rows"]
    stats = meta["stats"]
    labels = ordered_labels(counts)

    def fig_block(path: Path) -> str:
        note = FIGURE_NOTES.get(path.name, "")
        title = FIGURE_TITLES.get(path.name, path.stem.replace("_", " ").title())
        return f"""
        <section>
          <h2>{html.escape(title)}</h2>
          <p class="note">{html.escape(note)}</p>
          <img src="{path.name}" alt="{html.escape(path.name)}">
        </section>"""

    class_rows = []
    for label in labels:
        n = int(counts[label])
        pct = 100 * n / total
        width = max(pct, 0.4)
        class_rows.append(
            f"<tr><td>{html.escape(display_name(label))}</td>"
            f"<td class='num'>{n:,}</td><td class='num'>{pct:.2f}%</td>"
            f"<td><span class='bar' style='width:{width}%'></span></td></tr>"
        )

    file_rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td class='num'>{rows:,}</td>"
        f"<td class='num'>{cols}</td></tr>"
        for name, rows in sorted(meta["file_rows"].items())
        for cols in [meta["file_cols"][name]]
    )

    glossary_rows = "".join(
        f"<tr><td><code>{html.escape(k)}</code></td><td>{html.escape(v)}</td></tr>"
        for k, v in FEATURE_GLOSSARY.items() if k in meta["numeric_cols"]
    )

    quality = stats.assign(bad=stats["missing"] + stats["infinite"])
    quality = quality[quality["bad"] > 0].sort_values("bad", ascending=False).head(15)
    quality_rows = "".join(
        f"<tr><td><code>{html.escape(name)}</code></td>"
        f"<td class='num'>{int(row['missing']):,}</td>"
        f"<td class='num'>{int(row['infinite']):,}</td>"
        f"<td class='num'>{row['missing_pct']:.2f}%</td></tr>"
        for name, row in quality.iterrows()
    ) or "<tr><td colspan='4'>No missing or infinite values.</td></tr>"

    const_cols = list(stats.index[stats["constant"]])
    const_html = ", ".join(f"<code>{html.escape(c)}</code>" for c in const_cols) or "none"

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CICIDS2017 - Dataset Exploration</title>
<style>{CSS}</style></head>
<body>
<header>
  <div class="wrap">
    <h1>CICIDS2017 - Dataset Exploration</h1>
    <p>Automatic profile of the CSV captures in <code>Dataset/</code> &middot; generated {time.strftime('%Y-%m-%d %H:%M')}</p>
  </div>
</header>
<div class="wrap">
  <div class="cards">
    <div class="card"><div class="num">{len(meta['paths'])}</div><div class="lbl">Capture files</div></div>
    <div class="card"><div class="num">{human_int(total)}</div><div class="lbl">Flows</div></div>
    <div class="card"><div class="num">{len(meta['numeric_cols'])}</div><div class="lbl">Features</div></div>
    <div class="card"><div class="num">{counts.size}</div><div class="lbl">Classes</div></div>
    <div class="card"><div class="num">{100 * counts.max() / total:.1f}%</div><div class="lbl">Largest class</div></div>
    <div class="card"><div class="num">{meta['duplicates']:,}</div><div class="lbl">Duplicate rows</div></div>
  </div>

  <section>
    <h2>Classes at a glance</h2>
    <p class="note">Benign traffic is the majority; several attacks are extremely rare.
    Rare classes need special handling (resampling, class weights, or a binary Benign/Attack model).</p>
    <table>
      <thead><tr><th>Class</th><th class="num">Flows</th><th class="num">Share</th><th>Relative size</th></tr></thead>
      <tbody>{''.join(class_rows)}</tbody>
    </table>
  </section>

  <section>
    <h2>Capture files</h2>
    <p class="note">Each file is one day/session. Keep whole files on one side of a train/test split
    to avoid leaking near-duplicate flows.</p>
    <table>
      <thead><tr><th>File</th><th class="num">Rows</th><th class="num">Columns</th></tr></thead>
      <tbody>{file_rows}</tbody>
    </table>
  </section>

  {''.join(fig_block(p) for p in figure_paths)}

  <section>
    <h2>Columns that need cleaning</h2>
    <p class="note">These columns contain NaN or infinite values (mostly division by zero in rate features).
    Impute them, or drop them if the column is also constant.</p>
    <table>
      <thead><tr><th>Column</th><th class="num">Missing</th><th class="num">Infinite</th><th class="num">Missing %</th></tr></thead>
      <tbody>{quality_rows}</tbody>
    </table>
    <p class="note" style="margin-top:14px">Constant columns (zero information): {const_html}</p>
  </section>

  <section>
    <h2>Feature glossary</h2>
    <p class="note">Plain-English meaning of the most important columns.</p>
    <table><thead><tr><th>Column</th><th>What it means</th></tr></thead>
    <tbody>{glossary_rows}</tbody></table>
  </section>

  <section>
    <h2>What to do next</h2>
    <ul style="line-height:1.8;font-size:14px;margin:0;padding-left:20px">
      <li><strong>Drop duplicates</strong> before splitting: {meta['duplicates']:,} rows
          ({100 * meta['duplicates'] / total:.1f}%) repeat an earlier row and would inflate test scores.</li>
      <li>Drop or merge the {int(stats['constant'].sum())} constant columns and impute the NaN/infinite ones.</li>
      <li>Train a <strong>binary Benign vs Attack</strong> model first, then a multiclass one.</li>
      <li>Use <code>class_weight="balanced"</code> or resampling for the tiny classes
          (Infiltration, Heartbleed, SQL Injection have only a few dozen rows).</li>
      <li>Split by capture file (or by time), not randomly, to avoid leakage.</li>
      <li>Scale features (<code>StandardScaler</code> / <code>RobustScaler</code>) - many are heavy-tailed.</li>
      <li><strong>Beware shortcut features:</strong> <code>Destination Port</code> and the two
          <code>Init_Win_bytes</code> columns dominate the model. They can encode how an attack
          was launched rather than what it looks like, so validate on an unseen capture file.</li>
    </ul>
  </section>
</div>
<footer>Generated by <code>explore_dataset.py</code></footer>
</body></html>"""

    path = outdir / "report.html"
    path.write_text(doc, encoding="utf-8")
    print(f"  saved {path.name}")
    return path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Explore the CICIDS2017 CSVs and build a human-friendly report.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--data-dir", default="Dataset", help="folder containing the CSV files")
    parser.add_argument("--outdir", default="reports/eda", help="folder for figures and report.html")
    parser.add_argument("--sample", type=int, default=150_000,
                        help="total rows kept for the plots (rare classes are kept in full)")
    parser.add_argument("--cap", type=int, default=25_000,
                        help="max rows kept per class per file while sampling")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    outdir = Path(args.outdir)
    if not data_dir.is_dir():
        print(f"error: data folder not found: {data_dir}", file=sys.stderr)
        return 1
    paths = sorted(data_dir.glob("*.csv"))
    if not paths:
        print(f"error: no CSV files in {data_dir}", file=sys.stderr)
        return 1
    outdir.mkdir(parents=True, exist_ok=True)

    sns.set_theme(style="whitegrid", context="notebook")
    plt.rcParams.update({
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "font.size": 10,
        "axes.edgecolor": "#cccccc",
        "axes.labelcolor": "#333333",
        "text.color": "#1f2430",
        "xtick.color": "#444444",
        "ytick.color": "#444444",
    })

    print(f"Found {len(paths)} CSV files in {data_dir}/")
    meta = profile_dataset(paths, args.sample, args.cap, args.seed)

    print("\n[2/3] Drawing figures ...")
    figure_paths: list[Path] = []
    for fn in (
        plot_class_distribution,
        plot_class_by_file,
        plot_data_quality,
        plot_feature_distributions,
        plot_boxplots,
        plot_correlation,
        plot_feature_importance,
        plot_pca,
        plot_class_profile,
    ):
        result = fn(meta, outdir)
        if result is not None:
            figure_paths.append(result)

    print("\n[3/3] Writing HTML report ...")
    report = build_html(meta, outdir, figure_paths)

    # Machine-readable summary for later scripts / notebooks.
    summary = {
        "total_rows": meta["total_rows"],
        "files": meta["file_rows"],
        "columns": meta["columns"],
        "classes": {k: int(v) for k, v in meta["label_counts"].items()},
        "duplicate_rows": int(meta["duplicates"]),
        "constant_columns": list(meta["stats"].index[meta["stats"]["constant"]]),
        "columns_with_missing_or_infinite": list(
            meta["stats"].index[(meta["stats"]["missing"] + meta["stats"]["infinite"]) > 0]
        ),
        "report": str(report),
    }
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\nDone. Open this file in your browser:\n  {report.resolve()}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
