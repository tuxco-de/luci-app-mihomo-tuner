#!/usr/bin/env python3
"""
Dual-Objective LightGBM Trainer for Mihomo Meta Smart (Model.bin)

Reads one or more smart_weight_data.csv / *.csv.gz files collected from Mihomo Smart,
performs DNS/DoH & micro-connection denoising, reconstructs dual-objective target weights
(Download Acceleration vs Unlock/Session Stability), fits Mihomo's exact RobustScaler +
StandardScaler transform pipeline, trains a LightGBM v4 regression booster, and exports a
100% Mihomo-compatible Model.bin with [meta], [transforms], and [target_enhance] trailers.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score

# Exact 30-feature schema required by Mihomo Meta Smart
FEATURE_NAMES: List[str] = [
    "success",                    # 0  (RobustScaler)
    "failure",                    # 1  (RobustScaler)
    "connect_time",               # 2  (StandardScaler)
    "latency",                    # 3  (StandardScaler)
    "upload_mb",                  # 4  (StandardScaler)
    "history_upload_mb",          # 5  (StandardScaler)
    "maxuploadrate_kb",           # 6  (StandardScaler)
    "history_maxuploadrate_kb",   # 7  (StandardScaler)
    "download_mb",                # 8  (StandardScaler)
    "history_download_mb",        # 9  (StandardScaler)
    "maxdownloadrate_kb",         # 10 (StandardScaler)
    "history_maxdownloadrate_kb", # 11 (StandardScaler)
    "duration_minutes",           # 12 (StandardScaler)
    "history_duration_minutes",   # 13 (StandardScaler)
    "last_used_seconds",          # 14 (untransformed)
    "is_udp",                     # 15 (untransformed)
    "is_tcp",                     # 16 (untransformed)
    "loss_rate",                  # 17 (untransformed)
    "cumul_loss_rate",            # 18 (untransformed)
    "asn_feature",                # 19 (categorical)
    "country_feature",            # 20 (categorical)
    "address_feature",            # 21 (categorical)
    "port_feature",               # 22 (categorical)
    "traffic_ratio",              # 23 (StandardScaler)
    "traffic_density",            # 24 (StandardScaler)
    "connection_type_feature",    # 25 (categorical)
    "asn_hash",                   # 26 (untransformed)
    "host_hash",                  # 27 (untransformed)
    "ip_hash",                    # 28 (untransformed)
    "geoip_hash",                 # 29 (untransformed)
]

ROBUST_INDICES = [0, 1]
STD_INDICES = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 23, 24]
CATEGORICAL_INDICES = [19, 20, 21, 22, 25]
UNTRANSFORMED_INDICES = [i for i in range(30) if i not in ROBUST_INDICES and i not in STD_INDICES]

NOISE_PORTS = {"53", "853", "5353", "123"}
DOH_HOSTS = {
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "dns.alidns.com",
    "dns.pub",
    "public.dns.iij.jp",
    "dns.nextdns.io",
}

DOWNLOAD_GROUP_RE = re.compile(r"(下载|4k|download|bw|高带宽|video|youtube|油管|stream|media)", re.IGNORECASE)
UNLOCK_GROUP_RE = re.compile(r"(解锁|vip|unlock|nf|netflix|disney|ai|openai|claude|chat|银行|金融)", re.IGNORECASE)


def expand_inputs(patterns: List[str]) -> List[Path]:
    paths: List[Path] = []
    for p in patterns:
        matched = sorted(glob.glob(p))
        if matched:
            for m in matched:
                mp = Path(m)
                if mp.is_file():
                    paths.append(mp)
        else:
            mp = Path(p)
            if mp.is_file():
                paths.append(mp)
    # Deduplicate while preserving order
    seen = set()
    uniq: List[Path] = []
    for p in paths:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq


def load_datasets(paths: List[Path]) -> pd.DataFrame:
    frames: List[pd.DataFrame] = []
    for p in paths:
        df = pd.read_csv(p, compression="infer", low_memory=False, on_bad_lines="skip")
        missing = [c for c in FEATURE_NAMES + ["weight"] if c not in df.columns]
        if missing:
            raise ValueError(f"{p} is missing required Mihomo columns: {missing[:5]}")
        frames.append(df)
    if not frames:
        raise ValueError("No valid input CSV files found.")
    return pd.concat(frames, ignore_index=True)


def denoise_dataframe(df: pd.DataFrame, keep_days: int = 0) -> Tuple[pd.DataFrame, Dict[str, int]]:
    stats = {"raw_rows": len(df), "dns_dropped": 0, "micro_dropped": 0, "dup_dropped": 0, "expired_dropped": 0}
    out = df.copy()

    # Coerce numeric columns safely
    for col in FEATURE_NAMES + ["weight"]:
        out[col] = pd.to_numeric(out[col], errors="coerce")
    out = out.dropna(subset=FEATURE_NAMES + ["weight"])

    # 1. DNS / DoT / DoH / NTP filtering
    if "port_raw" in out.columns and "host_raw" in out.columns:
        ports = out["port_raw"].astype(str).str.strip()
        hosts = out["host_raw"].astype(str).str.strip().str.lower()
        is_doh = hosts.isin(DOH_HOSTS) | hosts.str.startswith("doh.") | hosts.str.startswith("dns.adguard")
        dns_mask = ports.isin(NOISE_PORTS) | is_doh
        stats["dns_dropped"] = int(dns_mask.sum())
        out = out.loc[~dns_mask]

    # 2. Optional age filtering
    if keep_days > 0 and "timestamp" in out.columns:
        cutoff = (dt.date.today() - dt.timedelta(days=keep_days)).isoformat()
        ts_dates = out["timestamp"].astype(str).str.slice(0, 10)
        exp_mask = (ts_dates != "") & (ts_dates < cutoff)
        stats["expired_dropped"] = int(exp_mask.sum())
        out = out.loc[~exp_mask]

    # 3. Zero-download micro-connection filtering (preserves real loss_rate > 0 failures)
    micro_mask = (
        (out["download_mb"] <= 0.0)
        & (out["maxdownloadrate_kb"] <= 0.0)
        & (out["upload_mb"] < 0.01)
        & (out["duration_minutes"] < 0.01)
        & (out["loss_rate"] <= 0.0)
    )
    stats["micro_dropped"] = int(micro_mask.sum())
    out = out.loc[~micro_mask]

    # 4. Burst duplicate deduplication (same group/node/host/port within same second)
    if all(c in out.columns for c in ("group_name", "node_name", "host_raw", "port_raw", "timestamp")):
        before = len(out)
        out = out.assign(_ts_sec=out["timestamp"].astype(str).str.slice(0, 19))
        out = out.drop_duplicates(subset=["group_name", "node_name", "host_raw", "port_raw", "_ts_sec"], keep="last")
        out = out.drop(columns=["_ts_sec"])
        stats["dup_dropped"] = before - len(out)

    stats["clean_rows"] = len(out)
    return out.reset_index(drop=True), stats


def _norm_01(series: pd.Series, lo_q: float = 0.05, hi_q: float = 0.95) -> np.ndarray:
    vals = series.to_numpy(dtype=np.float64)
    lo = float(np.quantile(vals, lo_q)) if len(vals) > 10 else float(np.min(vals))
    hi = float(np.quantile(vals, hi_q)) if len(vals) > 10 else float(np.max(vals))
    if hi <= lo + 1e-9:
        return np.full_like(vals, 0.5)
    return np.clip((vals - lo) / (hi - lo), 0.0, 1.0)


def build_dual_objective_targets(
    df: pd.DataFrame,
    profile: str = "dual",
    blend_alpha: float = 0.65,
) -> Tuple[np.ndarray, np.ndarray, Dict[str, int]]:
    """
    Construct target weights & sample weights tailored for:
      - Download Acceleration (high-throughput / high-traffic_density branch)
      - Unlock / Session Stability (interactive / long-lived / low-volume branch)

    Because Mihomo runs a single global Model.bin, LightGBM decision trees naturally
    branch on traffic features (download_mb, history_download_mb, maxdownloadrate_kb,
    traffic_density, duration_minutes, port_feature) when trained with branch-specific
    supervision labels.
    """
    base_w = np.clip(df["weight"].to_numpy(dtype=np.float64), 0.05, 1.35)

    # Normalized sub-scores in [0, 1]
    dl_rate_now = _norm_01(df["maxdownloadrate_kb"])
    dl_rate_hist = _norm_01(df["history_maxdownloadrate_kb"])
    dl_vol_hist = _norm_01(df["history_download_mb"])
    throughput_score = 0.50 * dl_rate_hist + 0.35 * dl_rate_now + 0.15 * dl_vol_hist

    lat_good = 1.0 - _norm_01(df["latency"])
    conn_good = 1.0 - _norm_01(df["connect_time"])

    succ = np.maximum(df["success"].to_numpy(dtype=np.float64), 0.0)
    fail = np.maximum(df["failure"].to_numpy(dtype=np.float64), 0.0)
    succ_ratio = (succ + 1.0) / (succ + fail + 1.0)

    loss = np.clip(df["loss_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)
    cum_loss = np.clip(df["cumul_loss_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)
    reliability = np.clip(succ_ratio * (1.0 - 0.65 * cum_loss) * (1.0 - 0.45 * loss), 0.05, 1.0)

    # Sticky / session continuity bonus (recently active & long-lived sessions stay stable)
    recency_good = 1.0 - _norm_01(df["last_used_seconds"])
    dur_good = _norm_01(df["history_duration_minutes"])

    # Branch 1: Download Acceleration target (throughput + reliability dominate; latency softened)
    # Maps cleanly into [0.10, 1.35] matching Mihomo's native weight range
    dl_composite = (0.58 * throughput_score + 0.27 * reliability + 0.10 * lat_good + 0.05 * conn_good)
    y_download = np.clip((0.35 + 1.00 * dl_composite) * (0.35 + 0.65 * reliability), 0.05, 1.35)

    # Branch 2: Unlock / Stability target (reliability + fast connect + sticky continuity dominate)
    unlock_composite = (0.45 * reliability + 0.22 * conn_good + 0.18 * lat_good + 0.10 * recency_good + 0.05 * dur_good)
    y_unlock = np.clip((0.30 + 1.00 * unlock_composite) * (0.25 + 0.75 * reliability), 0.05, 1.35)

    # Classify each sample into Download vs Unlock/Stable regime
    dl_thresh = float(np.quantile(df["history_download_mb"].to_numpy(dtype=np.float64), 0.65))
    rate_thresh = float(np.quantile(df["history_maxdownloadrate_kb"].to_numpy(dtype=np.float64), 0.65))
    dens_thresh = float(np.quantile(df["traffic_density"].to_numpy(dtype=np.float64), 0.65))

    group_series = df["group_name"].astype(str) if "group_name" in df.columns else pd.Series([""] * len(df))
    is_dl_group = group_series.str.contains(DOWNLOAD_GROUP_RE, na=False).to_numpy()
    is_unlock_group = group_series.str.contains(UNLOCK_GROUP_RE, na=False).to_numpy()

    is_heavy_flow = (
        (df["download_mb"].to_numpy(dtype=np.float64) > 0.25)
        | (df["history_download_mb"].to_numpy(dtype=np.float64) > max(dl_thresh, 0.5))
        | (df["maxdownloadrate_kb"].to_numpy(dtype=np.float64) > max(rate_thresh, 3.0))
        | (df["traffic_density"].to_numpy(dtype=np.float64) > max(dens_thresh, 1.5))
    )

    dl_mask = (is_dl_group | is_heavy_flow) & (~is_unlock_group)

    if profile == "download":
        y_custom = y_download
    elif profile == "unlock":
        y_custom = y_unlock
    elif profile == "balanced":
        y_custom = base_w
    else:  # dual (default)
        y_custom = np.where(dl_mask, y_download, y_unlock)

    alpha = float(np.clip(blend_alpha, 0.0, 1.0)) if profile != "balanced" else 0.0
    y_target = np.clip((1.0 - alpha) * base_w + alpha * y_custom, 0.05, 1.35)

    # Sample weights: boost high-signal download samples, explicit group samples, and recent timestamps
    sample_w = np.ones(len(df), dtype=np.float64)
    sample_w = np.where(dl_mask, sample_w * 1.5, sample_w)
    sample_w = np.where(is_unlock_group, sample_w * 1.5, sample_w)
    sample_w = np.where((loss > 0.0) | (cum_loss > 0.1), sample_w * 1.35, sample_w)

    # Recency exponential decay (half-life = 14 days when timestamps are available)
    if "timestamp" in df.columns:
        parsed_ts = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
        if parsed_ts.notna().any():
            max_ts = parsed_ts.max()
            age_days = ((max_ts - parsed_ts).dt.total_seconds() / 86400.0).fillna(0.0).clip(lower=0.0).to_numpy()
            sample_w *= np.exp(-np.log(2.0) * age_days / 14.0)

    branch_stats = {
        "download_branch_rows": int(dl_mask.sum()),
        "unlock_stable_branch_rows": int((~dl_mask).sum()),
    }
    return y_target, sample_w, branch_stats


def fit_and_apply_transforms(
    x_raw: np.ndarray,
) -> Tuple[np.ndarray, Dict[str, List[float]]]:
    """Fit RobustScaler (0,1) and StandardScaler (STD_INDICES) matching Mihomo's exact transforms."""
    x_trans = x_raw.astype(np.float64).copy()

    # RobustScaler on features [0, 1]: (x - median) / IQR
    robust_center: List[float] = []
    robust_scale: List[float] = []
    for idx in ROBUST_INDICES:
        col = x_trans[:, idx]
        med = float(np.median(col))
        q25, q75 = np.percentile(col, [25.0, 75.0])
        iqr = float(q75 - q25)
        if iqr < 1e-6:
            iqr = float(np.std(col))
        if iqr < 1e-6:
            iqr = 1.0
        x_trans[:, idx] = (col - med) / iqr
        robust_center.append(med)
        robust_scale.append(iqr)

    # StandardScaler on STD_INDICES: (x - mean) / std
    std_mean: List[float] = []
    std_scale: List[float] = []
    for idx in STD_INDICES:
        col = x_trans[:, idx]
        mean = float(np.mean(col))
        std = float(np.std(col))
        if std < 1e-6:
            std = 1.0
        x_trans[:, idx] = (col - mean) / std
        std_mean.append(mean)
        std_scale.append(std)

    # Ensure categorical features are non-negative integers (LightGBM requirement)
    for idx in CATEGORICAL_INDICES:
        x_trans[:, idx] = np.round(np.clip(x_trans[:, idx], -1.0, 1e6))

    tf_params = {
        "std_mean": std_mean,
        "std_scale": std_scale,
        "robust_center": robust_center,
        "robust_scale": robust_scale,
    }
    return x_trans, tf_params


def apply_existing_transforms(x_raw: np.ndarray, tf_params: Dict[str, List[float]]) -> np.ndarray:
    x_trans = x_raw.astype(np.float64).copy()
    for pos, idx in enumerate(ROBUST_INDICES):
        x_trans[:, idx] = (x_trans[:, idx] - tf_params["robust_center"][pos]) / tf_params["robust_scale"][pos]
    for pos, idx in enumerate(STD_INDICES):
        x_trans[:, idx] = (x_trans[:, idx] - tf_params["std_mean"][pos]) / tf_params["std_scale"][pos]
    for idx in CATEGORICAL_INDICES:
        x_trans[:, idx] = np.round(np.clip(x_trans[:, idx], -1.0, 1e6))
    return x_trans


def build_monotone_constraints(profile: str) -> List[int]:
    # Base Mihomo Smart physical constraints:
    # success(+1), failure(-1), connect_time(-1), latency(-1), loss_rate(-1), cumul_loss_rate(-1)
    mc = [0] * 30
    mc[0] = 1   # success
    mc[1] = -1  # failure
    mc[2] = -1  # connect_time
    mc[3] = -1  # latency
    mc[17] = -1 # loss_rate
    mc[18] = -1 # cumul_loss_rate
    if profile in ("dual", "download"):
        # Higher download bandwidth must never decrease score
        mc[10] = 1  # maxdownloadrate_kb
        mc[11] = 1  # history_maxdownloadrate_kb
    return mc


def append_mihomo_trailers(
    model_path: Path,
    profile: str,
    metrics: Dict[str, float],
    params_summary: str,
    data_shape: Tuple[int, int],
    y_all: np.ndarray,
    tf_params: Dict[str, List[float]],
) -> None:
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    w_min = float(np.min(y_all))
    w_max = float(np.max(y_all))
    w_mean = float(np.mean(y_all))
    w_std = float(np.std(y_all))
    w_q25 = float(np.quantile(y_all, 0.25))
    w_q75 = float(np.quantile(y_all, 0.75))
    nonzero_pct = float(np.mean(y_all > 0.0) * 100.0)

    order_lines = "\n".join(f"{i}={name}" for i, name in enumerate(FEATURE_NAMES))
    std_feats_csv = ",".join(str(i) for i in STD_INDICES)
    std_mean_csv = ",".join(f"{v:.6f}" for v in tf_params["std_mean"])
    std_scale_csv = ",".join(f"{v:.6f}" for v in tf_params["std_scale"])
    rob_feats_csv = ",".join(str(i) for i in ROBUST_INDICES)
    rob_center_csv = ",".join(f"{v:.6f}" for v in tf_params["robust_center"])
    rob_scale_csv = ",".join(f"{v:.6f}" for v in tf_params["robust_scale"])
    untrans_csv = ",".join(f"{i}:{FEATURE_NAMES[i]}" for i in UNTRANSFORMED_INDICES)

    trailer = f"""
[meta]
train_time={now_str}
profile={profile}
trainer=luci-app-mihomo-tuner
rmse={metrics['rmse']:.6f}
mae={metrics['mae']:.6f}
r2={metrics['r2']:.6f}
metrics_scope=validation_holdout
objective={params_summary}
data_shape=({data_shape[0]}, {data_shape[1]})
weight_min={w_min:.6f}
weight_max={w_max:.6f}
weight_mean={w_mean:.6f}
weight_std={w_std:.6f}
[/meta]

[transforms]
# Transform parameters for feature normalization
# Format: transform_type:feature_names=param_name:values

[order]
{order_lines}
[/order]

[definitions]
std_type=StandardScaler
std_features={std_feats_csv}
std_mean={std_mean_csv}
std_scale={std_scale_csv}

robust_type=RobustScaler
robust_features={rob_feats_csv}
robust_center={rob_center_csv}
robust_scale={rob_scale_csv}

[/definitions]

# Features that are not transformed:
untransformed_features={untrans_csv}

transform=true
[/transforms]

[target_enhance]
# Enhanced statistics for target variable
target_weight_min={w_min:.6f}
target_weight_max={w_max:.6f}
target_weight_mean={w_mean:.6f}
target_weight_std={w_std:.6f}
target_weight_q25={w_q25:.6f}
target_weight_q75={w_q75:.6f}
target_weight_nonzero_ratio={nonzero_pct:.2f}
[/target_enhance]
"""
    with model_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(trailer)


def run_sanity_checks(
    model_path: Path,
    tf_params: Dict[str, List[float]],
    x_raw_ref: np.ndarray,
) -> Dict[str, float]:
    """Reload exported Model.bin and verify Mihomo inference behavior on synthetic scenarios."""
    booster = lgb.Booster(model_file=str(model_path))
    assert booster.num_feature() == 30, f"Expected 30 features, got {booster.num_feature()}"

    base = np.median(x_raw_ref, axis=0)

    # Scenario A (Download): Fast-bandwidth node (140ms, high rate) vs Slow-throttled node (40ms, low rate)
    dl_fast = base.copy()
    dl_fast[0], dl_fast[1] = 2000.0, 5.0
    dl_fast[2], dl_fast[3] = math.log1p(80.0), math.log1p(140.0)
    dl_fast[8], dl_fast[9] = math.log1p(30.0), math.log1p(80.0)
    dl_fast[10], dl_fast[11] = math.log1p(40000.0), math.log1p(50000.0)
    dl_fast[17], dl_fast[18] = 0.0, 0.0

    dl_slow = dl_fast.copy()
    dl_slow[2], dl_slow[3] = math.log1p(25.0), math.log1p(40.0)
    dl_slow[8], dl_slow[9] = math.log1p(0.5), math.log1p(1.0)
    dl_slow[10], dl_slow[11] = math.log1p(150.0), math.log1p(200.0)

    # Scenario B (Unlock/Stability): Stable sticky node vs Flaky high-loss node
    ul_stable = base.copy()
    ul_stable[0], ul_stable[1] = 5000.0, 2.0
    ul_stable[2], ul_stable[3] = math.log1p(35.0), math.log1p(70.0)
    ul_stable[14] = 1.0
    ul_stable[17], ul_stable[18] = 0.0, 0.0

    ul_flaky = ul_stable.copy()
    ul_flaky[0], ul_flaky[1] = 50.0, 80.0
    ul_flaky[2], ul_flaky[3] = math.log1p(450.0), math.log1p(420.0)
    ul_flaky[17], ul_flaky[18] = 0.35, 0.40

    probe_raw = np.vstack([dl_fast, dl_slow, ul_stable, ul_flaky])
    probe_tf = apply_existing_transforms(probe_raw, tf_params)
    preds = booster.predict(probe_tf)

    return {
        "pred_dl_fast": float(preds[0]),
        "pred_dl_slow": float(preds[1]),
        "pred_unlock_stable": float(preds[2]),
        "pred_unlock_flaky": float(preds[3]),
        "dl_fast_beats_slow": bool(preds[0] >= preds[1]),
        "stable_beats_flaky": bool(preds[2] > preds[3]),
    }


def generate_synthetic_demo_df(n_rows: int = 3000, seed: int = 42) -> pd.DataFrame:
    """Generate a realistic synthetic dataset for CI verification & dry-runs."""
    rng = np.random.default_rng(seed)
    is_dl = rng.random(n_rows) < 0.5
    quality = rng.uniform(0.1, 1.0, n_rows)

    success = np.round(rng.uniform(50, 8000, n_rows) * quality)
    failure = np.round(rng.uniform(1, 300, n_rows) * (1.1 - quality))
    latency_ms = np.where(is_dl, rng.uniform(50, 220, n_rows), rng.uniform(25, 280, n_rows) * (1.2 - 0.7 * quality))
    connect_ms = latency_ms * rng.uniform(0.3, 0.9, n_rows)
    dl_mb = np.where(is_dl, rng.uniform(2.0, 80.0, n_rows) * quality, rng.uniform(0.01, 0.2, n_rows))
    hist_dl_mb = dl_mb * rng.uniform(1.0, 4.0, n_rows)
    dl_rate = np.where(is_dl, rng.uniform(1500, 60000, n_rows) * quality, rng.uniform(50, 800, n_rows))
    hist_dl_rate = dl_rate * rng.uniform(0.9, 1.4, n_rows)
    ul_mb = rng.uniform(0.01, 2.0, n_rows)
    hist_ul_mb = ul_mb * rng.uniform(1.0, 5.0, n_rows)
    ul_rate = rng.uniform(20, 2000, n_rows)
    hist_ul_rate = ul_rate * rng.uniform(1.0, 1.5, n_rows)
    dur = np.where(is_dl, rng.uniform(0.2, 5.0, n_rows), rng.uniform(0.05, 8.0, n_rows))
    hist_dur = dur * rng.uniform(0.8, 2.0, n_rows)
    last_used = rng.uniform(0.0, 10.0, n_rows)
    loss_rate = np.clip((1.0 - quality) * rng.uniform(0.0, 0.4, n_rows), 0.0, 1.0)
    cum_loss = np.clip(loss_rate * rng.uniform(0.5, 1.2, n_rows), 0.0, 1.0)

    data = {
        "success": success,
        "failure": failure,
        "connect_time": np.log1p(connect_ms),
        "latency": np.log1p(latency_ms),
        "upload_mb": np.log1p(ul_mb),
        "history_upload_mb": np.log1p(hist_ul_mb),
        "maxuploadrate_kb": np.log1p(ul_rate),
        "history_maxuploadrate_kb": np.log1p(hist_ul_rate),
        "download_mb": np.log1p(dl_mb),
        "history_download_mb": np.log1p(hist_dl_mb),
        "maxdownloadrate_kb": np.log1p(dl_rate),
        "history_maxdownloadrate_kb": np.log1p(hist_dl_rate),
        "duration_minutes": dur,
        "history_duration_minutes": hist_dur,
        "last_used_seconds": last_used,
        "is_udp": np.zeros(n_rows),
        "is_tcp": np.ones(n_rows),
        "loss_rate": loss_rate,
        "cumul_loss_rate": cum_loss,
        "asn_feature": rng.integers(0, 30, n_rows),
        "country_feature": rng.integers(0, 10, n_rows),
        "address_feature": rng.integers(0, 10, n_rows),
        "port_feature": np.full(n_rows, 4),
        "traffic_ratio": np.log1p(dl_mb) - np.log1p(ul_mb),
        "traffic_density": np.log1p(dl_mb / (dur + 0.05)),
        "connection_type_feature": rng.integers(1, 6, n_rows),
        "asn_hash": rng.integers(0, 500, n_rows),
        "host_hash": rng.integers(1, 1000, n_rows),
        "ip_hash": rng.integers(0, 9985, n_rows),
        "geoip_hash": rng.integers(0, 175, n_rows),
        "group_name": np.where(is_dl, "📥 下载&4K", "🔓 解锁节点"),
        "node_name": np.where(quality > 0.6, "HK-Fast", "US-Slow"),
        "asn_raw": "13335 Cloudflare, Inc.",
        "host_raw": np.where(is_dl, "cdn.example.com", "api.openai.com"),
        "ip_raw": "104.18.1.1",
        "port_raw": "443",
        "geoip_raw": "HK",
        "weight": np.clip(0.55 + 0.70 * quality - 0.3 * loss_rate, 0.05, 1.35),
        "weight_source": "LightGBM",
    }
    base_dt = dt.datetime.now()
    timestamps = [
        (base_dt - dt.timedelta(seconds=int(i * 180))).strftime("%Y-%m-%dT%H:%M:%S+08:00")
        for i in range(n_rows)
    ]
    data["timestamp"] = timestamps
    return pd.DataFrame(data)


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Train dual-objective Mihomo Smart LightGBM Model.bin")
    ap.add_argument("--input", "-i", nargs="+", default=[], help="Input CSV / .csv.gz files or glob patterns")
    ap.add_argument("--output", "-o", default="Model.bin", help="Output Model.bin path")
    ap.add_argument("--report", "-r", default="", help="Optional JSON training report output path")
    ap.add_argument(
        "--profile",
        choices=["dual", "download", "unlock", "balanced"],
        default="dual",
        help="Optimization profile (default: dual = auto-branch download vs unlock/stable)",
    )
    ap.add_argument("--blend-alpha", type=float, default=0.65, help="Blend factor for custom objective [0.0..1.0]")
    ap.add_argument("--keep-days", type=int, default=0, help="Drop samples older than N days (0 = keep all)")
    ap.add_argument("--no-denoise", action="store_true", help="Skip built-in DNS/micro/dedup denoising")
    ap.add_argument("--num-boost-round", type=int, default=350, help="Max boosting rounds (default: 350)")
    ap.add_argument("--num-leaves", type=int, default=63, help="LightGBM num_leaves (default: 63)")
    ap.add_argument("--learning-rate", type=float, default=0.03, help="Learning rate (default: 0.03)")
    ap.add_argument("--max-depth", type=int, default=10, help="Max tree depth (default: 10)")
    ap.add_argument("--min-rows", type=int, default=200, help="Minimum clean rows required to train")
    ap.add_argument("--synthetic-demo", action="store_true", help="Generate synthetic data for CI/smoke test")
    return ap.parse_args()


def main() -> int:
    args = parse_args()

    if args.synthetic_demo:
        df_raw = generate_synthetic_demo_df(n_rows=3000)
    else:
        paths = expand_inputs(args.input)
        if not paths:
            print("Error: no input CSV/.csv.gz files found. Pass --input <files...> or --synthetic-demo.", file=sys.stderr)
            return 1
        print(f"Loading {len(paths)} dataset file(s): {[str(p) for p in paths]}")
        df_raw = load_datasets(paths)

    if args.no_denoise:
        df = df_raw.dropna(subset=FEATURE_NAMES + ["weight"]).reset_index(drop=True)
        denoise_stats = {"raw_rows": len(df_raw), "clean_rows": len(df)}
    else:
        df, denoise_stats = denoise_dataframe(df_raw, keep_days=args.keep_days)

    print(f"Dataset stats: {json.dumps(denoise_stats, ensure_ascii=False)}")
    if len(df) < args.min_rows:
        print(
            f"Error: only {len(df)} clean rows available (< --min-rows {args.min_rows}). "
            "Collect more real Smart traffic before training a custom Model.bin.",
            file=sys.stderr,
        )
        return 1

    y_target, sample_w, branch_stats = build_dual_objective_targets(
        df, profile=args.profile, blend_alpha=args.blend_alpha
    )
    x_raw = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    x_trans, tf_params = fit_and_apply_transforms(x_raw)

    # 80/20 deterministic shuffled split for validation
    n = len(df)
    rng = np.random.default_rng(2026)
    perm = rng.permutation(n)
    val_size = max(1, int(n * 0.2))
    val_idx = perm[:val_size]
    trn_idx = perm[val_size:]

    x_trn, y_trn, w_trn = x_trans[trn_idx], y_target[trn_idx], sample_w[trn_idx]
    x_val, y_val, w_val = x_trans[val_idx], y_target[val_idx], sample_w[val_idx]

    mc = build_monotone_constraints(args.profile)
    min_child = max(10, min(80, len(x_trn) // 40))

    lgb_params = {
        "objective": "regression",
        "metric": ["rmse", "mae"],
        "boosting_type": "gbdt",
        "learning_rate": args.learning_rate,
        "num_leaves": args.num_leaves,
        "max_depth": args.max_depth,
        "min_child_samples": min_child,
        "feature_fraction": 0.85,
        "bagging_fraction": 0.85,
        "bagging_freq": 5,
        "lambda_l1": 0.2,
        "lambda_l2": 1.5,
        "monotone_constraints": mc,
        "max_bin": 180,
        "cat_smooth": 15.0,
        "verbose": -1,
        "seed": 2026,
        "force_col_wise": True,
    }

    dtrain = lgb.Dataset(
        x_trn,
        label=y_trn,
        weight=w_trn,
        feature_name=FEATURE_NAMES,
        categorical_feature=CATEGORICAL_INDICES,
        free_raw_data=False,
    )
    dval = lgb.Dataset(
        x_val,
        label=y_val,
        weight=w_val,
        reference=dtrain,
        feature_name=FEATURE_NAMES,
        categorical_feature=CATEGORICAL_INDICES,
        free_raw_data=False,
    )

    booster = lgb.train(
        lgb_params,
        dtrain,
        num_boost_round=args.num_boost_round,
        valid_sets=[dval],
        valid_names=["val"],
        callbacks=[lgb.early_stopping(stopping_rounds=40, verbose=False)],
    )

    val_pred = booster.predict(x_val, num_iteration=booster.best_iteration)
    metrics = {
        "rmse": float(math.sqrt(mean_squared_error(y_val, val_pred))),
        "mae": float(mean_absolute_error(y_val, val_pred)),
        "r2": float(r2_score(y_val, val_pred)),
        "best_iteration": int(booster.best_iteration or booster.num_trees()),
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(out_path), num_iteration=booster.best_iteration)

    params_summary = (
        f"regression;profile={args.profile};num_leaves={args.num_leaves};"
        f"learning_rate={args.learning_rate};max_depth={args.max_depth};"
        f"monotone_constraints={mc}"
    )
    append_mihomo_trailers(
        model_path=out_path,
        profile=args.profile,
        metrics=metrics,
        params_summary=params_summary,
        data_shape=(n, 30),
        y_all=y_target,
        tf_params=tf_params,
    )

    sanity = run_sanity_checks(out_path, tf_params, x_raw)

    # Compute top feature importances by gain
    gains = booster.feature_importance(importance_type="gain")
    top_feats = sorted(
        [(FEATURE_NAMES[i], round(float(gains[i]), 2)) for i in range(len(FEATURE_NAMES))],
        key=lambda kv: kv[1],
        reverse=True,
    )[:10]

    report = {
        "profile": args.profile,
        "output_model": str(out_path),
        "model_size_kb": round(out_path.stat().st_size / 1024.0, 1),
        "trees": int(booster.num_trees()),
        "denoise_stats": denoise_stats,
        "branch_stats": branch_stats,
        "metrics": metrics,
        "sanity_checks": sanity,
        "top_features_by_gain": [{"feature": f, "gain": g} for f, g in top_feats],
    }

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.report:
        rep_path = Path(args.report)
        rep_path.parent.mkdir(parents=True, exist_ok=True)
        rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if not sanity["stable_beats_flaky"]:
        print("Warning: sanity check stable_beats_flaky failed!", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
