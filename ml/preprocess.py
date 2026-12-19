"""Step 2: sample, clean, split by user and compute features. Reads raw/ from S3,
writes processed/ Parquet splits back to S3.

Usage: python preprocess.py --work /data/work [--n-normal-users 200000]
"""
import argparse, json, os, time, zipfile
from collections import deque

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as pacsv

import features as F
import s3util

RAW_KEY = "raw/rba-dataset.zip"
COLS = {
    "Login Timestamp": "ts_str", "User ID": "user_id", "Round-Trip Time [ms]": "rtt",
    "IP Address": "ip", "Country": "country", "Region": "region", "City": "city",
    "ASN": "asn", "Browser Name and Version": "browser", "OS Name and Version": "os",
    "Device Type": "device", "Login Successful": "success", "Is Attack IP": "is_attack_ip",
    "Is Account Takeover": "label",
}
CHUNK = 2_000_000
CSV_MEMBER = "rba-dataset.csv"


def stream(zpath, cols):
    """Stream record batches of the CSV inside the zip (no 9 GB extraction)."""
    zf = zipfile.ZipFile(zpath)
    fh = zf.open(CSV_MEMBER)
    types = {"Login Timestamp": pa.string(), "User ID": pa.int64(), "ASN": pa.string(), "Round-Trip Time [ms]": pa.float64()}
    r = pacsv.open_csv(fh, read_options=pacsv.ReadOptions(block_size=64 << 20),
                       convert_options=pacsv.ConvertOptions(include_columns=cols,
                           column_types={k: v for k, v in types.items() if k in cols},
                           strings_can_be_null=True, null_values=["", "-"]))
    for b in r:
        yield b.to_pandas()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="work")
    ap.add_argument("--n-normal-users", type=int, default=200_000)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    log = {}
    t0 = time.time()
    zpath = os.path.join(a.work, "rba-dataset.zip")
    if not os.path.exists(zpath):
        s3util.download(RAW_KEY, zpath)
    log["download_s"] = round(time.time() - t0, 1)

    # Pass 1: find users with a takeover and the set of all users.
    t1 = time.time()
    ato_users, all_users, n_rows, n_ato, n_attack_ip, n_success = set(), set(), 0, 0, 0, 0
    for ch in stream(zpath, ["User ID", "Is Account Takeover", "Is Attack IP", "Login Successful"]):
        n_rows += len(ch)
        lab = ch["Is Account Takeover"].astype(bool)
        n_ato += int(lab.sum())
        n_attack_ip += int(ch["Is Attack IP"].astype(bool).sum())
        n_success += int(ch["Login Successful"].astype(bool).sum())
        ato_users.update(ch.loc[lab, "User ID"].tolist())
        all_users.update(ch["User ID"].unique().tolist())
        if n_rows % 5_000_000 < len(ch): print("pass1 rows", n_rows, flush=True)
    log.update(full_rows=n_rows, full_users=len(all_users), full_ato_rows=n_ato,
               full_ato_users=len(ato_users), full_attack_ip_rows=n_attack_ip,
               full_success_rows=n_success, pass1_s=round(time.time() - t1, 1))
    print(json.dumps(log), flush=True)

    rng = np.random.default_rng(a.seed)
    normal = np.array(sorted(all_users - ato_users))
    keep_normal = set(rng.choice(normal, size=min(a.n_normal_users, len(normal)), replace=False).tolist())
    keep = keep_normal | ato_users
    del all_users, normal

    # Pass 2: load full histories of the sampled users.
    t2 = time.time()
    parts = []
    keep_arr = pa.array(sorted(keep), type=pa.int64())
    for ch in stream(zpath, list(COLS)):
        parts.append(ch[ch["User ID"].isin(keep)])
    df = pd.concat(parts, ignore_index=True).rename(columns=COLS)
    log["sample_rows_before_dedup"] = len(df)
    log["pass2_s"] = round(time.time() - t2, 1)

    # Cleaning.
    df["ts"] = (pd.to_datetime(df["ts_str"], format="mixed") - pd.Timestamp("1970-01-01")).dt.total_seconds()
    df = df.drop(columns=["ts_str"])
    n_before = len(df)
    df = df.drop_duplicates()
    log["duplicates_removed"] = n_before - len(df)
    for c in ["country", "region", "city", "asn", "browser", "os", "device", "ip"]:
        log[f"missing_{c}"] = int(df[c].isna().sum())
        df[c] = df[c].astype("string").fillna("unknown").astype(str)
    log["missing_rtt"] = int(df["rtt"].isna().sum())
    for c in ["success", "is_attack_ip", "label"]:
        df[c] = df[c].astype(bool).astype(int)
    df = df.sort_values(["user_id", "ts"], kind="stable").reset_index(drop=True)

    # Split by user, stratified on "user has a takeover".
    users = df.groupby("user_id")["label"].max().reset_index()
    split = {}
    for has_ato, g in users.groupby("label"):
        ids = g["user_id"].to_numpy().copy()
        np.random.default_rng(a.seed + int(has_ato)).shuffle(ids)
        n = len(ids); n_tr = int(round(.70 * n)); n_va = int(round(.15 * n))
        split.update({u: "train" for u in ids[:n_tr]})
        split.update({u: "val" for u in ids[n_tr:n_tr + n_va]})
        split.update({u: "test" for u in ids[n_tr + n_va:]})
    df["split"] = df["user_id"].map(split)

    # Behaviour features, streaming over each user's chronological history
    # with the same function and window (HIST_K) the API uses.
    t3 = time.time()
    rec_cols = ["ts", "ip", "country", "asn", "browser", "os", "device", "rtt", "success"]
    recs = df[rec_cols].to_dict("records")
    uids = df["user_id"].to_numpy()
    feats, prev_u, hist = [], None, deque(maxlen=F.HIST_K)
    for i, r in enumerate(recs):
        if uids[i] != prev_u:
            hist.clear(); prev_u = uids[i]
        feats.append(F.raw_features(r, hist))
        hist.append(r)
    fdf = pd.DataFrame(feats)[["hour"] + F.BEHAVIOUR_FEATURES]
    df = pd.concat([df, fdf], axis=1)
    log["feature_s"] = round(time.time() - t3, 1)
    log["feature_rows_per_s"] = round(len(df) / (time.time() - t3))

    for s in ["train", "val", "test"]:
        d = df[df["split"] == s]
        log[f"{s}_rows"] = len(d); log[f"{s}_users"] = int(d["user_id"].nunique())
        log[f"{s}_success_rows"] = int(d["success"].sum()); log[f"{s}_ato"] = int(d["label"].sum())
        p = os.path.join(a.work, f"{s}.parquet")
        d.to_parquet(p, index=False)
        s3util.upload(p, f"processed/{s}.parquet")
    log["sample_rows"] = len(df)
    log["ato_success_rows"] = int(df.loc[df.label == 1, "success"].sum())
    log["ato_attack_ip_rows"] = int(df.loc[df.label == 1, "is_attack_ip"].sum())
    log["total_s"] = round(time.time() - t0, 1)
    with open(os.path.join(a.work, "preprocess_log.json"), "w") as fh:
        json.dump(log, fh, indent=2)
    s3util.upload(os.path.join(a.work, "preprocess_log.json"), "logs/preprocess_log.json")
    print(json.dumps(log, indent=2))


if __name__ == "__main__":
    main()
