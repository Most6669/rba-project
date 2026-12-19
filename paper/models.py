"""Model-side experiments for the dataset-critique paper. Uses the 802k-row user
sample (full histories of all takeover users + 200k random users) produced by
ml/preprocess.py; scored population = successful logins."""
import json, math, os, sys, time
from collections import defaultdict, deque, Counter
import numpy as np, pandas as pd, lightgbm as lgb
from sklearn.metrics import average_precision_score, roc_auc_score, precision_score, recall_score, f1_score, accuracy_score
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ml"))
import features as F
from train import GRID, params, matrix

WORK, OUT = sys.argv[1], sys.argv[2]
REPEATS = int(os.environ.get("REPEATS", 3))
t0 = time.time()
full = pd.concat([pd.read_parquet(os.path.join(WORK, f"{s}.parquet")) for s in ["train", "val", "test"]], ignore_index=True)
full = full.sort_values(["user_id", "ts"], kind="stable").reset_index(drop=True)
FP = full["browser"].str.startswith("Chrome 79.0.3945.192") & (full["os"] == "Mac OS X 10.14.6")
full["fp"] = FP.astype(int)

# ---- Label-free Freeman et al. (2016)-style score on the full history ----------
# score(x,u) = sum_k log( p(x_k) / p(x_k | u) ), with p(x_k|u) smoothed towards p(x_k).
FEATS = ["ip", "asn", "country", "browser", "os", "device"]
succ_all = full[full.success == 1]
glob = {k: (succ_all[k].value_counts() / len(succ_all)).to_dict() for k in FEATS}
floor = 1.0 / len(succ_all)
fs = np.full(len(full), np.nan)
recs = full[["user_id", "success"] + FEATS].to_numpy()
prev_u, cnt, n_u = None, None, 0
for i in range(len(recs)):
    u, ok = recs[i, 0], recs[i, 1]
    if u != prev_u:
        prev_u, cnt, n_u = u, {k: Counter() for k in FEATS}, 0
    if ok == 1:
        s = 0.0
        for j, k in enumerate(FEATS):
            x = recs[i, 2 + j]; px = glob[k].get(x, floor)
            pxu = (cnt[k][x] + px) / (n_u + 1.0)
            s += math.log(px / pxu)
        fs[i] = s
        for j, k in enumerate(FEATS): cnt[k][recs[i, 2 + j]] += 1
        n_u += 1
full["freeman"] = fs
print("freeman done", round(time.time() - t0), flush=True)

S = full[full.success == 1].reset_index(drop=True)
y = S.label.to_numpy(); fp = S.fp.to_numpy().astype(bool)
user_pos = S.groupby("user_id")["label"].transform("max").to_numpy()
CFG = GRID["C"]

def rec_at(s, yy, budget):
    thr = np.quantile(s[yy == 0], 1 - budget); return float((s[yy == 1] > thr).mean())

UA = ["browser_freq", "os_freq", "device_freq"]; GEO = ["country_freq", "asn_freq"]
SETS = {
    "ua_only": UA, "geo_only": GEO, "time_rtt_only": ["hour", "rtt"],
    "behaviour_only": F.BEHAVIOUR_FEATURES + ["hour", "rtt"],
    "baseline_all_raw": F.BASELINE_FEATURES, "proposed": F.PROPOSED_FEATURES,
    "proposed_minus_ua": [f for f in F.PROPOSED_FEATURES if f not in UA + ["new_browser", "new_os", "new_device"]],
    "proposed_minus_ua_geo": [f for f in F.PROPOSED_FEATURES if f not in UA + GEO + ["new_browser", "new_os", "new_device"]],
}
res = {"n_scored": len(S), "n_pos": int(y.sum()), "n_pos_fp": int((y == 1)[fp].sum()), "n_legit_fp": int(((y == 0) & fp).sum()),
       "sets": {}, "fold_repeats": REPEATS}
oof = {k: [] for k in SETS}; folds = []
cf = {"orig": [], "swapped": []}
xfp = {k: {"with_fp_pos": [], "without_fp_pos": []} for k in ["baseline_all_raw", "proposed", "behaviour_only"]}
prev_idx = full.groupby("user_id").cumcount()
for rep in range(REPEATS):
    for i_tr, i_te in StratifiedGroupKFold(5, shuffle=True, random_state=100 + rep).split(S, user_pos, S["user_id"]):
        f_tr, f_te = S.iloc[i_tr], S.iloc[i_te]
        fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records"))
        ratio = float((f_tr.label == 0).sum() / f_tr.label.sum())
        yt = f_te.label.to_numpy(); fpt = f_te.fp.to_numpy().astype(bool)
        fold = {}
        for k, names in SETS.items():
            m = lgb.LGBMClassifier(**params(42 + rep, ratio, CFG)).fit(matrix(f_tr, fm, names), f_tr.label)
            s = m.predict_proba(matrix(f_te, fm, names))[:, 1]
            fold[k] = {"pr_auc": average_precision_score(yt, s), "roc_auc": roc_auc_score(yt, s), "rec5": rec_at(s, yt, .05), "rec1": rec_at(s, yt, .01),
                       "rec5_fp": rec_at(s[(yt == 0) | fpt], yt[(yt == 0) | fpt], .05) if (yt[fpt] == 1).any() else np.nan,
                       "rec5_nonfp": rec_at(s[(yt == 0) | ~fpt], yt[(yt == 0) | ~fpt], .05) if (yt[~fpt] == 1).any() else np.nan}
            if k == "proposed":
                # Counterfactual: the attacker spoofs the victim's previous browser/OS/device.
                te = f_te.copy(); idx = te.index[(te.label == 1)]
                thr = np.quantile(s[yt == 0], .95)
                for j in idx:
                    row = S.loc[j]
                    hist = full[(full.user_id == row.user_id) & (full.ts < row.ts)]
                    if len(hist):
                        h = hist.iloc[-1]
                        te.loc[j, ["browser", "os", "device"]] = [h.browser, h.os, h.device]
                        te.loc[j, ["new_browser", "new_os", "new_device"]] = 0.0
                s2 = m.predict_proba(matrix(te, fm, names))[:, 1]
                cf["orig"].append(float((s[yt == 1] > thr).mean())); cf["swapped"].append(float((s2[yt == 1] > thr).mean()))
        # Cross-fingerprint generalisation: remove fingerprint takeovers from training.
        keep = ~((f_tr.label == 1) & (f_tr.fp == 1))
        f_tr2 = f_tr[keep]; ratio2 = float((f_tr2.label == 0).sum() / f_tr2.label.sum())
        for k in xfp:
            names = SETS[k]
            for tag, trn, rr in [("with_fp_pos", f_tr, ratio), ("without_fp_pos", f_tr2, ratio2)]:
                m = lgb.LGBMClassifier(**params(42 + rep, rr, CFG)).fit(matrix(trn, fm, names), trn.label)
                s = m.predict_proba(matrix(f_te, fm, names))[:, 1]
                mask = (yt == 0) | fpt
                if (yt[fpt] == 1).any(): xfp[k][tag].append(rec_at(s[mask], yt[mask], .05))
        # Freeman on the same test fold
        sf = f_te["freeman"].to_numpy()
        fold["freeman_label_free"] = {"pr_auc": average_precision_score(yt, sf), "roc_auc": roc_auc_score(yt, sf), "rec5": rec_at(sf, yt, .05), "rec1": rec_at(sf, yt, .01),
            "rec5_fp": rec_at(sf[(yt == 0) | fpt], yt[(yt == 0) | fpt], .05) if (yt[fpt] == 1).any() else np.nan,
            "rec5_nonfp": rec_at(sf[(yt == 0) | ~fpt], yt[(yt == 0) | ~fpt], .05) if (yt[~fpt] == 1).any() else np.nan}
        folds.append(fold)
        print("fold", len(folds), round(time.time() - t0), flush=True)
for k in folds[0]:
    res["sets"][k] = {mt: {"mean": float(np.nanmean([f[k][mt] for f in folds])), "std": float(np.nanstd([f[k][mt] for f in folds]))} for mt in folds[0][k]}
res["counterfactual_ua_spoof_rec5"] = {k: {"mean": float(np.mean(v)), "std": float(np.std(v))} for k, v in cf.items()}
res["cross_fingerprint_rec5_on_fp_takeovers"] = {k: {t: {"mean": float(np.mean(v)), "std": float(np.std(v))} for t, v in d.items()} for k, d in xfp.items()}

# ---- Protocol sensitivity -------------------------------------------------------
# (a) spread of a single 70/30 user split; (b) row-level split; (c) balanced test sets
names = F.BASELINE_FEATURES; prs = []
for sd in range(30):
    rng = np.random.default_rng(1000 + sd)
    users = S.user_id.unique(); pos_u = S.loc[S.label == 1, "user_id"].unique()
    te_u = set(rng.choice(pos_u, int(.3 * len(pos_u)), replace=False)) | set(rng.choice(np.setdiff1d(users, pos_u), int(.3 * (len(users) - len(pos_u))), replace=False))
    mte = S.user_id.isin(te_u).to_numpy(); f_tr, f_te = S[~mte], S[mte]
    fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records")); ratio = float((f_tr.label == 0).sum() / f_tr.label.sum())
    m = lgb.LGBMClassifier(**params(42, ratio, CFG)).fit(matrix(f_tr, fm, names), f_tr.label)
    prs.append(average_precision_score(f_te.label, m.predict_proba(matrix(f_te, fm, names))[:, 1]))
res["single_split_pr_auc_baseline"] = {"min": float(min(prs)), "max": float(max(prs)), "mean": float(np.mean(prs)), "std": float(np.std(prs)), "n": len(prs), "values": prs}
print("splits done", round(time.time() - t0), flush=True)
# Row-level split (ignores users) vs grouped, and accuracy-style metrics on a 1:1 undersampled test set
rows = {"row_split": [], "balanced_test": []}
for sd, (i_tr, i_te) in enumerate(StratifiedKFold(5, shuffle=True, random_state=7).split(S, y)):
    f_tr, f_te = S.iloc[i_tr], S.iloc[i_te]
    fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records")); ratio = float((f_tr.label == 0).sum() / f_tr.label.sum())
    m = lgb.LGBMClassifier(**params(42, ratio, CFG)).fit(matrix(f_tr, fm, F.PROPOSED_FEATURES), f_tr.label)
    s = m.predict_proba(matrix(f_te, fm, F.PROPOSED_FEATURES))[:, 1]; yt = f_te.label.to_numpy()
    rows["row_split"].append({"pr_auc": average_precision_score(yt, s), "roc_auc": roc_auc_score(yt, s)})
    rng = np.random.default_rng(sd); neg = np.flatnonzero(yt == 0); pos = np.flatnonzero(yt == 1)
    sel = np.concatenate([pos, rng.choice(neg, len(pos), replace=False)])
    thr = np.quantile(s[yt == 0], .99)  # threshold at a 1% false-alarm budget on the real distribution
    pb = (s[sel] > thr).astype(int); yb = yt[sel]
    pr_real = (s > thr).astype(int)
    rows["balanced_test"].append({"acc_balanced": accuracy_score(yb, pb), "precision_balanced": precision_score(yb, pb), "recall": recall_score(yb, pb),
                                  "f1_balanced": f1_score(yb, pb), "precision_real": precision_score(yt, pr_real), "acc_real_all_negative": float(1 - yt.mean())})
res["protocol"] = {k: {mt: float(np.mean([r[mt] for r in v])) for mt in v[0]} for k, v in rows.items()}
res["secs"] = round(time.time() - t0)
json.dump(res, open(OUT, "w"), indent=1)
print(json.dumps({k: v for k, v in res.items() if k != "single_split_pr_auc_baseline"}, indent=1))
