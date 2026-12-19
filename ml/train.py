"""Steps 3-4: train the baseline and proposed models with the same classifier,
5 seeds each, choose decision thresholds on validation, evaluate on test,
and upload models + metrics to S3.

Scored population: successful logins (the risk API is only called after the
password is verified). Failed logins still feed the history features.

Usage: python train.py --work /data/work
"""
import argparse, json, os, platform, time

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (average_precision_score, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedGroupKFold

import features as F
import s3util

SEEDS = [42, 43, 44, 45, 46]
CHALLENGE_BUDGET = 0.05   # at most 5% of legitimate validation logins get an extra check
PRICE_PER_HOUR = {"t3.large": 0.0832, "t3.medium": 0.0416, "t3.xlarge": 0.1664}


# Small hyper-parameter grid, chosen per feature set by grouped 5-fold CV on
# train+validation users only (the test split is never used for selection).
# "w" is the exponent on the class ratio used as scale_pos_weight (1 = fully balanced).
GRID = {
    "A": dict(num_leaves=7, min_child_samples=200, n_estimators=300, learning_rate=0.03, w=0.5),
    "B": dict(num_leaves=7, min_child_samples=200, n_estimators=300, learning_rate=0.03, w=1.0),
    "C": dict(num_leaves=15, min_child_samples=50, n_estimators=300, learning_rate=0.03, w=0.5),
    "D": dict(num_leaves=3, min_child_samples=500, n_estimators=500, learning_rate=0.05, w=0.5),
}


def params(seed, ratio, cfg):
    c = dict(cfg); w = c.pop("w")
    return dict(subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
                scale_pos_weight=ratio ** w, random_state=seed, n_jobs=-1, verbose=-1, **c)


def grouped_cv(df, names, cfg, seed=42, k=5):
    user_pos = df.groupby("user_id")["label"].transform("max").to_numpy()
    aps, rocs = [], []
    for i_tr, i_te in StratifiedGroupKFold(k, shuffle=True, random_state=seed).split(df, user_pos, df["user_id"]):
        f_tr, f_te = df.iloc[i_tr], df.iloc[i_te]
        fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records"))
        ratio = float((f_tr.label == 0).sum() / max(1, f_tr.label.sum()))
        m = lgb.LGBMClassifier(**params(seed, ratio, cfg)).fit(matrix(f_tr, fm, names), f_tr.label.to_numpy())
        s = m.predict_proba(matrix(f_te, fm, names))[:, 1]
        aps.append(float(average_precision_score(f_te.label, s))); rocs.append(float(roc_auc_score(f_te.label, s)))
    return aps, rocs


def matrix(df, freq_maps, names):
    cols = {}
    for n in names:
        if n.endswith("_freq"):
            c = n[:-5]
            cols[n] = df[c].map(freq_maps[c]).fillna(0.0).astype(float).to_numpy()
        else:
            cols[n] = df[n].astype(float).to_numpy()
    return np.column_stack([cols[n] for n in names])


def thresholds_from_val(y, s):
    neg = np.sort(s[y == 0])
    challenge = float(neg[int(np.ceil((1 - CHALLENGE_BUDGET) * len(neg))) - 1]) + 1e-12
    p, r, t = precision_recall_curve(y, s)
    f1 = 2 * p * r / np.maximum(p + r, 1e-12)
    i = int(np.nanargmax(f1[:-1]))
    block = max(float(t[i]), challenge + 1e-9)
    return {"challenge": challenge, "block": block, "f1_threshold": float(t[i])}


def evaluate(y, s, th):
    pred_block = s >= th["block"]
    flagged = s >= th["challenge"]          # challenged or blocked
    pred_f1 = s >= th["f1_threshold"]
    neg = y == 0
    return {
        "pr_auc": float(average_precision_score(y, s)),
        "roc_auc": float(roc_auc_score(y, s)),
        "precision": float(precision_score(y, pred_f1, zero_division=0)),
        "recall": float(recall_score(y, pred_f1, zero_division=0)),
        "f1": float(f1_score(y, pred_f1, zero_division=0)),
        "fpr_at_f1_threshold": float(pred_f1[neg].mean()),
        "ato_caught_rate": float(flagged[y == 1].mean()),     # ATO challenged or blocked
        "ato_blocked_rate": float(pred_block[y == 1].mean()),
        "legit_challenge_rate": float(((s >= th["challenge"]) & (s < th["block"]))[neg].mean()),
        "legit_block_rate": float(pred_block[neg].mean()),
        "n_pos": int(y.sum()), "n": int(len(y)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="work")
    ap.add_argument("--instance", default=os.environ.get("INSTANCE_TYPE", "local-4vcpu"))
    a = ap.parse_args()
    t_all = time.time()
    d = {}
    for s in ["train", "val", "test"]:
        p = os.path.join(a.work, f"{s}.parquet")
        if not os.path.exists(p):
            s3util.download(f"processed/{s}.parquet", p)
        df = pd.read_parquet(p)
        d[s] = df[df["success"] == 1].reset_index(drop=True)
    tr, va, te = d["train"], d["val"], d["test"]
    freq_maps = F.fit_freq_maps(tr[F.CAT_FIELDS].to_dict("records"))
    pos_w = float((tr.label == 0).sum() / max(1, (tr.label == 1).sum()))
    y = {k: v["label"].to_numpy() for k, v in d.items()}
    results = {"population": "successful logins", "splits": {k: {"rows": len(v), "ato": int(v.label.sum())} for k, v in d.items()},
               "seeds": SEEDS, "challenge_budget": CHALLENGE_BUDGET, "models": {}}
    curves = {}
    trva = pd.concat([tr, va], ignore_index=True)
    chosen, results["tuning"] = {}, {}
    for kind, names in [("baseline", F.BASELINE_FEATURES), ("proposed", F.PROPOSED_FEATURES)]:
        scores = {}
        for g, cfg in GRID.items():
            aps, rocs = grouped_cv(trva, names, cfg)
            scores[g] = {"pr_auc_mean": float(np.mean(aps)), "roc_auc_mean": float(np.mean(rocs))}
            print("tune", kind, g, scores[g], flush=True)
        chosen[kind] = max(scores, key=lambda g: scores[g]["pr_auc_mean"])
        results["tuning"][kind] = {"grid": GRID, "cv": scores, "chosen": chosen[kind]}
    for kind, names in [("baseline", F.BASELINE_FEATURES), ("proposed", F.PROPOSED_FEATURES)]:
        cfg = GRID[chosen[kind]]
        Xtr, Xva, Xte = (matrix(x, freq_maps, names) for x in (tr, va, te))
        runs = []
        for seed in SEEDS:
            t0 = time.time()
            m = lgb.LGBMClassifier(**params(seed, pos_w, cfg)).fit(Xtr, y["train"])
            train_s = time.time() - t0
            sva, ste = m.predict_proba(Xva)[:, 1], m.predict_proba(Xte)[:, 1]
            th = thresholds_from_val(y["val"], sva)
            t1 = time.time(); m.predict_proba(Xte); infer_s = time.time() - t1
            ev = evaluate(y["test"], ste, th)
            ev.update(seed=seed, train_s=train_s, infer_us_per_row=infer_s / len(Xte) * 1e6,
                      val_pr_auc=float(average_precision_score(y["val"], sva)), thresholds=th)
            runs.append(ev)
            if seed == SEEDS[0]:
                bundle = {"model": m, "freq_maps": freq_maps, "feature_names": names, "kind": kind,
                          "thresholds": {"challenge": th["challenge"], "block": th["block"]},
                          "version": f"{kind}-seed{seed}-{time.strftime('%Y%m%d%H%M')}",
                          "hist_k": F.HIST_K}
                path = os.path.join(a.work, f"{kind}.joblib")
                joblib.dump(bundle, path)
                s3util.upload(path, f"models/{kind}.joblib")
                pd.DataFrame({"score": ste, "label": y["test"]}).to_parquet(os.path.join(a.work, f"test_scores_{kind}.parquet"))
                p, r, _ = precision_recall_curve(y["test"], ste)
                curves[kind] = {"precision": p.tolist(), "recall": r.tolist()}
                imp = dict(zip(names, m.booster_.feature_importance("gain").tolist()))
                results.setdefault("importance", {})[kind] = dict(sorted(imp.items(), key=lambda kv: -kv[1]))
            print(kind, seed, {k: round(v, 4) for k, v in ev.items() if isinstance(v, float)}, flush=True)
        keys = [k for k, v in runs[0].items() if isinstance(v, float) and k != "seed"]
        summ = {k: {"mean": float(np.mean([r[k] for r in runs])), "std": float(np.std([r[k] for r in runs]))} for k in keys}
        results["models"][kind] = {"features": names, "config": chosen[kind], "summary": summ, "runs": runs}

    # Reference points: a hand-written rule and an unsupervised Isolation Forest.
    rule = ((te["new_country"] == 1) | (te["new_asn"] == 1)).to_numpy().astype(float) + \
           0.5 * (te["new_device"] == 1).to_numpy()
    rule_th = {"challenge": 1.0, "block": 1.5, "f1_threshold": 1.0}
    results["reference"] = {"rule_new_country_or_asn": evaluate(y["test"], rule, rule_th)}
    Xtr_p = matrix(tr, freq_maps, F.PROPOSED_FEATURES)
    Xtr_p = np.nan_to_num(Xtr_p, nan=-1.0)
    t0 = time.time()
    iso = IsolationForest(n_estimators=200, max_samples=4096, random_state=42, n_jobs=-1).fit(Xtr_p)
    iso_train_s = time.time() - t0
    s_va = -iso.score_samples(np.nan_to_num(matrix(va, freq_maps, F.PROPOSED_FEATURES), nan=-1.0))
    s_te = -iso.score_samples(np.nan_to_num(matrix(te, freq_maps, F.PROPOSED_FEATURES), nan=-1.0))
    ev = evaluate(y["test"], s_te, thresholds_from_val(y["val"], s_va)); ev["train_s"] = iso_train_s
    results["reference"]["isolation_forest_proposed_features"] = ev

    # Robustness: grouped 5-fold CV over all users with the chosen configs
    # (positives are scarce, so one test split has wide error bars).
    full = pd.concat([tr, va, te], ignore_index=True)
    cv = {}
    for kind, names in [("baseline", F.BASELINE_FEATURES), ("proposed", F.PROPOSED_FEATURES),
                        ("proposed_no_n_prior", [n for n in F.PROPOSED_FEATURES if n != "n_prior"]),
                        ("behaviour_only", F.BEHAVIOUR_FEATURES + ["hour", "rtt"])]:
        aps, rocs = grouped_cv(full, names, GRID[chosen["proposed" if kind != "baseline" else "baseline"]])
        cv[kind] = {"pr_auc": aps, "roc_auc": rocs, "pr_auc_mean": float(np.mean(aps)), "pr_auc_std": float(np.std(aps)),
                    "roc_auc_mean": float(np.mean(rocs)), "roc_auc_std": float(np.std(rocs))}
        print("cv", kind, cv[kind]["pr_auc_mean"], cv[kind]["roc_auc_mean"], flush=True)
    results["grouped_cv"] = cv

    price = PRICE_PER_HOUR.get(a.instance, PRICE_PER_HOUR["t3.large"])
    for kind in ["baseline", "proposed"]:
        t = results["models"][kind]["summary"]["train_s"]["mean"]
        results["models"][kind]["cost_usd_per_training_at_t3_large"] = t / 3600 * price
    results["environment"] = {"instance": a.instance, "python": platform.python_version(),
                              "lightgbm": lgb.__version__, "sklearn": sklearn.__version__,
                              "pandas": pd.__version__, "numpy": np.__version__, "cpu_count": os.cpu_count()}
    results["total_s"] = time.time() - t_all
    with open(os.path.join(a.work, "metrics.json"), "w") as fh:
        json.dump(results, fh, indent=2)
    with open(os.path.join(a.work, "pr_curves.json"), "w") as fh:
        json.dump(curves, fh)
    s3util.upload(os.path.join(a.work, "metrics.json"), "models/metrics.json")
    s3util.upload(os.path.join(a.work, "metrics.json"), "logs/metrics.json")
    print("done in", round(results["total_s"], 1), "s")


if __name__ == "__main__":
    main()
