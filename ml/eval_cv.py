"""Repeated grouped CV (5 repeats x 5 folds, split by user) over all sampled users,
comparing baseline and proposed with their CV-chosen configs on identical folds.
Reports mean/std, paired differences and a Wilcoxon signed-rank test, plus
recall at a fixed 5% challenge rate for legitimate logins.
Usage: python eval_cv.py --work ~/rba/work
"""
import argparse, json, os, time
import numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import wilcoxon
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
import features as F
from train import GRID, params, matrix

ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--repeats", type=int, default=5)
a = ap.parse_args()
m = json.load(open(os.path.join(a.work, "metrics.json")))
cfg = {k: GRID[m["tuning"][k]["chosen"]] for k in ["baseline", "proposed"]}
full = pd.concat([pd.read_parquet(os.path.join(a.work, f"{s}.parquet")) for s in ["train", "val", "test"]], ignore_index=True)
full = full[full.success == 1].reset_index(drop=True)
user_pos = full.groupby("user_id")["label"].transform("max").to_numpy()
SETS = {"baseline": (F.BASELINE_FEATURES, cfg["baseline"]), "proposed": (F.PROPOSED_FEATURES, cfg["proposed"]),
        "proposed_no_n_prior": ([f for f in F.PROPOSED_FEATURES if f != "n_prior"], cfg["proposed"]),
        "behaviour_only": (F.BEHAVIOUR_FEATURES + ["hour", "rtt"], cfg["proposed"])}
res = {k: {"pr_auc": [], "roc_auc": [], "recall_at_5pct": []} for k in SETS}
t0 = time.time()
for rep in range(a.repeats):
    for i_tr, i_te in StratifiedGroupKFold(5, shuffle=True, random_state=100 + rep).split(full, user_pos, full["user_id"]):
        f_tr, f_te = full.iloc[i_tr], full.iloc[i_te]
        fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records"))
        ratio = float((f_tr.label == 0).sum() / max(1, f_tr.label.sum()))
        y = f_te.label.to_numpy()
        for k, (names, c) in SETS.items():
            mdl = lgb.LGBMClassifier(**params(42 + rep, ratio, c)).fit(matrix(f_tr, fm, names), f_tr.label.to_numpy())
            s = mdl.predict_proba(matrix(f_te, fm, names))[:, 1]
            thr = np.quantile(s[y == 0], 0.95)
            res[k]["pr_auc"].append(float(average_precision_score(y, s)))
            res[k]["roc_auc"].append(float(roc_auc_score(y, s)))
            res[k]["recall_at_5pct"].append(float((s[y == 1] > thr).mean()))
    print("repeat", rep, "done", round(time.time() - t0), "s", flush=True)
out = {"folds": a.repeats * 5, "configs": {k: m["tuning"][k]["chosen"] for k in cfg}, "sets": {}}
for k, v in res.items():
    out["sets"][k] = {mt: {"mean": float(np.mean(x)), "std": float(np.std(x)), "values": x} for mt, x in v.items()}
for mt in ["pr_auc", "roc_auc", "recall_at_5pct"]:
    b, p = np.array(res["baseline"][mt]), np.array(res["proposed"][mt])
    d = p - b
    out.setdefault("paired", {})[mt] = {"mean_diff": float(d.mean()), "std_diff": float(d.std()),
        "proposed_wins": int((d > 0).sum()), "ties": int((d == 0).sum()),
        "wilcoxon_p": float(wilcoxon(p, b).pvalue) if np.any(d != 0) else 1.0}
json.dump(out, open(os.path.join(a.work, "cv_repeated.json"), "w"), indent=2)
print(json.dumps({k: {mt: round(v[mt]["mean"], 3) for mt in v} for k, v in out["sets"].items()}, indent=1))
print(json.dumps(out["paired"], indent=1))
