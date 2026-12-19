"""Fig. 2 (precision-recall, both models) and Fig. 3 (throughput vs Gunicorn workers)."""
import csv, json, os, sys
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
work, load, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
BLUE, ORANGE, INK, INK2, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e7e7e7"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#c2c2c2", "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False})
m = json.load(open(os.path.join(work, "metrics.json")))
# Pooled out-of-fold scores from one grouped 5-fold CV over all 140 successful
# takeovers (a single 21-positive test split gives a curve dominated by noise).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ml"))
import numpy as np, pandas as pd, lightgbm as lgb
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.model_selection import StratifiedGroupKFold
import features as F
from train import GRID as HP_GRID, params, matrix
full = pd.concat([pd.read_parquet(os.path.join(work, f"{s}.parquet")) for s in ["train", "val", "test"]], ignore_index=True)
full = full[full.success == 1].reset_index(drop=True)
up = full.groupby("user_id")["label"].transform("max").to_numpy()
oof = {k: np.zeros(len(full)) for k in ["baseline", "proposed"]}
for i_tr, i_te in StratifiedGroupKFold(5, shuffle=True, random_state=42).split(full, up, full["user_id"]):
    f_tr, f_te = full.iloc[i_tr], full.iloc[i_te]
    fm = F.fit_freq_maps(f_tr[F.CAT_FIELDS].to_dict("records")); ratio = float((f_tr.label == 0).sum() / f_tr.label.sum())
    for k, names in [("baseline", F.BASELINE_FEATURES), ("proposed", F.PROPOSED_FEATURES)]:
        mdl = lgb.LGBMClassifier(**params(42, ratio, HP_GRID[m["tuning"][k]["chosen"]])).fit(matrix(f_tr, fm, names), f_tr.label)
        oof[k][i_te] = mdl.predict_proba(matrix(f_te, fm, names))[:, 1]
fig, ax = plt.subplots(figsize=(4.6, 3.4), dpi=200)
for k, col, lab in [("baseline", BLUE, "Baseline (login fields)"), ("proposed", ORANGE, "Proposed (+ behaviour change)")]:
    p, r, _ = precision_recall_curve(full.label, oof[k]); ap = average_precision_score(full.label, oof[k])
    ax.step(r, p, where="post", color=col, lw=2, label=f"{lab}, AP={ap:.2f}")
    print(k, "pooled OOF AP", round(ap, 3))
ax.set_xlabel(f"Recall ({int(full.label.sum())} account takeovers, out-of-fold)"); ax.set_ylabel("Precision"); ax.set_xlim(0, 1.02); ax.set_ylim(0, 1.02)
ax.grid(color=GRID, lw=0.6); ax.legend(frameon=False, fontsize=8, loc="upper right")
fig.tight_layout(); fig.savefig(os.path.join(out, "fig2_pr_curve.png")); plt.close(fig)

rows = {}
for w in [1, 2, 4]:
    for t in ["score", "login"]:
        f = os.path.join(load, f"w{w}_{t}_stats.csv")
        if not os.path.exists(f): continue
        agg = [r for r in csv.DictReader(open(f)) if r["Name"] == "Aggregated"][0]
        rows[(w, t)] = float(agg["Requests/s"])
if rows:
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.8), dpi=200)
    for ax, t, title, col in [(axes[0], "score", "Risk API /score (direct)", ORANGE), (axes[1], "login", "/api/login via Nginx (end to end)", BLUE)]:
        ws = [w for w in [1, 2, 4] if (w, t) in rows]; v = [rows[(w, t)] for w in ws]
        ax.bar([str(w) for w in ws], v, color=col, width=0.55)
        for i, x in enumerate(v): ax.text(i, x, f"{x:.0f}", ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_title(title, fontsize=9, color=INK); ax.set_xlabel("Gunicorn workers"); ax.grid(axis="y", color=GRID, lw=0.6)
    axes[0].set_ylabel("Requests per second")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig3_scalability.png")); plt.close(fig)
print("figures written")
