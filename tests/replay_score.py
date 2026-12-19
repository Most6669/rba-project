"""Replay test: training/serving feature parity.

Picks 200 successful test-split logins (all test takeovers + random others),
sends each one with its user's previous logins (raw records) to the Flask
POST /score, and compares the API's risk with the offline risk computed from
the feature columns that preprocess.py stored (the training path).
Usage: python replay_score.py --work ~/rba/work --api http://127.0.0.1:5000 --model proposed
"""
import argparse, json, math, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ml"))
import joblib, numpy as np, pandas as pd, requests
import features as F
from train import matrix

ap = argparse.ArgumentParser()
ap.add_argument("--work", required=True); ap.add_argument("--api", default="http://127.0.0.1:5000")
ap.add_argument("--model", default="proposed"); ap.add_argument("--n", type=int, default=200)
ap.add_argument("--out", default=None)
a = ap.parse_args()
b = joblib.load(os.path.join(a.work, f"{a.model}.joblib"))
health = requests.get(a.api + "/health").json()
assert health["version"] == b["version"], (health["version"], b["version"])
df = pd.read_parquet(os.path.join(a.work, "test.parquet"))
succ = df[df.success == 1]
pick = pd.concat([succ[succ.label == 1], succ[succ.label == 0].sample(a.n - int(succ.label.sum()), random_state=42)])
REC = ["ts", "ip", "country", "asn", "browser", "os", "device", "rtt", "success"]
def rec(r):
    d = {k: r[k] for k in REC}
    d["rtt"] = None if pd.isna(d["rtt"]) else float(d["rtt"]); d["success"] = int(d["success"]); d["ts"] = float(d["ts"])
    return d
offline = b["model"].predict_proba(matrix(pick, b["freq_maps"], b["feature_names"]))[:, 1]
diffs, decis_match, lat = [], 0, []
for (idx, r), off in zip(pick.iterrows(), offline):
    u = df[(df.user_id == r.user_id) & (df.index < idx)].tail(F.HIST_K)
    body = {"attempt": rec(r), "history": [rec(h) for _, h in u.iterrows()]}
    t = time.perf_counter(); s = requests.post(a.api + "/score", json=body).json(); lat.append((time.perf_counter() - t) * 1000)
    diffs.append(abs(s["risk"] - off))
    decis_match += s["decision"] == F.decide(off, b["thresholds"])
res = {"model": b["version"], "n": len(pick), "n_ato": int(pick.label.sum()), "max_abs_diff": float(max(diffs)),
       "mean_abs_diff": float(np.mean(diffs)), "decision_agreement": decis_match / len(pick),
       "within_1e-6": int(sum(d <= 1e-6 for d in diffs)),
       "http_latency_ms_p50": float(np.percentile(lat, 50)), "http_latency_ms_p95": float(np.percentile(lat, 95))}
print(json.dumps(res, indent=2))
if a.out: json.dump(res, open(a.out, "w"), indent=2)
sys.exit(0 if res["max_abs_diff"] < 1e-6 else 1)
