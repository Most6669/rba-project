"""Full-path replay: each seeded user's held-out login is sent through
Express (/api/login with the test panel), which reads the history from SQLite
and calls Flask. The returned risk must equal the offline risk of the same
test-split row. Requires a freshly seeded DB and ALLOW_TEST_PANEL=1.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ml"))
import joblib, numpy as np, pandas as pd, requests
from train import matrix

ap = argparse.ArgumentParser()
ap.add_argument("--work", required=True); ap.add_argument("--holdout", required=True)
ap.add_argument("--base", default="http://127.0.0.1:3000"); ap.add_argument("--model", default="proposed")
ap.add_argument("--out")
a = ap.parse_args()
pw = os.environ["SEED_PASSWORD"]
b = joblib.load(os.path.join(a.work, f"{a.model}.joblib"))
df = pd.read_parquet(os.path.join(a.work, "test.parquet"))
diffs, agree, outcomes = [], 0, {}
for h in json.load(open(a.holdout)):
    off = float(b["model"].predict_proba(matrix(df.loc[[h["orig_index"]]], b["freq_maps"], b["feature_names"]))[0, 1])
    test = {k: h[k] for k in ["ip", "country", "asn", "browser", "os", "device", "rtt", "ts"]}
    r = requests.post(a.base + "/api/login", json={"email": h["email"], "password": pw, "test": test}).json()
    diffs.append(abs(r["risk"] - off)); outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
    from features import decide
    agree += r["outcome"] == decide(off, b["thresholds"])
res = {"n": len(diffs), "max_abs_diff": max(diffs), "mean_abs_diff": float(np.mean(diffs)),
       "decision_agreement": agree / len(diffs), "outcomes": outcomes}
print(json.dumps(res, indent=2))
if a.out: json.dump(res, open(a.out, "w"), indent=2)
sys.exit(0 if res["max_abs_diff"] < 1e-6 else 1)
