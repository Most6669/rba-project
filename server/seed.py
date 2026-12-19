"""Seed SQLite with ~100 users and their login history from the TEST split
(users never seen in training). Timestamps are shifted by a whole number of
days so the last seeded login is about a day old (hour of day is preserved).

The last successful login of each user is held out and written to
holdout.json, so tests/replay_express.py can send it through the full
Express -> Flask path and compare the score with the offline one.
"""
import argparse, json, math, os, sqlite3, sys, time
import bcrypt
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--test-parquet", required=True)
ap.add_argument("--db", default=os.path.join(os.path.dirname(__file__), "rba.db"))
ap.add_argument("--n-users", type=int, default=100)
ap.add_argument("--model-bundle", help="if given, also seed ato-demo@example.com from the highest-risk test takeover")
ap.add_argument("--holdout", default=os.path.join(os.path.dirname(__file__), "holdout.json"))
a = ap.parse_args()
password = os.environ.get("SEED_PASSWORD")
if not password:
    sys.exit("set SEED_PASSWORD (not stored in the repository)")

df = pd.read_parquet(a.test_parquet)
cnt = df[df.success == 1].groupby("user_id").size()
ato_users = set(df.loc[df.label == 1, "user_id"])
cands = cnt[(cnt >= 5) & (~cnt.index.isin(ato_users))].sort_index()
users = cands.sample(n=min(a.n_users, len(cands)), random_state=42).index.tolist()
if os.path.exists(a.db):
    os.remove(a.db)
con = sqlite3.connect(a.db)
con.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE logins (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  ts REAL NOT NULL, ip TEXT, country TEXT, asn TEXT, browser TEXT, os TEXT, device TEXT, rtt REAL,
  success INTEGER NOT NULL, risk REAL, decision TEXT, source TEXT DEFAULT 'live');
CREATE INDEX logins_user_ts ON logins(user_id, ts);
""")
pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(10)).decode()
now = time.time()
holdout = []
for i, uid in enumerate(users, 1):
    email = f"user{i:03d}@example.com"
    cur = con.execute("INSERT INTO users (email, pw_hash) VALUES (?,?)", (email, pw_hash))
    rows = df[df.user_id == uid].sort_values("ts")
    last_ok = rows[rows.success == 1].index[-1]
    pos = rows.index.get_loc(last_ok)
    hist = rows.iloc[:pos]  # everything before the held-out login
    shift = math.ceil((now - 86400 - rows["ts"].iloc[pos]) / 86400) * 86400 - 86400
    for r in hist.itertuples():
        con.execute("INSERT INTO logins (user_id, ts, ip, country, asn, browser, os, device, rtt, success, source) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?, 'seed')",
                    (cur.lastrowid, r.ts + shift, r.ip, r.country, r.asn, r.browser, r.os, r.device,
                     None if pd.isna(r.rtt) else float(r.rtt), int(r.success)))
    h = rows.loc[last_ok]
    holdout.append({"email": email, "ts": float(h.ts + shift), "ip": h.ip, "country": h.country, "asn": h.asn,
                    "browser": h.browser, "os": h.os, "device": h.device,
                    "rtt": None if pd.isna(h.rtt) else float(h.rtt), "orig_index": int(last_ok),
                    "orig_ts": float(h.ts), "shift": shift})
if a.model_bundle:
    # Demo account: the history of a real (held-out) test-split takeover victim,
    # so the "takeover" scenario replays a genuine attack instead of invented values.
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ml"))
    import joblib
    from train import matrix
    b = joblib.load(a.model_bundle)
    ato = df[(df.label == 1) & (df.success == 1)]
    risk = b["model"].predict_proba(matrix(ato, b["freq_maps"], b["feature_names"]))[:, 1]
    idx = ato.index[int(risk.argmax())]
    u = df[(df.user_id == df.loc[idx, "user_id"]) & (df.index < idx)].sort_values("ts")
    h = df.loc[idx]
    shift = math.ceil((now - 86400 - h.ts) / 86400) * 86400 - 86400
    cur = con.execute("INSERT INTO users (email, pw_hash) VALUES (?,?)", ("ato-demo@example.com", pw_hash))
    for r in u.itertuples():
        con.execute("INSERT INTO logins (user_id, ts, ip, country, asn, browser, os, device, rtt, success, source) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?, 'seed')", (cur.lastrowid, r.ts + shift, r.ip, r.country, r.asn, r.browser,
                    r.os, r.device, None if pd.isna(r.rtt) else float(r.rtt), int(r.success)))
    json.dump({"email": "ato-demo@example.com", "offline_risk": float(risk.max()), "orig_index": int(idx),
               "ts": float(h.ts + shift), "ip": h.ip, "country": h.country, "asn": h.asn, "browser": h.browser,
               "os": h.os, "device": h.device, "rtt": None if pd.isna(h.rtt) else float(h.rtt), "n_history": len(u)},
              open(os.path.join(os.path.dirname(a.holdout), "ato_demo.json"), "w"), indent=1)
con.commit()
json.dump(holdout, open(a.holdout, "w"), indent=1)
print(f"seeded {len(users)} users, {con.execute('select count(*) from logins').fetchone()[0]} logins")
