"""Steady login load against the load balancer, to show Auto Scaling at work.
Each request is a real login (bcrypt + DynamoDB + model), spread over the demo users.

  SEED_PASSWORD=... python tests/load_alb.py --base http://<alb> --threads 32 --minutes 12 --out load.csv
Raise /rba/rate-limit-ip first: every request comes from one IP.
"""
import argparse, json, os, random, threading, time, urllib.request, urllib.error

ap = argparse.ArgumentParser()
ap.add_argument("--base", required=True); ap.add_argument("--threads", type=int, default=32)
ap.add_argument("--minutes", type=float, default=12); ap.add_argument("--out", required=True)
a = ap.parse_args()
PW = os.environ["SEED_PASSWORD"]
end = time.time() + a.minutes * 60
lock = threading.Lock(); rows = []


def worker():
    while time.time() < end:
        body = json.dumps({"email": f"user{random.randint(1, 100):03d}@example.com", "password": PW}).encode()
        req = urllib.request.Request(a.base + "/api/login", body, {"content-type": "application/json"})
        t = time.time()
        try:
            with urllib.request.urlopen(req, timeout=30) as r: code = r.status
        except urllib.error.HTTPError as e: code = e.code
        except Exception: code = 0
        with lock: rows.append((t, time.time() - t, code))


ts = [threading.Thread(target=worker, daemon=True) for _ in range(a.threads)]
for t in ts: t.start()
t0 = time.time()
while any(t.is_alive() for t in ts):
    time.sleep(60)
    with lock:
        last = [r for r in rows if r[0] > time.time() - 60]
    ok = sum(1 for r in last if r[2] in (200, 202, 403))
    lat = sorted(r[1] for r in last) or [0]
    print(f"{(time.time() - t0) / 60:4.1f} min  {len(last) / 60:5.1f} req/s  ok {ok}/{len(last)}  p50 {lat[len(lat) // 2] * 1000:.0f} ms  p95 {lat[int(len(lat) * .95)] * 1000:.0f} ms", flush=True)
with open(a.out, "w") as f:
    f.write("start,latency_s,status\n")
    for r in rows: f.write(f"{r[0]:.3f},{r[1]:.4f},{r[2]}\n")
