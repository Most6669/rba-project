"""Load test. TARGET=score hits Flask POST /score directly (model + features only);
TARGET=login hits POST /api/login through Nginx/HTTPS (bcrypt + SQLite + Flask)."""
import json, os, random
from locust import HttpUser, task, constant

TARGET = os.environ.get("TARGET", "score")
PW = os.environ.get("SEED_PASSWORD", "")
HOLD = json.load(open(os.environ["HOLDOUT"]))
COUNTRIES = ["NO", "NO", "NO", "US", "RO", "BR"]
# A fixed, realistic history of 50 logins so every /score call does the same work.
HIST = [{"ts": 1.7e9 + i * 86400, "ip": f"81.167.1.{i % 5}", "country": "NO", "asn": "29695", "browser": "Chrome 79.0.3945",
         "os": "Windows 10", "device": "desktop", "rtt": 500.0 + i, "success": 1} for i in range(50)]


class Client(HttpUser):
    wait_time = constant(0)

    def on_start(self):
        self.client.verify = False

    @task
    def go(self):
        h = random.choice(HOLD)
        ctx = {k: h[k] for k in ["ip", "country", "asn", "browser", "os", "device", "rtt"]}
        ctx["country"] = random.choice(COUNTRIES)
        if TARGET == "score":
            self.client.post("/score", json={"attempt": dict(ctx, ts=1.7e9 + 51 * 86400, success=1), "history": HIST}, name="/score")
        else:
            self.client.post("/api/login", json={"email": h["email"], "password": PW, "test": ctx}, name="/api/login",
                             catch_response=False)
