"""End-to-end login checks against a running deployment, using only the standard library.
Needs the test panel on (ALLOW_TEST_PANEL=1) for the context overrides.

  SEED_PASSWORD=... python tests/smoke.py --base https://<host> --otp-cmd "<command that prints the OTP log>"

--otp-cmd is how the one-time code is read: e.g. "type otp.log" locally, or an
"aws logs filter-log-events ..." call when the codes go to CloudWatch Logs.
"""
import argparse, json, os, re, ssl, subprocess, sys, time, urllib.request, urllib.error

ap = argparse.ArgumentParser()
ap.add_argument("--base", required=True)
ap.add_argument("--otp-cmd", required=True)
ap.add_argument("--insecure", action="store_true")
a = ap.parse_args()
PW = os.environ["SEED_PASSWORD"]
CTX = ssl._create_unverified_context() if a.insecure else None


def post(path, body):
    req = urllib.request.Request(a.base + path, json.dumps(body).encode(), {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30, context=CTX) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def otp(challenge):
    for _ in range(30):
        out = subprocess.run(a.otp_cmd, shell=True, capture_output=True, text=True).stdout
        m = re.search(rf"challenge={challenge} \S+ code=(\d{{6}})", out)
        if m: return m.group(1)
        time.sleep(2)
    sys.exit("one-time code not found")


ATTACK = {"country": "RO", "asn": "62350", "browser": "Chrome 79.0.3945.192.218", "os": "Mac OS X 10.14.6", "device": "desktop"}
results = []
def check(name, ok, detail):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + ": " + detail, flush=True)

s, r = post("/api/login", {"email": "user001@example.com", "password": PW})
check("normal login is allowed", s == 200 and r.get("outcome") == "allow", f"{s} {r.get('outcome')} risk={r.get('risk')}")
s, r = post("/api/login", {"email": "user001@example.com", "password": PW + "x"})
check("wrong password is rejected", s == 401, str(s))
s, r = post("/api/login", {"email": "nobody@example.com", "password": PW})
check("unknown user is rejected", s == 401, str(s))
s, r = post("/api/login", {"email": "user002@example.com", "password": PW, "test": ATTACK})
check("attacker context is blocked", s == 403 and r.get("outcome") == "block", f"{s} {r.get('outcome')} risk={r.get('risk')}")
s, r = post("/api/login", {"email": "user008@example.com", "password": PW, "test": {"country": "NO", "asn": "29695", "device": "desktop"}})
if s == 202:
    c = otp(r["challengeId"])
    s2, r2 = post("/api/otp", {"challengeId": r["challengeId"], "code": "000000" if c != "000000" else "111111"})
    s3, r3 = post("/api/otp", {"challengeId": r["challengeId"], "code": c})
    check("one-time code: wrong rejected, right accepted", s2 == 401 and s3 == 200 and "token" in r3, f"{s2} then {s3}")
else:
    check("new context asks for a one-time code", False, f"{s} {r.get('outcome')} risk={r.get('risk')}")
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
