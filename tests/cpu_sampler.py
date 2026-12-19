"""Samples CPU use of the gunicorn, node and nginx processes once a second."""
import json, sys, time
import psutil
out, secs = sys.argv[1], int(sys.argv[2])
def procs():
    ps = {}
    for p in psutil.process_iter(["name", "cmdline"]):
        c = " ".join(p.info["cmdline"] or [])
        k = "gunicorn" if "gunicorn" in c else "node" if p.info["name"] == "node" else "nginx" if "nginx" in (p.info["name"] or "") else "locust" if "locust" in c else None
        if k: ps.setdefault(k, []).append(p)
    return ps
ps = procs(); [p.cpu_percent(None) for v in ps.values() for p in v]; psutil.cpu_percent(None)
samples = []
for _ in range(secs):
    time.sleep(1)
    s = {"total": psutil.cpu_percent(None)}
    for k, v in ps.items():
        tot = 0.0
        for p in v:
            try: tot += p.cpu_percent(None)
            except psutil.Error: pass
        s[k] = tot
    samples.append(s)
keys = samples[0].keys()
json.dump({"samples": samples, "mean": {k: sum(s.get(k, 0) for s in samples[3:-3]) / max(1, len(samples) - 6) for k in keys}}, open(out, "w"), indent=1)
