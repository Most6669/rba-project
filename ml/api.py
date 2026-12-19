"""Flask risk API (run by Gunicorn on 127.0.0.1:5000).

On start-up each worker downloads the model bundle from S3 (models/<name>.joblib)
and loads it. POST /score builds features with features.py, the same module
training used, and returns {risk, decision, features}.

Env: RBA_MODEL = proposed | baseline (default proposed), RBA_BUCKET, MODEL_DIR.
"""
import os, time
import joblib
import numpy as np
from flask import Flask, jsonify, request

import features as F
import s3util

MODEL_NAME = os.environ.get("RBA_MODEL", "proposed")
MODEL_DIR = os.environ.get("MODEL_DIR", "/tmp/rba-models")


def _load():
    path = os.path.join(MODEL_DIR, f"{MODEL_NAME}-{os.getpid()}.joblib")
    t = time.time()
    s3util.download(f"models/{MODEL_NAME}.joblib", path)
    b = joblib.load(path)
    b["load_s"] = round(time.time() - t, 3)
    b["model"].set_params(n_jobs=1)  # one thread per Gunicorn worker
    return b


BUNDLE = _load()
app = Flask(__name__)
REQUIRED = {"ts", "country", "asn", "browser", "os", "device"}


@app.get("/health")
def health():
    return jsonify(status="ok", model=MODEL_NAME, version=BUNDLE["version"],
                   source=f"s3://{s3util.BUCKET}/models/{MODEL_NAME}.joblib",
                   thresholds=BUNDLE["thresholds"], load_s=BUNDLE["load_s"], pid=os.getpid())


@app.post("/score")
def score():
    body = request.get_json(silent=True) or {}
    cur, hist = body.get("attempt"), body.get("history", [])
    if not isinstance(cur, dict) or not REQUIRED.issubset(cur) or not isinstance(hist, list):
        return jsonify(error="attempt with ts,country,asn,browser,os,device required"), 400
    hist = sorted(hist, key=lambda h: float(h["ts"]))[-F.HIST_K:]
    t = time.perf_counter()
    raw = F.raw_features(cur, hist)
    x = np.array([F.encode(raw, BUNDLE["freq_maps"], BUNDLE["feature_names"])])
    risk = float(BUNDLE["model"].predict_proba(x)[0, 1])
    ms = (time.perf_counter() - t) * 1000
    out = {k: v for k, v in raw.items() if k in BUNDLE["feature_names"] or k in F.BEHAVIOUR_FEATURES}
    out = {k: (None if isinstance(v, float) and np.isnan(v) else v) for k, v in out.items()}
    return jsonify(risk=risk, decision=F.decide(risk, BUNDLE["thresholds"]), model=MODEL_NAME,
                   version=BUNDLE["version"], features=out, model_ms=round(ms, 3))
