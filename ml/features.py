"""Single source of truth for login-risk features.

Both training (train.py / preprocess.py) and serving (api.py) import this
module, so a login scored online goes through exactly the same code as a
login in the test set. Features for an attempt depend only on the attempt
itself and on at most HIST_K earlier logins of the same user, which is also
what the Express backend sends to the API.

A login record is a dict with keys:
    ts       float, Unix epoch seconds
    ip       str
    country  str
    asn      str
    browser  str   (browser name and version)
    os       str   (OS name and version)
    device   str   (device type)
    rtt      float | None  (round-trip time, ms)
    success  int   (1 = password correct)
"""
from __future__ import annotations

import math
from typing import Iterable, Sequence

HIST_K = 50  # number of earlier logins considered, in training and in serving

CAT_FIELDS = ["country", "asn", "browser", "os", "device"]

# Baseline: raw login fields only (categoricals are frequency-encoded later).
BASELINE_FEATURES = [f"{c}_freq" for c in CAT_FIELDS] + ["hour", "rtt"]

# Proposed: baseline + behaviour change relative to the user's own history.
BEHAVIOUR_FEATURES = [
    "new_country", "new_asn", "new_browser", "new_os", "new_device", "new_ip",
    "n_prior", "hours_since_last", "failed_24h", "hour_dev", "rtt_dev",
]
PROPOSED_FEATURES = BASELINE_FEATURES + BEHAVIOUR_FEATURES


def _hour(ts: float) -> float:
    return (ts % 86400.0) / 3600.0  # UTC hour of day, fractional


def _circ_mean_hour(hours: Iterable[float]) -> float:
    s = c = 0.0
    for h in hours:
        a = h / 24.0 * 2 * math.pi
        s += math.sin(a)
        c += math.cos(a)
    a = math.atan2(s, c)
    return (a / (2 * math.pi) * 24.0) % 24.0


def _circ_dist(a: float, b: float) -> float:
    d = abs(a - b) % 24.0
    return min(d, 24.0 - d)


def _is_num(x) -> bool:
    return x is not None and not (isinstance(x, float) and math.isnan(x))


def raw_features(cur: dict, history: Sequence[dict]) -> dict:
    """Compute un-encoded features for `cur` given earlier logins (oldest first)."""
    hist = list(history)[-HIST_K:]
    ts = float(cur["ts"])
    rtt = cur.get("rtt")
    f = {c: str(cur.get(c, "unknown")) for c in CAT_FIELDS}
    f["hour"] = _hour(ts)
    f["rtt"] = float(rtt) if _is_num(rtt) else float("nan")

    n = len(hist)
    f["n_prior"] = float(n)
    if n == 0:
        for c in CAT_FIELDS + ["ip"]:
            f[f"new_{c}"] = 1.0
        f["hours_since_last"] = -1.0
        f["failed_24h"] = 0.0
        f["hour_dev"] = -1.0
        f["rtt_dev"] = -1.0
        return f

    for c in CAT_FIELDS + ["ip"]:
        seen = {str(h.get(c, "unknown")) for h in hist}
        f[f"new_{c}"] = 0.0 if str(cur.get(c, "unknown")) in seen else 1.0
    f["hours_since_last"] = max(0.0, (ts - float(hist[-1]["ts"])) / 3600.0)
    f["failed_24h"] = float(sum(1 for h in hist
                                if int(h.get("success", 1)) == 0 and ts - float(h["ts"]) <= 86400.0))
    f["hour_dev"] = _circ_dist(f["hour"], _circ_mean_hour(_hour(float(h["ts"])) for h in hist))
    rtts = sorted(float(h["rtt"]) for h in hist if _is_num(h.get("rtt")))
    if rtts and _is_num(rtt):
        m = len(rtts)
        med = rtts[m // 2] if m % 2 else 0.5 * (rtts[m // 2 - 1] + rtts[m // 2])
        f["rtt_dev"] = abs(float(rtt) - med) / (med + 1.0)
    else:
        f["rtt_dev"] = -1.0
    return f


def fit_freq_maps(rows: Iterable[dict]) -> dict:
    """Frequency encoders for the categorical fields, fitted on training rows only."""
    counts = {c: {} for c in CAT_FIELDS}
    total = 0
    for r in rows:
        total += 1
        for c in CAT_FIELDS:
            v = r[c]
            counts[c][v] = counts[c].get(v, 0) + 1
    return {c: {k: v / total for k, v in d.items()} for c, d in counts.items()}


def encode(raw: dict, freq_maps: dict, feature_names: Sequence[str]) -> list[float]:
    """Turn raw features into the model's numeric vector (unknown category -> 0)."""
    out = []
    for name in feature_names:
        if name.endswith("_freq"):
            c = name[:-5]
            out.append(float(freq_maps[c].get(raw[c], 0.0)))
        else:
            out.append(float(raw[name]))
    return out


def decide(risk: float, thresholds: dict) -> str:
    if risk >= thresholds["block"]:
        return "block"
    if risk >= thresholds["challenge"]:
        return "challenge"
    return "allow"
