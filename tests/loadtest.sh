#!/usr/bin/env bash
# Scalability test: Gunicorn with 1, 2 and 4 workers. For each, runs Locust
# against /score (direct) and /api/login (through Nginx), and samples CPU.
# Env: SEED_PASSWORD, HOLDOUT, CREDS (EC2-role env file), OUT (results dir)
set -u
VENV=${VENV:-$HOME/rba/venv}; ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/results/load}; mkdir -p "$OUT"
DUR=${DUR:-40s}; USERS_SCORE=${USERS_SCORE:-32}; USERS_LOGIN=${USERS_LOGIN:-32}
for W in 1 2 4; do
  pkill -f "gunicorn.*api:app" ; sleep 2
  (source "$CREDS"; cd "$ROOT/ml"; NO_PROXY=127.0.0.1,localhost "$VENV/bin/gunicorn" -w $W -b 127.0.0.1:5000 api:app >> /tmp/gunicorn.log 2>&1 &)
  sleep 6; curl -s 127.0.0.1:5000/health >/dev/null || { echo "api down"; exit 1; }
  for T in ${TARGETS:-score login}; do
    if [ $T = score ]; then HOST=http://127.0.0.1:5000; U=$USERS_SCORE; else HOST=https://127.0.0.1; U=$USERS_LOGIN; fi
    "$VENV/bin/python" "$ROOT/tests/cpu_sampler.py" "$OUT/cpu_w${W}_${T}.json" 40 &
    SAMPLER=$!
    env -u REQUESTS_CA_BUNDLE -u CURL_CA_BUNDLE -u SSL_CERT_FILE TARGET=$T NO_PROXY=127.0.0.1,localhost "$VENV/bin/locust" -f "$ROOT/tests/locustfile.py" --headless -u $U -r $U -t $DUR \
      --host $HOST --csv "$OUT/w${W}_${T}" --only-summary > "$OUT/w${W}_${T}.log" 2>&1
    wait $SAMPLER
    echo "workers=$W target=$T done"
  done
done
