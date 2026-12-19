#!/usr/bin/env bash
# Starts a moto S3/IAM mock on 127.0.0.1:5005 with IAM enforcement after the 9 bootstrap calls.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"; VENV="${VENV:-$HOME/rba/venv}"
pkill -f "moto_server.*5005" 2>/dev/null || true; sleep 1
INITIAL_NO_AUTH_ACTION_COUNT=9 nohup "$VENV/bin/moto_server" -H 127.0.0.1 -p 5005 > /tmp/moto.log 2>&1 &
sleep 3
AWS_ENDPOINT_URL=http://127.0.0.1:5005 "$VENV/bin/python" "$HERE/mock_aws_setup.py"
