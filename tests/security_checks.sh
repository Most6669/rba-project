#!/usr/bin/env bash
# Security checks (Section IV-C). Locally, S3/IAM are the moto mock with IAM
# enforcement; on AWS run the same aws-cli commands from the EC2 instance.
ROOT=$(cd "$(dirname "$0")/.." && pwd); VENV=${VENV:-$HOME/rba/venv}
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1"; fail=$((fail+1)); }
s3() { "$VENV/bin/python" - "$@" <<'PY'
import sys, boto3, botocore
op, key = sys.argv[1], sys.argv[2]
c = boto3.client("s3")
try:
    if op == "put": c.put_object(Bucket="rba-auth-cs489", Key=key, Body=b"probe")
    elif op == "get": c.get_object(Bucket="rba-auth-cs489", Key=key)
    elif op == "list": c.list_objects_v2(Bucket="rba-auth-cs489", MaxKeys=1)
    elif op == "delete": c.delete_object(Bucket="rba-auth-cs489", Key=key)
    print("OK")
except botocore.exceptions.ClientError as e:
    print(e.response["Error"]["Code"])
PY
}
# 1. IAM least privilege (EC2 role principal)
( source "$ROOT/infra/.mock-creds/rba-ec2-role.env"
  [ "$(s3 get raw/rba-dataset.zip)" = OK ] && echo "PASS  EC2 role can read raw/" || echo "FAIL  EC2 role can read raw/"
  [ "$(s3 put models/probe.txt)" = OK ] && echo "PASS  EC2 role can write models/" || echo "FAIL  EC2 role can write models/"
  r=$(s3 put raw/probe.txt); [ "$r" = AccessDenied ] && echo "PASS  EC2 role write to raw/ -> $r" || echo "FAIL  EC2 role write to raw/ -> $r"
  r=$(s3 delete processed/train.parquet); [ "$r" = AccessDenied ] && echo "PASS  EC2 role delete processed/ -> $r" || echo "FAIL  EC2 role delete -> $r"
) | tee /tmp/sec_iam.txt
pass=$((pass+$(grep -c ^PASS /tmp/sec_iam.txt))); fail=$((fail+$(grep -c ^FAIL /tmp/sec_iam.txt)))
# 2. Anonymous (public) access to an object is refused
code=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' http://127.0.0.1:5005/rba-auth-cs489/models/proposed.joblib)
[ "$code" = 403 ] && ok "anonymous GET of S3 object -> HTTP $code" || bad "anonymous GET of S3 object -> HTTP $code"
# 3. Express and Flask bound to loopback only; only 80/443 public
listen=$(ss -ltnH | awk '{print $4}')
echo "$listen" | grep -qE '^127\.0\.0\.1:3000$' && ok "Express listens on 127.0.0.1:3000 only" || bad "Express binding: $listen"
echo "$listen" | grep -qE '^127\.0\.0\.1:5000$' && ok "Flask/Gunicorn listens on 127.0.0.1:5000 only" || bad "Flask binding"
EXT=$(hostname -I | awk '{print $1}')
for p in 3000 5000; do
  timeout 3 bash -c "</dev/tcp/$EXT/$p" 2>/dev/null && bad "port $p reachable on $EXT" || ok "port $p not reachable on external interface $EXT"
done
# 4. HTTP -> HTTPS redirect and TLS
loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --noproxy '*' http://$EXT/)
[[ "$loc" == 301\ https://* ]] && ok "HTTP redirects to HTTPS ($loc)" || bad "HTTP redirect: $loc"
tls=$(echo | openssl s_client -connect $EXT:443 2>/dev/null | grep -E "Protocol|Cipher is" | head -2 | tr '\n' ' ')
[ -n "$tls" ] && ok "TLS: $tls" || bad "TLS handshake"
# 5. Account rate limit: wrong passwords in a row -> 429
codes=""
for i in $(seq 1 12); do
  codes="$codes $(curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' -X POST https://$EXT/api/login -H 'content-type: application/json' -d '{"email":"user050@example.com","password":"wrong"}')" # pragma: allowlist secret
done
echo "$codes" | grep -q 429 && ok "12 wrong passwords: $codes" || bad "no 429 after wrong passwords: $codes"
# 6. Secret scan of the repository
if "$VENV/bin/detect-secrets" scan --exclude-files '(node_modules|\.mock-creds|dist|\.db$)' "$ROOT" | "$VENV/bin/python" -c "import json,sys; r=json.load(sys.stdin)['results']; print(sum(len(v) for v in r.values())); sys.exit(1 if r else 0)"; then
  ok "detect-secrets: no secrets in repository"; else bad "detect-secrets found candidates"; fi
# 7. Passwords stored as bcrypt hashes only
h=$(sqlite3 "$ROOT/server/rba.db" "select pw_hash from users limit 1" 2>/dev/null || "$VENV/bin/python" -c "import sqlite3;print(sqlite3.connect('$ROOT/server/rba.db').execute('select pw_hash from users limit 1').fetchone()[0])")
[[ "$h" == \$2* ]] && ok "passwords stored as bcrypt (\$2b\$10\$...)" || bad "password hash format"
echo "passed=$pass failed=$fail"
