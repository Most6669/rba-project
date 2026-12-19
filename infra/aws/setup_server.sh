#!/usr/bin/env bash
# Installs or updates the app on the Ubuntu 24.04 instance. Run as root from a clone in /srv/rba/app:
#   RBA_BUCKET=<bucket> AWS_REGION=<region> PUBLIC_HOST=<a-b-c-d.sslip.io> infra/aws/setup_server.sh
# Needs models/proposed.joblib and processed/test.parquet in the bucket.
set -euo pipefail
: "${RBA_BUCKET:?}" "${AWS_REGION:?}" "${PUBLIC_HOST:?}"
export RBA_BUCKET AWS_REGION
APP=$(cd "$(dirname "$0")/../.." && pwd); DATA=/var/lib/rba; VENV=/srv/rba/venv

# 1 GB of RAM is tight for the build and the seeding step
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile; chmod 600 /swapfile; mkswap /swapfile; swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=300 update -q
apt-get -o DPkg::Lock::Timeout=300 install -yq nginx certbot python3-venv libgomp1 curl openssl
if ! command -v node >/dev/null; then
  curl -fsSL https://deb.nodesource.com/setup_24.x -o /tmp/nodesource.sh
  bash /tmp/nodesource.sh; apt-get -o DPkg::Lock::Timeout=300 install -yq nodejs
fi
id rba >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin rba
install -d -o rba -g rba -m 750 "$DATA"

[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$APP/infra/aws/requirements.txt"
(cd "$APP/server" && npm ci --omit=dev --no-fund)
(cd "$APP/web" && npm ci --no-fund && npx vite build)
rm -rf /srv/rba/web && cp -r "$APP/web/dist" /srv/rba/web

# Demo users: one random password, readable by root only
if [ ! -f "$DATA/rba.db" ]; then
  (umask 077; [ -f /root/rba-demo-password ] || openssl rand -hex 8 > /root/rba-demo-password)
  W=$(mktemp -d)
  (cd "$APP/ml" && "$VENV/bin/python" -c "
import sys, s3util
s3util.download('processed/test.parquet', sys.argv[1] + '/test.parquet')
s3util.download('models/proposed.joblib', sys.argv[1] + '/proposed.joblib')" "$W")
  SEED_PASSWORD=$(cat /root/rba-demo-password) "$VENV/bin/python" "$APP/server/seed.py" \
    --test-parquet "$W/test.parquet" --model-bundle "$W/proposed.joblib" \
    --db "$W/rba.db" --holdout "$DATA/holdout.json"
  install -o rba -g rba -m 600 "$W/rba.db" "$DATA/rba.db"; rm -rf "$W"
fi

cat > /etc/systemd/system/rba-risk.service <<UNIT
[Unit]
Description=Risk API (Flask)
Wants=network-online.target
After=network-online.target
[Service]
User=rba
WorkingDirectory=$APP/ml
Environment=RBA_BUCKET=$RBA_BUCKET AWS_REGION=$AWS_REGION PYTHONDONTWRITEBYTECODE=1
ExecStart=$VENV/bin/gunicorn -w 1 --timeout 120 -b 127.0.0.1:5000 api:app
Restart=always
RestartSec=5
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
# The test panel lets anyone fake their login context, so it stays off except during a demo.
cat > /etc/systemd/system/rba-auth.service <<UNIT
[Unit]
Description=Auth backend (Express)
After=rba-risk.service
[Service]
User=rba
WorkingDirectory=$APP/server
Environment=DB_PATH=$DATA/rba.db OTP_LOG=$DATA/otp.log ALLOW_TEST_PANEL=${ALLOW_TEST_PANEL:-0}
ExecStart=/usr/bin/node index.js
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q rba-risk rba-auth
systemctl restart rba-risk rba-auth

# Nginx starts on a self-signed certificate, then switches to Let's Encrypt
mkdir -p /etc/nginx/certs /var/www/certbot
[ -e /etc/nginx/certs/rba.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$PUBLIC_HOST" \
  -keyout /etc/nginx/certs/rba.key -out /etc/nginx/certs/rba.crt
install -m 644 "$APP/infra/nginx/rba.conf" /etc/nginx/sites-available/rba.conf
ln -sf /etc/nginx/sites-available/rba.conf /etc/nginx/sites-enabled/rba.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload-or-restart nginx
if certbot certonly --webroot -w /var/www/certbot -d "$PUBLIC_HOST" --non-interactive --agree-tos \
    --register-unsafely-without-email --keep-until-expiring --deploy-hook "systemctl reload nginx"; then
  ln -sf "/etc/letsencrypt/live/$PUBLIC_HOST/fullchain.pem" /etc/nginx/certs/rba.crt
  ln -sf "/etc/letsencrypt/live/$PUBLIC_HOST/privkey.pem" /etc/nginx/certs/rba.key
  systemctl reload nginx
else
  echo "WARNING: no Let's Encrypt certificate; browsers will warn about the self-signed one"
fi

for i in $(seq 30); do curl -fs http://127.0.0.1:5000/health && break; sleep 2; done
curl -fs http://127.0.0.1:3000/api/health
echo; echo "ready: https://$PUBLIC_HOST"
