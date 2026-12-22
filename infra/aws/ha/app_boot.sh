#!/usr/bin/env bash
# First boot of an app server in the Auto Scaling group (Ubuntu 24.04, private subnet).
# Called from the launch template's user data with RBA_BUCKET, AWS_REGION, TABLE and
# LOG_PREFIX set. Internet access (apt, pip, npm) goes through the NAT gateway;
# S3 and DynamoDB go through the VPC gateway endpoints.
set -euxo pipefail
: "${RBA_BUCKET:?}" "${AWS_REGION:?}" "${TABLE:?}" "${LOG_PREFIX:?}"
APP=/srv/rba/app; VENV=/srv/rba/venv; LOGS=/var/log/rba
export DEBIAN_FRONTEND=noninteractive HOME=/root

# 1 GB of RAM: swap keeps pip and the model load from running out of memory
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile; chmod 600 /swapfile; mkswap /swapfile; swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
apt-get -o DPkg::Lock::Timeout=300 update -q
apt-get -o DPkg::Lock::Timeout=300 install -yq python3-venv libgomp1 curl unzip
if ! command -v node >/dev/null; then
  curl -fsSL https://deb.nodesource.com/setup_24.x -o /tmp/nodesource.sh
  bash /tmp/nodesource.sh; apt-get -o DPkg::Lock::Timeout=300 install -yq nodejs
fi

# CloudWatch agent: ships the app logs to CloudWatch Logs and sends memory/disk metrics
curl -fsSL -o /tmp/cwagent.deb "https://amazoncloudwatch-agent-$AWS_REGION.s3.$AWS_REGION.amazonaws.com/ubuntu/amd64/latest/amazon-cloudwatch-agent.deb"
dpkg -i /tmp/cwagent.deb
install -d -m 755 "$LOGS"
cat > /opt/aws/amazon-cloudwatch-agent/etc/rba.json <<JSON
{
  "agent": {"run_as_user": "root"},
  "logs": {"logs_collected": {"files": {"collect_list": [
    {"file_path": "$LOGS/auth.log", "log_group_name": "$LOG_PREFIX/app", "log_stream_name": "{instance_id}"},
    {"file_path": "$LOGS/risk.log", "log_group_name": "$LOG_PREFIX/risk", "log_stream_name": "{instance_id}"},
    {"file_path": "$LOGS/otp.log", "log_group_name": "$LOG_PREFIX/otp", "log_stream_name": "{instance_id}"},
    {"file_path": "/var/log/rba-setup.log", "log_group_name": "$LOG_PREFIX/setup", "log_stream_name": "{instance_id}"}
  ]}}},
  "metrics": {
    "namespace": "RBA",
    "append_dimensions": {"AutoScalingGroupName": "\${aws:AutoScalingGroupName}", "InstanceId": "\${aws:InstanceId}"},
    "aggregation_dimensions": [["AutoScalingGroupName"]],
    "metrics_collected": {"mem": {"measurement": ["mem_used_percent"]}, "disk": {"measurement": ["used_percent"], "resources": ["/"]}}
  }
}
JSON
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s \
  -c file:/opt/aws/amazon-cloudwatch-agent/etc/rba.json

id rba >/dev/null 2>&1 || useradd --system --home /var/lib/rba --shell /usr/sbin/nologin rba
touch "$LOGS/auth.log" "$LOGS/risk.log" "$LOGS/otp.log"; chown rba:rba "$LOGS"/*.log

[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$APP/infra/aws/requirements.txt"
(cd "$APP/server" && npm ci --omit=dev --no-fund)
# The React build is made once and kept in S3, so a new server does not rebuild it.
"$VENV/bin/python" - <<PY
import boto3, tarfile
boto3.client("s3", region_name="$AWS_REGION").download_file("$RBA_BUCKET", "deploy/web-dist.tar.gz", "/tmp/web.tgz")
tarfile.open("/tmp/web.tgz").extractall("$APP/web", filter="data")
PY

cat > /etc/systemd/system/rba-risk.service <<UNIT
[Unit]
Description=Risk API (Flask)
After=network-online.target
[Service]
User=rba
WorkingDirectory=$APP/ml
Environment=RBA_BUCKET=$RBA_BUCKET AWS_REGION=$AWS_REGION PYTHONDONTWRITEBYTECODE=1
ExecStart=$VENV/bin/gunicorn -w 1 --timeout 120 -b 127.0.0.1:5000 api:app
StandardOutput=append:$LOGS/risk.log
StandardError=append:$LOGS/risk.log
Restart=always
RestartSec=5
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
# Express listens on port 3000 for the load balancer. The rate limit and the test panel
# are read from Parameter Store (/rba/...), so they change without a redeploy.
cat > /etc/systemd/system/rba-auth.service <<UNIT
[Unit]
Description=Auth backend (Express)
After=rba-risk.service
[Service]
User=rba
WorkingDirectory=$APP/server
Environment=HOST=0.0.0.0 PORT=3000 STORE=dynamodb TABLE=$TABLE AWS_REGION=$AWS_REGION
Environment=RBA_PARAM_PREFIX=/rba/ TRUST_PROXY_HOPS=${PROXY_HOPS:-2} PLAIN_HTTP=$([ "${PROXY_HOPS:-2}" = 1 ] && echo 1 || echo 0) OTP_LOG=$LOGS/otp.log NODE_NO_WARNINGS=1
ExecStart=/usr/bin/node index.js
StandardOutput=append:$LOGS/auth.log
StandardError=append:$LOGS/auth.log
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q --now rba-risk rba-auth
for i in $(seq 60); do curl -fs http://127.0.0.1:3000/api/health && break; sleep 2; done
echo "app server ready"
