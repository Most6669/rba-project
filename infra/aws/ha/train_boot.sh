#!/usr/bin/env bash
# The ML pipeline on EC2 (train.yaml): raw data -> S3 raw/, preprocessing -> processed/,
# training -> models/, repeated cross-validation -> results/, demo users -> DynamoDB.
# The instance shuts itself down at the end (and is then terminated).
# Env: RBA_BUCKET, AWS_REGION, TABLE, LOG_PREFIX, INSTANCE_TYPE.
set -uxo pipefail
: "${RBA_BUCKET:?}" "${AWS_REGION:?}" "${TABLE:?}" "${LOG_PREFIX:?}"
APP=/srv/rba/app; VENV=/srv/rba/venv; W=/data/work; LOG=/var/log/rba-train.log
export DEBIAN_FRONTEND=noninteractive HOME=/root RBA_BUCKET AWS_REGION
finish() {
  echo "pipeline finished with status $1 at $(date -u +%FT%TZ)"
  "$VENV/bin/python" -c "import sys,s3util; s3util.upload('$LOG', 'logs/train-run.log')" 2>/dev/null || true
  sleep 30   # let the CloudWatch agent send the last lines
  shutdown -h now
}
trap 'finish $?' EXIT
set -e

apt-get -o DPkg::Lock::Timeout=300 update -q
apt-get -o DPkg::Lock::Timeout=300 install -yq python3-venv libgomp1 curl
curl -fsSL -o /tmp/cwagent.deb "https://amazoncloudwatch-agent-$AWS_REGION.s3.$AWS_REGION.amazonaws.com/ubuntu/amd64/latest/amazon-cloudwatch-agent.deb"
dpkg -i /tmp/cwagent.deb
cat > /opt/aws/amazon-cloudwatch-agent/etc/rba.json <<JSON
{"agent": {"run_as_user": "root"},
 "logs": {"logs_collected": {"files": {"collect_list": [
   {"file_path": "$LOG", "log_group_name": "$LOG_PREFIX/train", "log_stream_name": "{instance_id}"}]}}},
 "metrics": {"namespace": "RBA/Train", "append_dimensions": {"InstanceId": "\${aws:InstanceId}"},
   "metrics_collected": {"mem": {"measurement": ["mem_used_percent"]}, "cpu": {"measurement": ["usage_active"], "totalcpu": true}}}}
JSON
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s \
  -c file:/opt/aws/amazon-cloudwatch-agent/etc/rba.json

python3 -m venv "$VENV"
"$VENV/bin/pip" install -q -r "$APP/infra/aws/requirements.txt"
PY="$VENV/bin/python"
mkdir -p "$W"; cd "$APP/ml"

# 1. Raw data: the public RBA dataset (Wiefling et al., Zenodo) is kept unchanged in S3 raw/.
if ! $PY -c "import s3util; s3util.client().head_object(Bucket=s3util.BUCKET, Key='raw/rba-dataset.zip')" 2>/dev/null; then
  echo "== downloading the raw dataset from Zenodo"
  curl -fsSL --retry 5 -o "$W/rba-dataset.zip" https://zenodo.org/api/records/6782156/files/rba-dataset.zip/content
  echo "cc1b1078b3929650e6c08678caffcc57  $W/rba-dataset.zip" | md5sum -c
  $PY -c "import s3util; s3util.upload('$W/rba-dataset.zip', 'raw/rba-dataset.zip')"
fi

# 2-4. Preprocess, train, evaluate (each step reads from and writes to S3)
echo "== preprocess"; $PY preprocess.py --work "$W"
echo "== train"; $PY train.py --work "$W" --instance "${INSTANCE_TYPE:-ec2}"
echo "== repeated grouped cross-validation"; $PY eval_cv.py --work "$W"
for f in metrics.json cv_repeated.json pr_curves.json preprocess_log.json; do
  [ -f "$W/$f" ] && $PY -c "import s3util; s3util.upload('$W/$f', 'results/ec2/$f')"
done

# 5. Demo users for the live app, from the test split (users never seen in training).
echo "== seed demo users into DynamoDB"
set +x   # keep the password out of the log
SEED_PASSWORD=$($PY -c "import boto3; print(boto3.client('ssm', region_name='$AWS_REGION').get_parameter(Name='/rba/demo-password', WithDecryption=True)['Parameter']['Value'])")
SEED_PASSWORD="$SEED_PASSWORD" $PY "$APP/server/seed.py" --test-parquet "$W/test.parquet" \
  --model-bundle "$W/proposed.joblib" --db "$W/rba.db" --holdout "$W/holdout.json"
unset SEED_PASSWORD; set -x
$PY "$APP/server/seed_dynamo.py" --db "$W/rba.db" --table "$TABLE" --region "$AWS_REGION"
for f in holdout.json ato_demo.json; do $PY -c "import s3util; s3util.upload('$W/$f', 'results/ec2/$f')"; done
echo "== done"
