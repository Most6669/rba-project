# Risk-adaptive authentication (CS489 Phase 2)

React + Express + Flask risk API. On AWS it runs on an Auto Scaling group behind a
load balancer, with DynamoDB for accounts and login history, S3 for the dataset and
models, and IAM roles for access (see "On AWS"). Locally it runs on SQLite. A login with the right password
is scored by a LightGBM model on behaviour-change features and is allowed,
challenged with a one-time code, or blocked.

Local / single-server layout:
```
browser --HTTPS--> Nginx --/api--> Express (127.0.0.1:3000) --> Flask/Gunicorn (127.0.0.1:5000)
                     |                  |  SQLite (users, logins, otps)        |  model from s3://<bucket>/models/
                     +-- React build    +-- bcrypt, rate limits, OTP           +-- features.py (same as training)
```

## Layout
| Path | Purpose |
| --- | --- |
| `ml/features.py` | The only feature code; imported by training and by the API |
| `ml/preprocess.py` | raw/ zip -> sampled, cleaned, user-split Parquet in processed/ |
| `ml/train.py` | CV tuning, baseline vs proposed (5 seeds), thresholds, models/ + metrics.json |
| `ml/eval_cv.py` | 5x5 repeated grouped CV with Wilcoxon test |
| `ml/api.py` | Flask risk API (`POST /score`, `GET /health`) |
| `server/index.js`, `server/store.js` | Express auth backend; storage in SQLite or DynamoDB |
| `server/seed.py`, `server/seed_dynamo.py`, `server/reset_dynamo.py` | demo users from the test split; DynamoDB copy and reset |
| `web/` | React sign-in page with test panel |
| `infra/` | IAM policies, Nginx config, local S3/IAM mock |
| `infra/aws/` | first single-server deployment scripts |
| `infra/aws/ha/` | final deployment: CloudFormation templates and boot scripts |
| `tests/` | replay parity, scenarios, security checks, load tests (`load_alb.py` for the load balancer), live smoke test, figures |
| `results/` | outputs of the test runs |

## Run locally (S3/IAM mocked with moto)
```bash
python3 -m venv ~/rba/venv && ~/rba/venv/bin/pip install pandas pyarrow scikit-learn lightgbm flask gunicorn boto3 "moto[server]" joblib matplotlib requests locust bcrypt psutil detect-secrets scipy
(cd server && npm ci) && (cd web && npm ci && npx vite build)
infra/start_mock_aws.sh                                   # bucket, admin + EC2-role principals, IAM enforced
source infra/.mock-creds/rba-admin.env && python -c "import sys; sys.path.insert(0,'ml'); import s3util; s3util.upload('rba-dataset.zip','raw/rba-dataset.zip')"
source infra/.mock-creds/rba-ec2-role.env
(cd ml && python preprocess.py --work ~/rba/work && python train.py --work ~/rba/work && python eval_cv.py --work ~/rba/work)
(cd ml && gunicorn -w 2 -b 127.0.0.1:5000 api:app &)
export SEED_PASSWORD='<choose one>'
python server/seed.py --test-parquet ~/rba/work/test.parquet --model-bundle ~/rba/work/proposed.joblib
(cd server && ALLOW_TEST_PANEL=1 node index.js &)          # test panel: demo/testing only
sudo cp infra/nginx/rba.conf /etc/nginx/sites-enabled/ && sudo nginx -s reload
python tests/replay_score.py --work ~/rba/work
python tests/replay_express.py --work ~/rba/work --holdout server/holdout.json
python tests/scenarios.py --base https://127.0.0.1 --db server/rba.db --otp-log server/otp.log --ato-demo server/ato_demo.json
tests/security_checks.sh
HOLDOUT=server/holdout.json CREDS=infra/.mock-creds/rba-ec2-role.env tests/loadtest.sh
```

## On AWS (final deployment, `infra/aws/ha/`)
Everything is built with CloudFormation in `eu-north-1` (Stockholm):

| Stack | Template | What it creates |
| --- | --- | --- |
| `rba` | `stack.yaml` | VPC 10.20.0.0/16 with a public and a private subnet in each of 2 Availability Zones, internet gateway, NAT gateway, S3 and DynamoDB gateway endpoints; Application Load Balancer `rba-alb`; Auto Scaling group `rba-app-asg` (2 to 4 `t3.micro` servers in the private subnets, target 50% CPU); DynamoDB table `rba-auth`; SSM parameters; IAM roles `rba-app-role` and `rba-train-role`; CloudWatch log groups, metric filters, alarms and the `rba` dashboard |
| `rba-train` | `train.yaml` | one `m7i-flex.large` in a private subnet that downloads the dataset to S3 `raw/`, runs preprocessing, training and repeated CV, writes `processed/`, `models/` and `results/ec2/`, seeds DynamoDB, then terminates itself |
| `rba-team` | `team.yaml` | read-only IAM users for the 4 team members (no access keys) |

```
browser --HTTP--> ALB (public subnets) --> Express :3000 + Flask risk API (private subnets, Auto Scaling)
                                              |-- DynamoDB rba-auth (users, login history, codes, sessions)
                                              |-- S3 models/ (loaded at start) and deploy/ (React build)
                                              +-- CloudWatch logs and metrics, SSM parameters
```

Deploy (needs the AWS CLI signed in to the account):
```bash
infra/aws/ha/deploy.sh train      # one-off training run, results in s3://<bucket>/results/ec2/
infra/aws/ha/deploy.sh            # the app stack
aws cloudformation deploy --stack-name rba-team --template-file infra/aws/ha/team.yaml --capabilities CAPABILITY_NAMED_IAM
python tests/smoke.py --base http://<alb-dns> --otp-cmd '<command that prints the latest code>'
python tests/load_alb.py --base http://<alb-dns> --threads 48 --minutes 15   # scaling test
```
The servers have no SSH and no AWS keys: they use the instance role, and each
server installs itself at boot with `app_boot.sh`. The demo password is the
encrypted SSM parameter `/rba/demo-password`, and one-time codes go to the
CloudWatch log group `/rba/otp`. `/rba/test-panel` turns the test panel and the
demo account list on or off; keep it off outside demos, because it lets anyone
fake their login context.

Results of the deployed run: `results/ec2/` in the bucket, scaling evidence in
the CloudWatch dashboard `rba` and the Auto Scaling activity history.

The first, single-server version (`infra/aws/provision.sh` and
`setup_server.sh`: one EC2 with Nginx, SQLite and Let's Encrypt) is kept for reference.

## Dataset
Wiefling et al., "Login Data Set for Risk-Based Authentication", Zenodo record
6782156, CC BY 4.0.
