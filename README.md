# Risk-adaptive authentication (CS489 Phase 2)

React + Express + Flask risk API + SQLite on one EC2 instance, with S3 for the
dataset and models and an IAM role for access. A login with the right password
is scored by a LightGBM model on behaviour-change features and is allowed,
challenged with a one-time code, or blocked.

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
| `server/index.js`, `server/seed.py` | Express auth backend, SQLite seeding from the test split |
| `web/` | React sign-in page with test panel |
| `infra/` | IAM policies, Nginx config, local S3/IAM mock |
| `tests/` | replay parity, scenarios, security checks, Locust load test, figures |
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

## On AWS
Leave `AWS_ENDPOINT_URL` unset and attach `rba-ec2-role` (policy in
`infra/ec2-role-policy.json`) to the instance; boto3 uses the role, no keys on disk.
Set `RBA_BUCKET` if the bucket name differs. Replace the self-signed certificate
with Let's Encrypt (`certbot --nginx`). Keep `ALLOW_TEST_PANEL` off outside demos.

## Dataset
Wiefling et al., "Login Data Set for Risk-Based Authentication", Zenodo record
6782156, CC BY 4.0.
