"""Fill the CS489 Phase 2 template with the measured results (local run, S3/IAM mocked)."""
import json, sys, copy
import docx
from docx.shared import RGBColor, Inches, Pt

TPL, OUT, R = sys.argv[1], sys.argv[2], sys.argv[3]
m = json.load(open(f"{R}/metrics.json")); cv = json.load(open(f"{R}/cv_repeated.json"))
pp = json.load(open(f"{R}/preprocess_log.json"))
S = cv["sets"]; P = cv["paired"]
b, p = S["baseline"], S["proposed"]
tb, tp = m["models"]["baseline"]["summary"], m["models"]["proposed"]["summary"]
f = lambda x, d=3: f"{x:.{d}f}"
BLACK = RGBColor(0, 0, 0)
d = docx.Document(TPL)
paras = d.paragraphs

def set_text(par, text, keep_first_runs=0):
    runs = par.runs
    for r in runs[keep_first_runs:]:
        r._element.getparent().remove(r._element)
    r = par.add_run(text); r.italic = False; r.font.color.rgb = BLACK
    return r

def add_after(par, text, style=None):
    new = copy.deepcopy(par._element)
    par._element.addnext(new)
    np_ = docx.text.paragraph.Paragraph(new, par._parent)
    for r in np_.runs: r._element.getparent().remove(r._element)
    rr = np_.add_run(text); rr.italic = False; rr.font.color.rgb = BLACK
    return np_

def find(prefix):
    for q in d.paragraphs:
        if q.text.strip().startswith(prefix): return q
    raise KeyError(prefix)

# Guidance line
g = find("Delete all blue italic guidance"); g._element.getparent().remove(g._element)

ABSTRACT = (
 "A correct password does not prove that the account owner is logging in. This paper presents a risk-adaptive "
 "authentication prototype that scores each login with a password-verified context and then allows it, asks for a "
 "one-time code, or blocks it. The system follows a single-instance Amazon Web Services (AWS) design: Amazon Simple "
 "Storage Service (S3) holds the dataset and models, an AWS Identity and Access Management (IAM) role grants least-privilege "
 "access, and one Amazon Elastic Compute Cloud (EC2) instance runs a React page, a Node.js/Express backend with SQLite, "
 "and a Flask risk service. We used the Risk-Based Authentication (RBA) login dataset (31.3 million attempts, 141 account "
 "takeovers), sampled 802,105 logins from 200,138 users and split them by user. The baseline is a gradient-boosted "
 "classifier on raw login fields; the proposed approach adds behaviour-change features computed from each user's last "
 "50 logins by one shared Python module, so training and serving produce identical scores. Over 25 grouped "
 f"cross-validation folds, the proposed approach raised the area under the precision-recall curve from {f(b['pr_auc']['mean'],2)} "
 f"to {f(p['pr_auc']['mean'],2)} (Wilcoxon p < 0.0001), while the share of takeovers caught at a 5% challenge rate stayed near "
 f"{round(p['recall_at_5pct']['mean']*100)}%. The risk service handled 874 requests per second with four workers. All experiments "
 "ran in a cloud container with S3 and IAM emulated; the AWS re-run is pending.")
a = find("Abstract—"); set_text(a, ABSTRACT, keep_first_runs=2)

c2 = find("A preprocessed dataset stored and processed in Amazon S3")
set_text(c2, "A preprocessed dataset stored in Amazon S3 and processed on EC2.")

PRE = [
 "Preprocessing ran as one Python script (preprocess.py) on the compute instance, reading the raw ZIP archive from S3 "
 "and streaming the 9.05 GB CSV inside it with PyArrow, so the file is never fully loaded into memory (peak about 1.2 GB).",
 f"Sampling. A first pass over all {pp['full_rows']:,} rows found the {pp['full_ato_users']} users with at least one account "
 f"takeover ({pp['full_ato_rows']} rows). A second pass kept these users and 200,000 randomly chosen other users (seed 42) "
 f"with their complete login histories, giving {pp['sample_rows']:,} rows. Each pass took about 38 s.",
 f"Cleaning. Timestamps were parsed and rows sorted by user and time; no exact duplicates were found. Missing values were "
 f"replaced with the label 'unknown': region ({pp['missing_region']:,} rows), city ({pp['missing_city']:,}) and device type "
 f"({pp['missing_device']}). Round-trip time (RTT) is missing in {pp['missing_rtt']/pp['sample_rows']:.0%} of rows and is kept "
 "as a missing value, which the classifier handles natively.",
 "Feature selection. The IP address is not used as a model input because of its cardinality, and 'Is Attack IP' is "
 "excluded because it is derived from known attack data and would leak the label. Both remain available for analysis.",
 "Encoding. Country, ASN, browser, operating system and device type are frequency-encoded with frequencies fitted on the "
 "training split only; unseen values map to 0. No normalisation is needed for tree models.",
 "Behaviour features. For every row, the shared module features.py computes the behaviour-change features from the same "
 "user's previous logins (at most 50), streaming through each user's history in time order (Section V-B).",
 "Balancing. No resampling is applied; class imbalance is handled with a class weight equal to the square root of the "
 "negative-to-positive ratio (about 64), chosen by cross-validation over full balancing.",
 f"Splitting. Users, not rows, were split 70/15/15 into training, validation and test sets, stratified on whether the user "
 f"has a takeover, so no user appears in two splits. Only successful logins are scored, because the risk service is called "
 f"after the password check: {m['splits']['train']['rows']:,} training rows ({m['splits']['train']['ato']} takeovers), "
 f"{m['splits']['val']['rows']:,} validation rows ({m['splits']['val']['ato']}) and {m['splits']['test']['rows']:,} test rows "
 f"({m['splits']['test']['ato']}). Failed logins still contribute to the history features.",
]
q = find("[Describe each preprocessing step"); set_text(q, PRE[0]); last = q
for t in PRE[1:]: last = add_after(last, t)

STO = ("Bucket rba-auth-cs489 (us-east-1, S3 Standard) has Block Public Access and default SSE-S3 encryption. The administrator "
 "uploads the original archive to raw/rba-dataset.zip (1.09 GB). The preprocessing job writes processed/train.parquet, "
 "processed/val.parquet and processed/test.parquet (Snappy-compressed Parquet with the cleaned fields, label, split and "
 "features); training writes models/baseline.joblib, models/proposed.joblib and models/metrics.json; every job writes its "
 "log to logs/. Only the administrator may write to raw/; the EC2 role may read raw/ and processed/ and write processed/, "
 "models/, logs/ and backups/ (SQLite backups). In the reported run the bucket and IAM principals were emulated with the moto "
 "AWS mock with IAM policy enforcement switched on, using the same bucket layout and policies.")
set_text(find("[Explain how the raw and processed data were uploaded"), STO)

# Table I
t1 = d.tables[1]
t1.rows[2].cells[1].text = f"{pp['full_rows']:,} login attempts, {pp['full_users']:,} users / 9.05 GB CSV (1.09 GB ZIP)"
t1.rows[4].cells[1].text = f"2 / Account takeover ({pp['full_ato_rows']} rows, 0.00045%) and normal"
t1.rows[5].cells[1].text = (f"70 / 15 / 15 % by user; scored successful logins: {m['splits']['train']['rows']:,} / "
                            f"{m['splits']['val']['rows']:,} / {m['splits']['test']['rows']:,}")
t1.rows[6].cells[1].text = "s3://rba-auth-cs489/raw/ and s3://rba-auth-cs489/processed/"

# Table II
t2 = d.tables[3]
t2.rows[1].cells[2].text = "us-east-1, S3 Standard, SSE-S3, Block Public Access on"
t2.rows[2].cells[2].text = "Planned: t3.large, 2 vCPU, 8 GB, Ubuntu 24.04, 30 GB gp3. Measured run: 4 vCPU, 15 GB cloud container"
t2.rows[3].cells[1].text = "Access control for the instance and the administrator"
t2.rows[3].cells[2].text = "Role rba-ec2-role via instance profile (S3 read/write by prefix, no keys on disk); admin user with MFA"

SEC = [
 "IAM. The EC2 instance assumes rba-ec2-role through an instance profile, so no access keys are stored on the instance. Its "
 "policy allows s3:ListBucket on the bucket, s3:GetObject on raw/, processed/ and models/, and s3:PutObject on processed/, "
 "models/, logs/ and backups/ only. Only the administrator principal, protected by multi-factor authentication, can write "
 "to raw/. Tested against the IAM-enforcing mock: the role could read raw/ and write models/, while writing to raw/ and "
 "deleting from processed/ returned AccessDenied, and an anonymous object request returned HTTP 403.",
 "Network. The security group allows 443 from anywhere, 80 only for the certificate challenge (redirected to HTTPS) and 22 "
 "from the team's addresses. Express (port 3000) and Gunicorn/Flask (port 5000) bind to 127.0.0.1 and were unreachable from "
 "the external interface. Nginx terminates TLS 1.2/1.3 (the test showed TLS 1.3 with AES-256-GCM); a self-signed certificate "
 "was used locally and Let's Encrypt is planned on EC2.",
 "Application. Passwords are stored as bcrypt hashes (cost 10), and unknown accounts are checked against a dummy hash to "
 "equalise timing. Requests are rate-limited per IP, and an account is locked for 15 minutes after 10 wrong passwords (the "
 "11th and 12th attempts returned HTTP 429). One-time codes are six digits from a cryptographic generator, stored hashed, "
 "valid for 5 minutes, limited to 3 attempts and single-use. If the risk service is unavailable the decision falls back to "
 "a one-time code, never to allow. The context-override test panel is enabled only by an environment flag for experiments.",
 "Credentials. Data is encrypted at rest with SSE-S3 and in transit with HTTPS. The seed password is passed as an environment "
 "variable, and a detect-secrets scan of the repository found no secrets.",
]
q = find("[Describe IAM roles/users and permissions"); set_text(q, SEC[0]); last = q
for t in SEC[1:]: last = add_after(last, t)

COST = (f"No AWS charges were incurred yet, because the measured run used an emulated S3/IAM environment. Training cost is "
 f"negligible: one baseline fit took {f(tb['train_s']['mean'],1)} s and one proposed fit {f(tp['train_s']['mean'],1)} s, about "
 f"$0.00006 and $0.00008 at the t3.large on-demand price of $0.0832 per hour. The full pipeline (two passes over the CSV, features, "
 "tuning, five seeds and cross-validation) took about 18 minutes. The planned AWS re-run needs about 6 to 8 instance hours "
 "(about $0.50 to $0.70) plus under $0.05 per month of S3 storage for 1.2 GB, within the AWS Free Tier credits. "
 "[Replace with the Cost Explorer figure after the AWS run.]")
set_text(find("[Report the cloud resources consumed"), COST)

BASE = ("The baseline is a LightGBM gradient-boosted tree classifier trained on the raw login fields only: frequency-encoded "
 "country, ASN, browser, operating system and device type, the hour of day and the round-trip time. Its hyper-parameters "
 "were chosen from a four-point grid by five-fold cross-validation grouped by user on the training and validation users "
 f"(chosen: {m['tuning']['baseline']['chosen']} = 15 leaves, at least 50 rows per leaf, 300 trees, learning rate 0.03, row and column "
 "subsampling 0.8, class weight = square root of the class ratio). It is a reasonable reference because it uses exactly the "
 "information a login form provides, with the same learner as the proposed approach, so any difference comes from the features. "
 "As further reference points we report a rule that flags a new country or ASN, and an unsupervised Isolation Forest.")
set_text(find("[Describe the baseline solution"), BASE)

PROP = [
 "The proposed approach keeps the baseline fields and adds eleven behaviour-change features that compare the attempt with "
 "the same user's previous logins H (at most K = 50): binary novelty flags for country, ASN, browser, operating system, "
 "device type and IP address; the number of earlier logins; hours since the last login; failed logins in the last 24 hours; "
 "the circular distance between the login hour and the user's mean login hour; and the relative distance of the RTT from the "
 "user's median. A novelty flag for attribute a is new_a = 1 if a_t is not in {a_h : h in H}, else 0 (all flags are 1 for a "
 "first login). The same classifier and grid search are used (chosen configuration "
 f"{m['tuning']['proposed']['chosen']}). The decisive design point is that all features are computed by one Python function "
 "used both in training and in the risk service, which receives the attempt and the last 50 logins from the backend.",
 "The risk score r is mapped to a decision with two thresholds fixed on the validation split: the challenge threshold τc "
 "is set so that 5% of legitimate validation logins receive a one-time code, and the block threshold τb is the score with "
 "the highest validation F1-score:",
]
q = find("[Describe your proposed improvement"); set_text(q, PROP[0]); add_after(q, PROP[1])
eq = find("[Equation, e.g."); 
for r in eq.runs: r._element.getparent().remove(r._element)
rr = eq.add_run("decision(r) = allow if r < τc;  one-time code if τc ≤ r < τb;  block if r ≥ τb\t(1)"); rr.font.color.rgb = BLACK
env = m["environment"]
IMPL = [
 f"The prototype is written in Python {env['python']} (pandas {env['pandas']}, PyArrow 26.0.1, NumPy {env['numpy']}, scikit-learn "
 f"{env['sklearn']}, LightGBM {env['lightgbm']}, Flask 3.1.3, Gunicorn 27.0.1, boto3 1.44.21) and JavaScript on Node.js 22.23 "
 "(Express 4, node:sqlite, bcrypt, express-rate-limit, Helmet, React 19 built with Vite). Main modules: preprocess.py, "
 "features.py, train.py and eval_cv.py for the data pipeline; api.py, the Flask risk service, which downloads "
 "models/proposed.joblib from S3 when each Gunicorn worker starts and exposes POST /score and GET /health; index.js, the "
 "Express backend that verifies the password, reads the user's last 50 logins from SQLite, calls the risk service, stores "
 "the attempt and returns the decision; and the React sign-in page with a labelled test panel for overriding the context.",
 "Nginx serves the React build and proxies /api to Express. All services run on one instance under the IAM role. The code, "
 "tests and README are in the project repository [repository link to be added].",
]
q = find("[Programming language, libraries"); set_text(q, IMPL[0]); add_after(q, IMPL[1])

SETUP = [
 f"Execution environment. All reported numbers come from one cloud container with {env['cpu_count']} vCPUs and 15 GB RAM "
 "running Ubuntu 24.04, with S3 and IAM emulated by moto 5.2.7 (IAM enforcement on). The planned AWS configuration is "
 "us-east-1 with a t3.large instance; timings there are expected to be about half the local throughput.",
 "Metrics. Takeovers are 0.02% of scored logins, so accuracy is meaningless. We report the area under the precision-recall "
 "curve (PR-AUC, average precision) and ROC-AUC on the takeover class; precision, recall and F1 = 2PR/(P + R) at the "
 "validation-chosen block threshold; the share of takeovers challenged or blocked when 5% of legitimate logins are "
 "challenged; and the share of legitimate logins blocked.",
 "Protocol. Because only 21 takeovers fall in the fixed test split, the main comparison uses five repeats of five-fold "
 "cross-validation grouped by user and stratified by takeover users (random states 100 to 104, model seeds 42 to 46), with "
 "a paired Wilcoxon signed-rank test over the 25 folds. The fixed split is additionally evaluated with model seeds 42 to "
 "46. Consistency between training and serving was tested by replaying 200 test logins through the risk service and 100 "
 "held-out logins through the full Express, SQLite and Flask path. Load tests used Locust with 32 concurrent users for 40 s "
 "per configuration against Gunicorn with 1, 2 and 4 workers.",
]
q = find("[Describe the execution environment"); set_text(q, SETUP[0]); last = q
for t in SETUP[1:]: last = add_after(last, t)

RES = (f"Table III compares the two approaches over the 25 cross-validation folds. The proposed approach raised PR-AUC from "
 f"{f(b['pr_auc']['mean'])} ± {f(b['pr_auc']['std'])} to {f(p['pr_auc']['mean'])} ± {f(p['pr_auc']['std'])} and was better in "
 f"{P['pr_auc']['proposed_wins']} of 25 folds (Wilcoxon p = {P['pr_auc']['wilcoxon_p']:.1e}). ROC-AUC did not change significantly "
 f"({f(b['roc_auc']['mean'])} vs {f(p['roc_auc']['mean'])}, p = {P['roc_auc']['wilcoxon_p']:.2f}), and the share of takeovers caught at a "
 f"5% challenge rate fell slightly from {f(b['recall_at_5pct']['mean'])} to {f(p['recall_at_5pct']['mean'])} (p = {P['recall_at_5pct']['wilcoxon_p']:.2f}). "
 f"On the fixed test split (21 takeovers, 5 seeds) the F1-score was {f(tb['f1']['mean'],2)} ± {f(tb['f1']['std'],2)} for the baseline and "
 f"{f(tp['f1']['mean'],2)} ± {f(tp['f1']['std'],2)} for the proposed approach; this split is too small to separate them. Reference "
 "methods were far weaker: the new-country-or-ASN rule reached PR-AUC 0.0005 and the Isolation Forest 0.02. Replaying 200 test "
 "logins through the risk service and 100 held-out logins through the full backend reproduced the offline scores exactly "
 "(maximum difference 0.0), and all ten end-to-end scenarios produced the expected outcome.")
set_text(find("[Report genuine results obtained"), RES)

t3 = d.tables[4]
hdr = ["Approach", "PR-AUC (25 folds)", "Takeovers caught at 5% challenge rate", "Training time per fit (s)", "Cost per fit ($)"]
for i, h in enumerate(hdr): t3.rows[0].cells[i].text = h
cb, cp_ = m["models"]["baseline"]["cost_usd_per_training_at_t3_large"], m["models"]["proposed"]["cost_usd_per_training_at_t3_large"]
t3.rows[1].cells[1].text = f"{f(b['pr_auc']['mean'])} ± {f(b['pr_auc']['std'])}"
t3.rows[1].cells[2].text = f"{f(b['recall_at_5pct']['mean'])} ± {f(b['recall_at_5pct']['std'])}"
t3.rows[1].cells[3].text = f(tb['train_s']['mean'], 2); t3.rows[1].cells[4].text = f"{cb:.6f}"
t3.rows[2].cells[1].text = f"{f(p['pr_auc']['mean'])} ± {f(p['pr_auc']['std'])}"
t3.rows[2].cells[2].text = f"{f(p['recall_at_5pct']['mean'])} ± {f(p['recall_at_5pct']['std'])}"
t3.rows[2].cells[3].text = f(tp['train_s']['mean'], 2); t3.rows[2].cells[4].text = f"{cp_:.6f}"
rel = lambda x, y: f"{(y - x) / x * 100:+.0f} %"
t3.rows[3].cells[1].text = rel(b['pr_auc']['mean'], p['pr_auc']['mean'])
t3.rows[3].cells[2].text = rel(b['recall_at_5pct']['mean'], p['recall_at_5pct']['mean'])
t3.rows[3].cells[3].text = rel(tb['train_s']['mean'], tp['train_s']['mean'])
t3.rows[3].cells[4].text = rel(cb, cp_)
for row in t3.rows:
    for c in row.cells:
        for pr in c.paragraphs:
            for r in pr.runs: r.italic = False; r.font.color.rgb = BLACK

# Fig. 2 image into the placeholder table
cell = d.tables[5].rows[0].cells[0]
cell.paragraphs[0].text = ""
cell.paragraphs[0].add_run().add_picture(f"{R}/figures/fig2_pr_curve.png", width=Inches(3.2))
fc = find("Fig. 2.")
set_text(fc, "Precision-recall curves of the baseline and proposed models on pooled out-of-fold scores from one grouped "
             "five-fold cross-validation (140 successful takeovers). The x-axis is recall and the y-axis precision, both "
             "unitless from 0 to 1; AP is the average precision.", keep_first_runs=1)

PERF = [
 "Risk service. A single POST /score call took 2.4 ms at the median and 3.9 ms at the 95th percentile over HTTP on the same "
 "host; the model itself needs about 4 µs per row in batch. Model download from S3 and loading took 1.3 to 1.7 s per worker.",
 "Scalability. With 1, 2 and 4 Gunicorn workers the risk service handled 492, 824 and 874 requests per second, with 95th "
 "percentile latency of 75, 46 and 44 ms (Fig. 3). Throughput grew 68% from 1 to 2 workers but only 6% more at 4, where the "
 "single-process load generator and the shared 4 vCPUs became the limit; on a 2-vCPU t3.large the gain is expected to stop at "
 "2 workers.",
 "End-to-end logins. Logins through Nginx, Express and the risk service were first limited to about 11 per second (median 3 s) "
 "for every worker count, because a pure-JavaScript bcrypt blocked Node.js's single thread. Using native asynchronous bcrypt, "
 "which hashes on background threads, raised this to 52 logins per second (median 0.6 s, 95th percentile 0.65 s), a 4.9-fold "
 "gain. At that point password hashing filled all four cores while the risk service used about 12% CPU, so adding risk "
 "workers did not change login throughput.",
]
q = find("[Report cloud-specific measurements"); set_text(q, PERF[0]); last = q
for t in PERF[1:]: last = add_after(last, t)
figp = add_after(last, ""); figp.add_run().add_picture(f"{R}/figures/fig3_scalability.png", width=Inches(3.3))
add_after(figp, "Fig. 3. Requests per second against the number of Gunicorn workers for the risk service alone (left) and for "
                "complete logins through Nginx with native bcrypt (right); 40 s Locust runs with 32 concurrent users.")

DISC = [
 "The proposed features mainly improve precision at the top of the ranking: the model can block a larger share of "
 "takeovers before it blocks legitimate users, which is what the block threshold needs. They do not catch more takeovers at "
 "a fixed challenge budget, because most takeovers are already separable from the login fields.",
 "The main reason is a property of the dataset. 74% of takeovers use one browser build (Chrome 79.0.3945.192) and 78% use "
 "Mac OS X 10.14.6, and 56% come from Romania; the dataset documentation states that browser and OS values were synthesised. "
 "Both models therefore rely first on country and browser frequencies, and behaviour features alone reach a PR-AUC of only "
 f"{f(S['behaviour_only']['pr_auc']['mean'])}. Removing the login-count feature did not hurt (PR-AUC {f(S['proposed_no_n_prior']['pr_auc']['mean'])}), "
 "so the gain does not come from that potentially sample-dependent feature.",
 "This explains the end-to-end behaviour: a login from a new country with the user's usual device is allowed, because 21% of "
 "legitimate logins in this data come from a country new to the user, while a login with the attacker fingerprint is "
 "challenged or blocked and a replayed real takeover is blocked with risk 0.9999. The proposed model costs about 36% more "
 "training time, which is negligible in absolute terms (about one second per fit), and adds no measurable serving latency. "
 "For the overall system, password hashing, not the model, dominates the cost of a login.",
]
q = find("[Interpret the results"); set_text(q, DISC[0]); last = q
for t in DISC[1:]: last = add_after(last, t)

LIM = [
 "The experiments ran in a cloud container with S3 and IAM emulated, not on AWS; the final phase will repeat them on EC2 and "
 "attach console, log and billing evidence. The dataset is synthetic and contains only 141 takeover rows from 138 users, so "
 "metrics have wide confidence intervals, and part of the signal is a generated attacker fingerprint that may not transfer to "
 "real attackers. The hyper-parameter grid was selected on folds that overlap the evaluation data, which biases both models "
 "upward by a similar amount. Country and ASN are entered through the test panel rather than derived from the IP address.",
 "Future work: compare against the established statistical RBA model of Freeman et al. using re-authentication rate at a "
 "fixed true-positive rate, evaluate with a time-based split and on a real login dataset, add GeoIP lookup, move the "
 "database to a managed service and run several instances behind a load balancer, and add continuous session checks.",
]
q = find("[State the current limitations"); set_text(q, LIM[0]); add_after(q, LIM[1])

CONC = ("Passwords alone cannot show whether the account owner is logging in. We built a risk-adaptive authentication "
 "prototype following an AWS design with S3, IAM and a single EC2 instance, in which one shared feature module guarantees "
 "identical risk scores in training and serving and the model is loaded from S3. On the RBA dataset, adding behaviour-change "
 f"features raised PR-AUC from {f(b['pr_auc']['mean'],2)} to {f(p['pr_auc']['mean'],2)} over 25 grouped folds, while catching a similar "
 "share of takeovers at a 5% challenge rate. The risk service scaled to 874 requests per second with four workers, and native "
 "password hashing raised end-to-end login throughput 4.9-fold.")
set_text(find("[Summarise the problem"), CONC)

# References and appendix: guidance colour/italics off
for q in d.paragraphs:
    if q.text.startswith("[") and q.text[1:2].isdigit():
        for r in q.runs: r.font.color.rgb = BLACK
APP = {
 "Link to code repository": "☒\tLink to code repository with a README explaining how to run the project. (Code and README in rba-project.zip; repository link to be added.)",
 "Cloud storage path": "☒\tCloud storage path of the raw and preprocessed dataset: s3://rba-auth-cs489/raw/, s3://rba-auth-cs489/processed/.",
 "Screenshots of the cloud console": "☐\tScreenshots of the cloud console showing the services in Table II running. (Pending AWS run.)",
 "Execution logs": "☐\tExecution logs or job history showing the experiments ran on the cloud. (Local logs in results/; AWS logs pending.)",
 "Configuration details": "☒\tConfiguration details: region us-east-1 (planned), instance t3.large (planned) / 4 vCPU container (measured), seeds 42 to 46 and CV states 100 to 104, library versions in Section V-C.",
 "Billing or usage": "☐\tBilling or usage screenshot supporting the cost reported in Section IV-D. (Pending AWS run.)",
}
for q in d.paragraphs:
    for k, v in APP.items():
        if k in q.text and q.text.startswith("☐"):
            for r in q.runs: r._element.getparent().remove(r._element)
            q.add_run(v).font.color.rgb = BLACK
d.save(OUT)
print("saved", OUT)
