"""Copy the users and login history that seed.py wrote to SQLite into the DynamoDB table
used when several servers share one database (layout in store.js).

  python server/seed.py --test-parquet ... --db /tmp/rba.db ...
  python server/seed_dynamo.py --db /tmp/rba.db --table rba-auth --region eu-north-1
"""
import argparse, sqlite3
from decimal import Decimal
import boto3

ap = argparse.ArgumentParser()
ap.add_argument("--db", required=True); ap.add_argument("--table", required=True); ap.add_argument("--region", required=True)
a = ap.parse_args()
con = sqlite3.connect(a.db); con.row_factory = sqlite3.Row
t = boto3.resource("dynamodb", region_name=a.region).Table(a.table)
emails = {r["id"]: r["email"] for r in con.execute("select id, email from users")}
n = 0
with t.batch_writer(overwrite_by_pkeys=["pk", "sk"]) as w:
    for r in con.execute("select email, pw_hash from users"):
        w.put_item(Item={"pk": "USER#" + r["email"], "sk": "PROFILE", "pw_hash": r["pw_hash"]})
    for r in con.execute("select * from logins"):
        item = {"pk": "USER#" + emails[r["user_id"]], "sk": "LOGIN#" + f"{r['ts']:.3f}".rjust(16, "0"),
                "ts": Decimal(f"{r['ts']:.3f}"), "success": r["success"], "source": r["source"] or "seed"}
        for k in ("ip", "country", "asn", "browser", "os", "device", "decision"):
            if r[k] is not None: item[k] = r[k]
        for k in ("rtt", "risk"):
            if r[k] is not None: item[k] = Decimal(str(r[k]))
        w.put_item(Item=item); n += 1
print(f"copied {len(emails)} users and {n} logins to {a.table}")
