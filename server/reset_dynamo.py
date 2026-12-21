"""Empty the DynamoDB table (users, logins, codes, sessions), e.g. after a load test has
filled the demo users' histories with test logins. Run seed.py + seed_dynamo.py after it.

  python server/reset_dynamo.py --table rba-auth --region eu-north-1 --yes
"""
import argparse, sys
import boto3

ap = argparse.ArgumentParser()
ap.add_argument("--table", required=True); ap.add_argument("--region", required=True)
ap.add_argument("--yes", action="store_true")
a = ap.parse_args()
if not a.yes:
    sys.exit("this deletes every item in the table; pass --yes")
t = boto3.resource("dynamodb", region_name=a.region).Table(a.table)
n, kw = 0, {"ProjectionExpression": "pk, sk"}
with t.batch_writer() as w:
    while True:
        r = t.scan(**kw)
        for it in r["Items"]:
            w.delete_item(Key={"pk": it["pk"], "sk": it["sk"]}); n += 1
        if "LastEvaluatedKey" not in r: break
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
print(f"deleted {n} items from {a.table}")
