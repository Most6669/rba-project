"""Local stand-in for the AWS account: creates the bucket (SSE-S3 default
encryption, Block Public Access), an admin principal and a principal carrying
exactly the EC2 role policy, against a moto server started with IAM
enforcement (INITIAL_NO_AUTH_ACTION_COUNT). Writes credential env files for
each principal into infra/.mock-creds/ (fake keys, valid only in moto)."""
import json, os, sys
import boto3

EP = os.environ.get("AWS_ENDPOINT_URL", "http://127.0.0.1:5005")
HERE = os.path.dirname(os.path.abspath(__file__))
B = "rba-auth-cs489"
kw = dict(endpoint_url=EP, region_name="us-east-1",
          aws_access_key_id="bootstrap", aws_secret_access_key="bootstrap")
iam = boto3.client("iam", **kw)
s3 = boto3.client("s3", **kw)

s3.create_bucket(Bucket=B)
s3.put_public_access_block(Bucket=B, PublicAccessBlockConfiguration=dict(
    BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True))
s3.put_bucket_encryption(Bucket=B, ServerSideEncryptionConfiguration={
    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})

os.makedirs(os.path.join(HERE, ".mock-creds"), exist_ok=True)
for name, pol in [("rba-admin", "admin-policy.json"), ("rba-ec2-role", "ec2-role-policy.json")]:
    iam.create_user(UserName=name)
    iam.put_user_policy(UserName=name, PolicyName=name + "-policy",
                        PolicyDocument=open(os.path.join(HERE, pol)).read())
    k = iam.create_access_key(UserName=name)["AccessKey"]
    with open(os.path.join(HERE, ".mock-creds", name + ".env"), "w") as fh:
        fh.write(f"export AWS_ACCESS_KEY_ID={k['AccessKeyId']}\nexport AWS_SECRET_ACCESS_KEY={k['SecretAccessKey']}\n"
                 f"export AWS_ENDPOINT_URL={EP}\nexport AWS_REGION=us-east-1\nexport RBA_BUCKET={B}\n")
print("mock AWS ready")
