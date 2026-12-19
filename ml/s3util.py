"""Thin S3 helpers. On EC2 boto3 picks up the instance role automatically
(no keys on disk). Locally, AWS_ENDPOINT_URL points boto3 at a moto S3 mock."""
import os
import boto3

BUCKET = os.environ.get("RBA_BUCKET", "rba-auth-cs489")


def client():
    return boto3.client("s3", region_name=os.environ.get("AWS_REGION", "us-east-1"))


def download(key: str, path: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    client().download_file(BUCKET, key, path)
    return path


def upload(path: str, key: str) -> None:
    client().upload_file(path, BUCKET, key, ExtraArgs={"ServerSideEncryption": "AES256"})
