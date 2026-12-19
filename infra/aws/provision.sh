#!/usr/bin/env bash
# Creates the AWS resources: private S3 bucket, EC2 role, firewall, one t3.micro, fixed IP.
# Run once, from Git Bash or Linux, after "aws login". Never upgrades the account plan.
# AWS Academy Learner Lab can't create IAM roles, so use the lab's own profile there:
#   AWS_REGION=us-east-1 RBA_INSTANCE_PROFILE=LabInstanceProfile infra/aws/provision.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1 AWS_PAGER=""
export AWS_REGION="${AWS_REGION:-eu-north-1}"
cd "$(dirname "$0")/.."

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET="${RBA_BUCKET:-rba-auth-cs489-$ACCOUNT}"   # bucket names are unique across all of AWS
NAME=rba-server
PROFILE="${RBA_INSTANCE_PROFILE:-rba-ec2-role}"

EXISTING=$(aws ec2 describe-instances --output text --query 'Reservations[].Instances[].InstanceId' \
  --filters "Name=tag:Name,Values=$NAME" "Name=instance-state-name,Values=pending,running,stopping,stopped")
[ -z "$EXISTING" ] || { echo "instance already exists: $EXISTING"; exit 1; }

# S3: private and encrypted
LOCATION=(--create-bucket-configuration "LocationConstraint=$AWS_REGION")
[ "$AWS_REGION" != us-east-1 ] || LOCATION=()   # us-east-1 is the default and rejects the setting
aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1 || \
  aws s3api create-bucket --bucket "$BUCKET" "${LOCATION[@]}" >/dev/null
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

# IAM: the project's least-privilege S3 policy, plus Session Manager in place of SSH
if [ "$PROFILE" = rba-ec2-role ]; then
  aws iam get-role --role-name rba-ec2-role >/dev/null 2>&1 || {
    aws iam create-role --role-name rba-ec2-role --assume-role-policy-document file://ec2-trust-policy.json >/dev/null
    aws iam create-instance-profile --instance-profile-name rba-ec2-role >/dev/null
    aws iam add-role-to-instance-profile --instance-profile-name rba-ec2-role --role-name rba-ec2-role
  }
  aws iam put-role-policy --role-name rba-ec2-role --policy-name rba-s3 \
    --policy-document "$(sed "s/rba-auth-cs489/$BUCKET/g" ec2-role-policy.json)"
  aws iam attach-role-policy --role-name rba-ec2-role \
    --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
  aws iam wait instance-profile-exists --instance-profile-name rba-ec2-role
fi

# Firewall: only 80 and 443 are open
VPC=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)
SG=$(aws ec2 describe-security-groups --filters Name=group-name,Values=rba-web "Name=vpc-id,Values=$VPC" \
  --query 'SecurityGroups[0].GroupId' --output text)
if [ "$SG" = None ]; then
  SG=$(aws ec2 create-security-group --group-name rba-web --description "HTTP and HTTPS only" --vpc-id "$VPC" \
    --query GroupId --output text)
  for p in 80 443; do
    aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port $p --cidr 0.0.0.0/0 >/dev/null
  done
fi

# EC2: "standard" CPU credits, so a busy instance slows down instead of costing extra
AMI=$(aws ssm get-parameter --query Parameter.Value --output text \
  --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id)
launch() { aws ec2 run-instances --image-id "$AMI" --instance-type t3.micro --count 1 \
  --iam-instance-profile "Name=$PROFILE" --security-group-ids "$SG" \
  --credit-specification CpuCredits=standard --metadata-options HttpTokens=required \
  --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":12,"VolumeType":"gp3","Encrypted":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME}]" \
  --query 'Instances[0].InstanceId' --output text; }
# A new instance profile takes a moment to reach EC2: retry that error only
ERR=$(mktemp)
for try in $(seq 20); do
  ID=$(launch 2>"$ERR") && break
  grep -qi 'instance profile' "$ERR" && [ "$try" -lt 20 ] || { cat "$ERR" >&2; exit 1; }
  sleep 3
done
aws ec2 wait instance-running --instance-ids "$ID"
read -r ALLOC IP < <(aws ec2 allocate-address --domain vpc --query '[AllocationId,PublicIp]' --output text | tr -d '\r')
aws ec2 associate-address --instance-id "$ID" --allocation-id "$ALLOC" >/dev/null

echo "instance=$ID"
echo "bucket=$BUCKET"
echo "region=$AWS_REGION"
echo "url=https://${IP//./-}.sslip.io"
