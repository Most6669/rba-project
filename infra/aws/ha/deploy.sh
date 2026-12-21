#!/usr/bin/env bash
# Creates or updates the stack. AMI ids are looked up here and passed in.
#   infra/aws/ha/deploy.sh            -> stack "rba"
#   infra/aws/ha/deploy.sh train      -> one-off training stack "rba-train"
set -euo pipefail
cd "$(dirname "$0")"
export AWS_REGION=${AWS_REGION:-eu-north-1} MSYS_NO_PATHCONV=1
ROLE=arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/rba-cfn-deploy  # CloudFormation service role
UBUNTU=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)
if [ "${1:-}" = train ]; then
  aws cloudformation deploy --stack-name rba-train --template-file train.yaml --role-arn "$ROLE" --parameter-overrides UbuntuAmi="$UBUNTU" --no-fail-on-empty-changeset
else
  AL2023=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)
  aws cloudformation deploy --stack-name rba --template-file stack.yaml --role-arn "$ROLE" --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides UbuntuAmi="$UBUNTU" NatAmi="$AL2023" "${@}" --tags project=rba-cs489 --no-fail-on-empty-changeset
fi
