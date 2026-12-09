#!/bin/bash
# Proves the SCP overrides IAM: an admin role in prod is still denied. Failures here are the expected result.
cd "$(dirname "$0")/.."; source org/env.sh
P="--profile prod"
if [ -z "${TEST_IID:-}" ]; then
  AMI=$(aws ssm get-parameter $P --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)
  TEST_IID=$(aws ec2 run-instances $P --image-id "$AMI" --instance-type t3.micro \
    --metadata-options HttpTokens=required \
    --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=scp-test}]' --query "Instances[0].InstanceId" --output text)
  echo "export TEST_IID=$TEST_IID" >> org/ids.sh
  aws ec2 wait instance-running $P --instance-ids "$TEST_IID"
fi
echo "== caller";                 aws sts get-caller-identity $P --query Arn --output text
echo "== IAM policies on the role"; aws iam list-attached-role-policies $P --role-name OrganizationAccountAccessRole --query "AttachedPolicies[].PolicyName" --output text
echo "== SCPs on the Production OU"; aws organizations list-policies-for-target --target-id "$OU_PROD" --filter SERVICE_CONTROL_POLICY --query "Policies[].Name" --output text
echo; echo "== TEST 1: ec2:TerminateInstances on $TEST_IID"
aws ec2 terminate-instances $P --instance-ids "$TEST_IID"
echo; echo "== TEST 2: cloudtrail:StopLogging"
aws cloudtrail stop-logging $P --name "arn:aws:cloudtrail:${R}:${MGMT}:trail/org-trail"
echo; echo "== TEST 3: cloudtrail:DeleteTrail"
aws cloudtrail delete-trail $P --name "arn:aws:cloudtrail:${R}:${MGMT}:trail/org-trail"
echo; echo "== instance still running?"; aws ec2 describe-instances $P --instance-ids "$TEST_IID" --query "Reservations[0].Instances[0].State.Name" --output text
