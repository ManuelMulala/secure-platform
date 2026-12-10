#!/bin/bash
# Scenario 2: a rejected test event, then GuardDuty sample findings that trigger the full flow.
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
SM_ARN=arn:aws:states:$R:$A:stateMachine:sp-incident-response
BUCKET=sp-incidents-${A}-${R}

echo "== Before: test instance security groups and tags"
aws ec2 describe-instances --instance-ids "$TEST_IID" \
  --query 'Reservations[0].Instances[0].[InstanceId,State.Name,SecurityGroups[].GroupId,Tags]' --output json

echo "== 1. Low-severity event sent straight to the state machine (validation must reject it)"
aws stepfunctions start-execution --state-machine-arn "$SM_ARN" --name "validation-test-$(date +%s)" \
  --input '{"source":"aws.guardduty","detail-type":"GuardDuty Finding","detail":{"id":"manual-low","type":"Recon:EC2/PortProbeUnprotectedPort","severity":2,"resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-00000000"}}}}' \
  --query executionArn --output text

echo "== 2. GuardDuty sample findings (high severity)"
DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty create-sample-findings --detector-id "$DET" \
  --finding-types 'Backdoor:EC2/C&CActivity.B!DNS' 'CryptoCurrency:EC2/BitcoinTool.B!DNS'
echo "sample findings created; waiting 90 seconds for EventBridge and Step Functions"
sleep 90

echo "== Executions"
aws stepfunctions list-executions --state-machine-arn "$SM_ARN" --max-results 10 \
  --query 'executions[].[name,status,startDate]' --output table
echo "== After: test instance security groups and tags"
aws ec2 describe-instances --instance-ids "$TEST_IID" \
  --query 'Reservations[0].Instances[0].[InstanceId,State.Name,SecurityGroups[].GroupId,Tags]' --output json
echo "== Findings logged in S3"
aws s3 ls "s3://$BUCKET/findings/" --recursive
echo "Check your email for 'GuardDuty HIGH finding: EC2 instance isolated'."
