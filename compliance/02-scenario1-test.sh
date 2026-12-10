#!/bin/bash
# Scenario 1: create a bucket without the platform KMS key and watch Config detect and fix it.
# Usage: bash compliance/02-scenario1-test.sh            (creates a new test bucket)
#        bash compliance/02-scenario1-test.sh <bucket>   (re-checks an existing test bucket)
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
RULE=s3-default-encryption-kms
KEY_ARN=$(aws kms describe-key --key-id alias/sp-platform --query KeyMetadata.Arn --output text)
enc() { aws s3api get-bucket-encryption --bucket "$1" \
  --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.[SSEAlgorithm,KMSMasterKeyID]' --output text; }
comp() { aws configservice get-compliance-details-by-resource --resource-type AWS::S3::Bucket --resource-id "$1" \
  --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='$2'].ComplianceType | [0]" --output text; }

if [ $# -eq 0 ]; then
  B=sp-misconfigured-$(date +%s)
  echo "== Creating $B with no encryption settings"
  aws s3api create-bucket --bucket "$B" --create-bucket-configuration LocationConstraint="$R" >/dev/null
  aws s3api put-public-access-block --bucket "$B" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  echo "$B" > build/scenario1-bucket.txt
else
  B=$1
fi
echo "bucket: $B"
echo "encryption now: $(enc "$B")"
echo "(S3 now applies SSE-S3/AES256 to every new bucket; the platform policy requires SSE-KMS with $KEY_ARN)"

echo "== Waiting for Config to evaluate and remediate (checks every 30s, up to 20 min)"
for i in $(seq 1 40); do
  c1=$(comp "$B" $RULE); c2=$(comp "$B" s3-bucket-server-side-encryption-enabled)
  e=$(enc "$B")
  echo "$(date +%H:%M:%S)  $RULE=$c1  s3-bucket-server-side-encryption-enabled=$c2  encryption=$e"
  if [[ "$e" == aws:kms*"$KEY_ARN"* && "$c1" == COMPLIANT ]]; then break; fi
  sleep 30
done

echo "== Remediation execution"
aws configservice describe-remediation-execution-status --config-rule-name $RULE \
  --resource-keys resourceType=AWS::S3::Bucket,resourceId="$B" \
  --query 'RemediationExecutionStatuses[0].[State,InvocationTime,LastUpdatedTime]' --output text
aws ssm describe-automation-executions --filters Key=DocumentNamePrefix,Values=sp-EnableS3BucketKmsEncryption \
  --query 'AutomationExecutionMetadataList[0:3].[AutomationExecutionId,AutomationExecutionStatus,ExecutionStartTime]' --output text

echo "== Proof: a new object is stored with SSE-KMS"
echo "scenario 1 test object $(date -u +%FT%TZ)" > build/scenario1.txt
aws s3 cp build/scenario1.txt "s3://$B/scenario1.txt" >/dev/null
aws s3api head-object --bucket "$B" --key scenario1.txt --query '[ServerSideEncryption,SSEKMSKeyId,BucketKeyEnabled]' --output text

echo "== Security Hub findings for this bucket"
aws securityhub get-findings --filters "{\"ResourceId\":[{\"Value\":\"arn:aws:s3:::$B\",\"Comparison\":\"EQUALS\"}]}" \
  --query 'Findings[].[ProductName,Title,Compliance.Status,Workflow.Status,RecordState,UpdatedAt]' --output text
echo "Security Hub can lag Config by several minutes. Re-run: bash compliance/02-scenario1-test.sh $B"
