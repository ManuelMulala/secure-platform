#!/bin/bash
# Part 4 (run in prod as admin): platform KMS key, AWS Config with KMS auto-remediation,
# Security Hub (Foundational Best Practices), Inspector, and high-severity alerts to SNS.
# Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
TOPIC_ARN=arn:aws:sns:$R:$A:sp-security-alerts
CONFIG_BUCKET=sp-config-${A}-${R}
DOC=sp-EnableS3BucketKmsEncryption
mkdir -p build
aws sns get-topic-attributes --topic-arn "$TOPIC_ARN" >/dev/null || { echo "run incident/01-incident-response.sh first"; exit 1; }

echo "== 1. Platform KMS key (alias/sp-platform, yearly rotation)"
KEY_ARN=$(aws kms describe-key --key-id alias/sp-platform --query KeyMetadata.Arn --output text 2>/dev/null || true)
if [ -z "$KEY_ARN" ]; then
  KEY_ARN=$(aws kms create-key --description "Secure platform CMK: S3, logs, app secrets" \
    --tags TagKey=Project,TagValue=secure-platform --query KeyMetadata.Arn --output text)
  aws kms create-alias --alias-name alias/sp-platform --target-key-id "$KEY_ARN"
  echo "created $KEY_ARN"
fi
sed -e "s/__ACCT__/$A/g" -e "s/__REGION__/$R/g" compliance/kms-key-policy.json > build/kms-key-policy.json
python3 -m json.tool build/kms-key-policy.json >/dev/null
aws kms put-key-policy --key-id "$KEY_ARN" --policy-name default --policy file://build/kms-key-policy.json
aws kms enable-key-rotation --key-id "$KEY_ARN"
echo "rotation: $(aws kms get-key-rotation-status --key-id "$KEY_ARN" --query KeyRotationEnabled --output text)"
KMS_RULE='{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"'$KEY_ARN'"},"BucketKeyEnabled":true}]}'

echo "== 2. Move the Part 3 incident bucket to the CMK before the rule would flag it"
aws s3api put-bucket-encryption --bucket "sp-incidents-${A}-${R}" --server-side-encryption-configuration "$KMS_RULE"
cat > build/sfn-kms-policy.json <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kms:GenerateDataKey","kms:Decrypt"],"Resource":"$KEY_ARN"}]}
EOF
aws iam put-role-policy --role-name sp-incident-sfn --policy-name UsePlatformKey --policy-document file://build/sfn-kms-policy.json

echo "== 3. AWS Config: service-linked role, KMS-encrypted delivery bucket, recorder"
aws iam get-role --role-name AWSServiceRoleForConfig >/dev/null 2>&1 || \
  aws iam create-service-linked-role --aws-service-name config.amazonaws.com >/dev/null
if ! aws s3api head-bucket --bucket "$CONFIG_BUCKET" 2>/dev/null; then
  aws s3api create-bucket --bucket "$CONFIG_BUCKET" --create-bucket-configuration LocationConstraint="$R" >/dev/null
  echo "created $CONFIG_BUCKET"
fi
aws s3api put-public-access-block --bucket "$CONFIG_BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$CONFIG_BUCKET" --server-side-encryption-configuration "$KMS_RULE"
cat > build/config-bucket-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"ConfigAclCheck","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},
  "Action":["s3:GetBucketAcl","s3:ListBucket"],"Resource":"arn:aws:s3:::$CONFIG_BUCKET",
  "Condition":{"StringEquals":{"aws:SourceAccount":"$A"}}},
 {"Sid":"ConfigDelivery","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},
  "Action":"s3:PutObject","Resource":"arn:aws:s3:::$CONFIG_BUCKET/AWSLogs/$A/Config/*",
  "Condition":{"StringEquals":{"aws:SourceAccount":"$A"}}},
 {"Sid":"HttpsOnly","Effect":"Deny","Principal":"*","Action":"s3:*",
  "Resource":["arn:aws:s3:::$CONFIG_BUCKET","arn:aws:s3:::$CONFIG_BUCKET/*"],
  "Condition":{"Bool":{"aws:SecureTransport":"false"}}}
]}
EOF
aws s3api put-bucket-policy --bucket "$CONFIG_BUCKET" --policy file://build/config-bucket-policy.json
# Record only the resource types this platform uses, to keep Config costs low.
cat > build/config-recorder.json <<EOF
{"name":"default","roleARN":"arn:aws:iam::$A:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig",
 "recordingGroup":{"allSupported":false,"includeGlobalResourceTypes":false,
  "recordingStrategy":{"useOnly":"INCLUSION_BY_RESOURCE_TYPES"},
  "resourceTypes":["AWS::S3::Bucket","AWS::EC2::Instance","AWS::EC2::SecurityGroup","AWS::EC2::Volume",
   "AWS::EC2::VPC","AWS::EC2::Subnet","AWS::IAM::Role","AWS::IAM::Policy","AWS::IAM::User","AWS::KMS::Key",
   "AWS::Lambda::Function","AWS::SNS::Topic","AWS::CloudTrail::Trail","AWS::StepFunctions::StateMachine",
   "AWS::ElasticLoadBalancingV2::LoadBalancer","AWS::ElasticLoadBalancingV2::Listener",
   "AWS::WAFv2::WebACL","AWS::ACM::Certificate","AWS::CloudFormation::Stack"]},
 "recordingMode":{"recordingFrequency":"CONTINUOUS"}}
EOF
aws configservice put-configuration-recorder --configuration-recorder file://build/config-recorder.json
aws configservice put-delivery-channel --delivery-channel \
  "name=default,s3BucketName=$CONFIG_BUCKET,s3KmsKeyArn=$KEY_ARN,configSnapshotDeliveryProperties={deliveryFrequency=TwentyFour_Hours}"
aws configservice start-configuration-recorder --configuration-recorder-name default

echo "== 4. Remediation document and role"
if aws ssm describe-document --name "$DOC" >/dev/null 2>&1; then
  if out=$(aws ssm update-document --name "$DOC" --document-version '$LATEST' --document-format YAML \
      --content file://compliance/ssm-enable-s3-kms.yml --query DocumentDescription.DocumentVersion --output text 2>&1); then
    aws ssm update-document-default-version --name "$DOC" --document-version "$out" >/dev/null
    echo "updated $DOC to version $out"
  else
    echo "$out" | grep -q DuplicateDocumentContent && echo "$DOC unchanged" || { echo "$out"; exit 1; }
  fi
else
  aws ssm create-document --name "$DOC" --document-type Automation --document-format YAML \
    --content file://compliance/ssm-enable-s3-kms.yml >/dev/null
  echo "created $DOC"
fi
cat > build/remediation-trust.json <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ssm.amazonaws.com"},"Action":"sts:AssumeRole"}]}
EOF
cat > build/remediation-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"FixBucketEncryption","Effect":"Allow","Action":["s3:PutEncryptionConfiguration","s3:GetEncryptionConfiguration"],
  "Resource":"arn:aws:s3:::*"},
 {"Sid":"UsePlatformKey","Effect":"Allow","Action":["kms:DescribeKey","kms:GenerateDataKey"],"Resource":"$KEY_ARN"}
]}
EOF
if ! aws iam get-role --role-name sp-config-remediation >/dev/null 2>&1; then
  aws iam create-role --role-name sp-config-remediation --assume-role-policy-document file://build/remediation-trust.json \
    --description "Config auto-remediation: S3 default encryption to the platform CMK" >/dev/null
  echo "created role sp-config-remediation (waiting for IAM)"; sleep 10
fi
aws iam update-assume-role-policy --role-name sp-config-remediation --policy-document file://build/remediation-trust.json
aws iam put-role-policy --role-name sp-config-remediation --policy-name EnableS3Kms --policy-document file://build/remediation-policy.json

echo "== 5. Config rules and automatic remediation"
aws configservice put-config-rule --config-rule '{"ConfigRuleName":"s3-bucket-server-side-encryption-enabled",
 "Description":"PDF rule: S3 buckets must have default server-side encryption",
 "Scope":{"ComplianceResourceTypes":["AWS::S3::Bucket"]},
 "Source":{"Owner":"AWS","SourceIdentifier":"S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"}}'
aws configservice put-config-rule --config-rule '{"ConfigRuleName":"s3-default-encryption-kms",
 "Description":"S3 buckets must default to SSE-KMS with the platform CMK",
 "Scope":{"ComplianceResourceTypes":["AWS::S3::Bucket"]},
 "InputParameters":"{\"kmsKeyArns\":\"'$KEY_ARN'\"}",
 "Source":{"Owner":"AWS","SourceIdentifier":"S3_DEFAULT_ENCRYPTION_KMS"}}'
cat > build/remediation.json <<EOF
[{"ConfigRuleName":"s3-default-encryption-kms","TargetType":"SSM_DOCUMENT","TargetId":"$DOC",
  "Parameters":{
   "AutomationAssumeRole":{"StaticValue":{"Values":["arn:aws:iam::$A:role/sp-config-remediation"]}},
   "BucketName":{"ResourceValue":{"Value":"RESOURCE_ID"}},
   "KmsKeyArn":{"StaticValue":{"Values":["$KEY_ARN"]}}},
  "Automatic":true,"MaximumAutomaticAttempts":5,"RetryAttemptSeconds":60}]
EOF
aws configservice put-remediation-configurations --remediation-configurations file://build/remediation.json \
  --query 'FailedBatches' --output text

echo "== 6. Security Hub with AWS Foundational Security Best Practices"
if ! aws securityhub describe-hub >/dev/null 2>&1; then
  aws securityhub enable-security-hub --no-enable-default-standards --control-finding-generator SECURITY_CONTROL
  echo "enabled Security Hub"
fi
FSBP=arn:aws:securityhub:$R::standards/aws-foundational-security-best-practices/v/1.0.0
if [ -z "$(aws securityhub get-enabled-standards --query "StandardsSubscriptions[?StandardsArn=='$FSBP'].StandardsArn" --output text)" ]; then
  aws securityhub batch-enable-standards --standards-subscription-requests StandardsArn="$FSBP" >/dev/null
  echo "enabled FSBP"
fi

echo "== 7. Inspector (EC2 agentless + SSM hybrid, Lambda)"
aws inspector2 enable --resource-types EC2 LAMBDA --account-ids "$A" --query 'failedAccounts' --output text
for i in 1 2 3 4 5 6; do
  aws inspector2 update-configuration --ec2-configuration scanMode=EC2_HYBRID 2>/dev/null && break
  echo "Inspector still enabling, retrying"; sleep 10
done

echo "== 8. EventBridge -> SNS: high/critical Security Hub findings and Config non-compliance"
cat > build/topic-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"Owner","Effect":"Allow","Principal":{"AWS":"*"},
  "Action":["SNS:GetTopicAttributes","SNS:SetTopicAttributes","SNS:AddPermission","SNS:RemovePermission",
   "SNS:DeleteTopic","SNS:Subscribe","SNS:ListSubscriptionsByTopic","SNS:Publish"],
  "Resource":"$TOPIC_ARN","Condition":{"StringEquals":{"AWS:SourceOwner":"$A"}}},
 {"Sid":"EventBridgeRules","Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},
  "Action":"sns:Publish","Resource":"$TOPIC_ARN",
  "Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:events:$R:$A:rule/sp-*"}}}
]}
EOF
aws sns set-topic-attributes --topic-arn "$TOPIC_ARN" --attribute-name Policy --attribute-value file://build/topic-policy.json

aws events put-rule --name sp-securityhub-high --state ENABLED \
  --description "HIGH/CRITICAL Security Hub findings (GuardDuty, Config, Inspector, FSBP) to SNS" \
  --event-pattern '{"source":["aws.securityhub"],"detail-type":["Security Hub Findings - Imported"],
   "detail":{"findings":{"Severity":{"Label":["HIGH","CRITICAL"]},"Workflow":{"Status":["NEW"]},"RecordState":["ACTIVE"]}}}' >/dev/null
cat > build/sh-target.json <<EOF
[{"Id":"sns","Arn":"$TOPIC_ARN","InputTransformer":{
  "InputPathsMap":{"sev":"$.detail.findings[0].Severity.Label","title":"$.detail.findings[0].Title",
   "product":"$.detail.findings[0].ProductName","res":"$.detail.findings[0].Resources[0].Id","acct":"$.account"},
  "InputTemplate":"\"Security Hub <sev> finding from <product> in account <acct>: <title>. Resource: <res>\""}}]
EOF
aws events put-targets --rule sp-securityhub-high --targets file://build/sh-target.json --query FailedEntryCount --output text

aws events put-rule --name sp-config-noncompliant --state ENABLED \
  --description "S3 encryption rules turning NON_COMPLIANT to SNS" \
  --event-pattern '{"source":["aws.config"],"detail-type":["Config Rules Compliance Change"],
   "detail":{"configRuleName":["s3-default-encryption-kms","s3-bucket-server-side-encryption-enabled"],
   "newEvaluationResult":{"complianceType":["NON_COMPLIANT"]}}}' >/dev/null
cat > build/config-target.json <<EOF
[{"Id":"sns","Arn":"$TOPIC_ARN","InputTransformer":{
  "InputPathsMap":{"rule":"$.detail.configRuleName","res":"$.detail.resourceId","type":"$.detail.resourceType"},
  "InputTemplate":"\"AWS Config: <type> <res> is NON_COMPLIANT with <rule>. Automatic remediation has been started.\""}}]
EOF
aws events put-targets --rule sp-config-noncompliant --targets file://build/config-target.json --query FailedEntryCount --output text

echo "== Summary"
echo "key        $KEY_ARN"
echo "config     recorder $(aws configservice describe-configuration-recorder-status --query 'ConfigurationRecordersStatus[0].recording' --output text), bucket $CONFIG_BUCKET"
aws configservice describe-config-rules --query 'ConfigRules[].[ConfigRuleName,ConfigRuleState]' --output text | grep -v securityhub || true
aws configservice describe-remediation-configurations --config-rule-names s3-default-encryption-kms \
  --query 'RemediationConfigurations[0].[TargetId,Automatic]' --output text
aws securityhub get-enabled-standards --query 'StandardsSubscriptions[].[StandardsArn,StandardsStatus]' --output text
echo "integrations:"; aws securityhub list-enabled-products-for-import --query ProductSubscriptions --output text | tr '\t' '\n' | sed 's/.*product-subscription\//  /'
aws inspector2 batch-get-account-status --account-ids "$A" --query 'accounts[0].resourceState.[ec2.status,lambda.status]' --output text
aws events list-rules --name-prefix sp- --query 'Rules[].[Name,State]' --output text
echo "Compliance results appear in 5-15 minutes. Security Hub control results can take up to 24 hours."
