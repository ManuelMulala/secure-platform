#!/bin/bash
# Part 3 (run in prod as admin): GuardDuty -> EventBridge -> Step Functions -> Lambda -> SNS + S3.
# Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
: "${TEST_IID:?TEST_IID missing from org/ids.sh}"
BUCKET=sp-incidents-${A}-${R}
TOPIC=sp-security-alerts
FN=sp-incident-handler
SM=sp-incident-response
RULE=sp-guardduty-high
mkdir -p build

echo "== GuardDuty detector"
DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
if [ "$DET" = "None" ] || [ -z "$DET" ]; then
  DET=$(aws guardduty create-detector --enable --finding-publishing-frequency FIFTEEN_MINUTES --query DetectorId --output text)
  echo "created detector $DET"
else
  echo "detector exists: $DET"
fi

echo "== SNS topic"
TOPIC_ARN=$(aws sns create-topic --name "$TOPIC" --query TopicArn --output text)
if [ -z "$(aws sns list-subscriptions-by-topic --topic-arn "$TOPIC_ARN" --query "Subscriptions[?Endpoint=='$EMAIL'].SubscriptionArn" --output text)" ]; then
  aws sns subscribe --topic-arn "$TOPIC_ARN" --protocol email --notification-endpoint "$EMAIL" >/dev/null
  echo "subscribed $EMAIL: CONFIRM THE EMAIL FROM AWS NOTIFICATIONS"
fi
echo "$TOPIC_ARN"

echo "== Incident log bucket"
if ! aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint="$R" >/dev/null
  echo "created $BUCKET"
fi
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}'
cat > build/incident-bucket-policy.json <<EOF
{"Version":"2012-10-17","Statement":[{"Sid":"HttpsOnly","Effect":"Deny","Principal":"*","Action":"s3:*",
 "Resource":["arn:aws:s3:::$BUCKET","arn:aws:s3:::$BUCKET/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
EOF
aws s3api put-bucket-policy --bucket "$BUCKET" --policy file://build/incident-bucket-policy.json

echo "== Isolation security group (no inbound, no outbound)"
VPC=$(aws ec2 describe-instances --instance-ids "$TEST_IID" --query 'Reservations[0].Instances[0].VpcId' --output text)
SG=$(aws ec2 describe-security-groups --filters Name=group-name,Values=sp-isolation Name=vpc-id,Values="$VPC" --query 'SecurityGroups[0].GroupId' --output text)
if [ "$SG" = "None" ]; then
  SG=$(aws ec2 create-security-group --group-name sp-isolation --vpc-id "$VPC" \
    --description "Quarantine: no inbound or outbound traffic" \
    --tag-specifications 'ResourceType=security-group,Tags=[{Key=Name,Value=sp-isolation}]' --query GroupId --output text)
  echo "created $SG"
fi
# A new group allows all outbound by default; remove it.
aws ec2 revoke-security-group-egress --group-id "$SG" --ip-permissions '[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]' >/dev/null 2>&1 || true
echo "$SG"

echo "== Lambda role and function"
cat > build/lambda-trust.json <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}
EOF
cat > build/lambda-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"Logs","Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents"],
  "Resource":"arn:aws:logs:$R:$A:log-group:/aws/lambda/$FN:*"},
 {"Sid":"LogGroup","Effect":"Allow","Action":"logs:CreateLogGroup","Resource":"arn:aws:logs:$R:$A:*"},
 {"Sid":"Describe","Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"},
 {"Sid":"Isolate","Effect":"Allow","Action":["ec2:ModifyInstanceAttribute","ec2:CreateTags"],
  "Resource":["arn:aws:ec2:$R:$A:instance/*","arn:aws:ec2:$R:$A:security-group/*"]}
]}
EOF
if ! aws iam get-role --role-name sp-incident-lambda >/dev/null 2>&1; then
  aws iam create-role --role-name sp-incident-lambda --assume-role-policy-document file://build/lambda-trust.json \
    --description "sp-incident-handler: validate findings, isolate EC2" >/dev/null
  echo "created role sp-incident-lambda (waiting for IAM)"; sleep 10
fi
aws iam put-role-policy --role-name sp-incident-lambda --policy-name IncidentHandler --policy-document file://build/lambda-policy.json
(cd incident/lambda && rm -f ../../build/handler.zip && zip -q ../../build/handler.zip handler.py)
ENVV="Variables={ISOLATION_SG=$SG,TEST_INSTANCE_ID=$TEST_IID,MIN_SEVERITY=7}"
if aws lambda get-function --function-name "$FN" >/dev/null 2>&1; then
  aws lambda update-function-code --function-name "$FN" --zip-file fileb://build/handler.zip >/dev/null
  aws lambda wait function-updated --function-name "$FN"
  aws lambda update-function-configuration --function-name "$FN" --environment "$ENVV" >/dev/null
  echo "updated $FN"
else
  for i in 1 2 3 4 5; do
    aws lambda create-function --function-name "$FN" --runtime python3.12 --handler handler.handler \
      --role "arn:aws:iam::$A:role/sp-incident-lambda" --timeout 30 --memory-size 128 \
      --zip-file fileb://build/handler.zip --environment "$ENVV" >/dev/null && break
    echo "role not ready yet, retrying"; sleep 10
  done
  echo "created $FN"
fi
aws lambda wait function-active-v2 --function-name "$FN"
FN_ARN=$(aws lambda get-function --function-name "$FN" --query Configuration.FunctionArn --output text)
aws logs create-log-group --log-group-name /aws/lambda/$FN 2>/dev/null || true
aws logs put-retention-policy --log-group-name /aws/lambda/$FN --retention-in-days 7

echo "== Step Functions role and state machine"
cat > build/sfn-trust.json <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}
EOF
cat > build/sfn-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"Invoke","Effect":"Allow","Action":"lambda:InvokeFunction","Resource":["$FN_ARN","$FN_ARN:*"]},
 {"Sid":"LogFinding","Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::$BUCKET/findings/*"},
 {"Sid":"Notify","Effect":"Allow","Action":"sns:Publish","Resource":"$TOPIC_ARN"}
]}
EOF
if ! aws iam get-role --role-name sp-incident-sfn >/dev/null 2>&1; then
  aws iam create-role --role-name sp-incident-sfn --assume-role-policy-document file://build/sfn-trust.json \
    --description "sp-incident-response state machine" >/dev/null
  echo "created role sp-incident-sfn (waiting for IAM)"; sleep 10
fi
aws iam put-role-policy --role-name sp-incident-sfn --policy-name IncidentResponse --policy-document file://build/sfn-policy.json
sed -e "s|__FN_ARN__|$FN_ARN|g" -e "s|__BUCKET__|$BUCKET|g" -e "s|__TOPIC_ARN__|$TOPIC_ARN|g" \
  incident/state-machine.asl.json > build/state-machine.asl.json
python3 -m json.tool build/state-machine.asl.json >/dev/null
SM_ARN=arn:aws:states:$R:$A:stateMachine:$SM
if aws stepfunctions describe-state-machine --state-machine-arn "$SM_ARN" >/dev/null 2>&1; then
  aws stepfunctions update-state-machine --state-machine-arn "$SM_ARN" --definition file://build/state-machine.asl.json \
    --role-arn "arn:aws:iam::$A:role/sp-incident-sfn" >/dev/null
  echo "updated $SM"
else
  for i in 1 2 3 4 5; do
    aws stepfunctions create-state-machine --name "$SM" --type STANDARD --definition file://build/state-machine.asl.json \
      --role-arn "arn:aws:iam::$A:role/sp-incident-sfn" >/dev/null && break
    echo "role not ready yet, retrying"; sleep 10
  done
  echo "created $SM"
fi

echo "== EventBridge rule: GuardDuty severity >= 7 -> state machine"
cat > build/events-trust.json <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}
EOF
cat > build/events-policy.json <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"states:StartExecution","Resource":"$SM_ARN"}]}
EOF
if ! aws iam get-role --role-name sp-incident-events >/dev/null 2>&1; then
  aws iam create-role --role-name sp-incident-events --assume-role-policy-document file://build/events-trust.json \
    --description "EventBridge rule sp-guardduty-high starts the state machine" >/dev/null
  echo "created role sp-incident-events (waiting for IAM)"; sleep 10
fi
aws iam put-role-policy --role-name sp-incident-events --policy-name StartIncidentResponse --policy-document file://build/events-policy.json
aws events put-rule --name "$RULE" --state ENABLED \
  --description "High-severity GuardDuty findings start sp-incident-response" \
  --event-pattern '{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"],"detail":{"severity":[{"numeric":[">=",7]}]}}' >/dev/null
aws events put-targets --rule "$RULE" --targets \
  "Id=incident-response,Arn=$SM_ARN,RoleArn=arn:aws:iam::$A:role/sp-incident-events" >/dev/null

echo "== Summary"
echo "detector   $DET"
echo "topic      $TOPIC_ARN"
echo "bucket     $BUCKET"
echo "isolation  $SG"
echo "lambda     $FN_ARN"
echo "state mach $SM_ARN"
aws events describe-rule --name "$RULE" --query '[Name,State,EventPattern]' --output text
aws sns list-subscriptions-by-topic --topic-arn "$TOPIC_ARN" --query 'Subscriptions[].[Endpoint,SubscriptionArn]' --output text
