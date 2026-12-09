#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
TRAIL_BUCKET=org-cloudtrail-${ORG_ID}-${R}
TRAIL_ARN=arn:aws:cloudtrail:${R}:${MGMT}:trail/org-trail
echo "export TRAIL_BUCKET=$TRAIL_BUCKET" >> org/ids.sh

if ! aws s3api head-bucket --profile log-archive --bucket "$TRAIL_BUCKET" 2>/dev/null; then
  aws s3api create-bucket --profile log-archive --bucket "$TRAIL_BUCKET" --create-bucket-configuration LocationConstraint=$R >/dev/null
  echo "created bucket $TRAIL_BUCKET in log-archive"
fi
aws s3api put-public-access-block --profile log-archive --bucket "$TRAIL_BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --profile log-archive --bucket "$TRAIL_BUCKET" --versioning-configuration Status=Enabled
cat > org/trail-bucket-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"AclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl",
  "Resource":"arn:aws:s3:::${TRAIL_BUCKET}","Condition":{"StringEquals":{"aws:SourceArn":"${TRAIL_ARN}"}}},
 {"Sid":"ManagementAccountWrite","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject",
  "Resource":"arn:aws:s3:::${TRAIL_BUCKET}/AWSLogs/${MGMT}/*",
  "Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"${TRAIL_ARN}"}}},
 {"Sid":"OrganizationWrite","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject",
  "Resource":"arn:aws:s3:::${TRAIL_BUCKET}/AWSLogs/${ORG_ID}/*",
  "Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"${TRAIL_ARN}"}}},
 {"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"s3:*",
  "Resource":["arn:aws:s3:::${TRAIL_BUCKET}","arn:aws:s3:::${TRAIL_BUCKET}/*"],
  "Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
EOF
aws s3api put-bucket-policy --profile log-archive --bucket "$TRAIL_BUCKET" --policy file://org/trail-bucket-policy.json
aws organizations enable-aws-service-access --service-principal cloudtrail.amazonaws.com
if ! aws cloudtrail get-trail --name org-trail >/dev/null 2>&1; then
  aws cloudtrail create-trail --name org-trail --s3-bucket-name "$TRAIL_BUCKET" \
    --is-multi-region-trail --is-organization-trail --enable-log-file-validation >/dev/null
  echo "created org-trail"
fi
aws cloudtrail start-logging --name org-trail
aws cloudtrail get-trail-status --name org-trail --query "[IsLogging,LatestDeliveryError]" --output text
