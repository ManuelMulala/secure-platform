#!/bin/bash
# Proves the SCP (not trail ownership) blocks cloudtrail:StopLogging and DeleteTrail.
# Creates a trail owned by the prod account itself. It is never started, so it delivers no logs and costs nothing.
# The trail can only be deleted after the SCP is detached (done in teardown).
cd "$(dirname "$0")/.."; source org/env.sh
P="--profile prod"
B=scp-test-trail-${PROD_ACCT}-${R}
T=scp-test-trail

if ! aws s3api head-bucket $P --bucket "$B" 2>/dev/null; then
  aws s3api create-bucket $P --bucket "$B" --create-bucket-configuration LocationConstraint=$R >/dev/null
  aws s3api put-public-access-block $P --bucket "$B" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  cat > build-trail-policy.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::${B}"},
 {"Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::${B}/AWSLogs/${PROD_ACCT}/*",
  "Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control"}}}]}
EOF
  aws s3api put-bucket-policy $P --bucket "$B" --policy file://build-trail-policy.json
  rm -f build-trail-policy.json
  echo "created bucket $B"
fi
if ! aws cloudtrail get-trail $P --name $T >/dev/null 2>&1; then
  aws cloudtrail create-trail $P --name $T --s3-bucket-name "$B" --query TrailARN --output text
fi

echo "== trail owner (prod account owns this trail):"
aws cloudtrail get-trail $P --name $T --query "Trail.[TrailARN,IsOrganizationTrail]" --output text
echo; echo "== TEST 2b: cloudtrail:StopLogging on a trail prod owns"
aws cloudtrail stop-logging $P --name $T
echo; echo "== TEST 3b: cloudtrail:DeleteTrail on a trail prod owns"
aws cloudtrail delete-trail $P --name $T
echo; echo "== trail still exists?"
aws cloudtrail get-trail $P --name $T --query Trail.Name --output text
