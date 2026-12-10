#!/bin/bash
# Week 9 teardown: removes everything this project created in the three accounts.
# Keeps the organization, the two member accounts, the OUs and the service-linked roles (all free).
# Safe to re-run: anything already gone is reported and skipped.
set -u
cd "$(dirname "$0")/.."; source org/env.sh
unset AWS_PROFILE
mkdir -p build
M()  { aws "$@"; }                         # management account (default profile)
P()  { aws --profile prod "$@"; }          # prod
L()  { aws --profile log-archive "$@"; }   # log-archive
ok=0; skipped=0
try() {  # try "description" command...
  local d=$1; shift
  if out=$("$@" 2>&1); then echo "  ok    $d"; ok=$((ok+1))
  else echo "  skip  $d: $(echo "$out" | tr '\n' ' ' | sed 's/.*operation: //' | cut -c1-110)"; skipped=$((skipped+1)); fi
}
empty_bucket() {  # empty_bucket <M|P|L> <bucket>: deletes every object version and delete marker, then the bucket
  local a=$1 b=$2 n=0
  $a s3api head-bucket --bucket "$b" >/dev/null 2>&1 || { echo "  skip  bucket $b: already gone"; skipped=$((skipped+1)); return; }
  while :; do
    $a s3api list-object-versions --bucket "$b" --max-items 1000 --output json > build/versions.json 2>/dev/null || break
    python3 - build/versions.json > build/delete.json <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
        for k in ("Versions", "DeleteMarkers") for o in (d.get(k) or [])][:1000]
print(json.dumps({"Objects": objs, "Quiet": True}) if objs else "")
EOF
    [ -s build/delete.json ] && [ "$(cat build/delete.json)" != "" ] || break
    $a s3api delete-objects --bucket "$b" --delete file://build/delete.json >/dev/null
    n=$((n + $(python3 -c 'import json;print(len(json.load(open("build/delete.json"))["Objects"]))')))
  done
  echo "  ok    emptied $b ($n object versions)"
  try "delete bucket $b" $a s3api delete-bucket --bucket "$b"
}
delete_role() {  # delete_role <role>: inline policies, attached policies, boundary, then the role
  local r=$1
  P iam get-role --role-name "$r" >/dev/null 2>&1 || { echo "  skip  role $r: already gone"; skipped=$((skipped+1)); return; }
  for p in $(P iam list-role-policies --role-name "$r" --query PolicyNames --output text); do P iam delete-role-policy --role-name "$r" --policy-name "$p"; done
  for p in $(P iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text); do P iam detach-role-policy --role-name "$r" --policy-arn "$p"; done
  P iam delete-role-permissions-boundary --role-name "$r" >/dev/null 2>&1
  try "delete role $r" P iam delete-role --role-name "$r"
}

echo "== Accounts"
echo "  management  $(M sts get-caller-identity --query Account --output text)"
echo "  prod        $(P sts get-caller-identity --query Account --output text)"
echo "  log-archive $(L sts get-caller-identity --query Account --output text)"
[ "$(M sts get-caller-identity --query Account --output text)" = "$MGMT" ] || { echo "default profile is not the management account $MGMT"; exit 1; }
[ "$(P sts get-caller-identity --query Account --output text)" = "$PROD_ACCT" ] || { echo "prod profile is not $PROD_ACCT"; exit 1; }
[ "$(L sts get-caller-identity --query Account --output text)" = "$LOG_ACCT" ] || { echo "log-archive profile is not $LOG_ACCT"; exit 1; }
echo
echo "This permanently deletes the Week 9 resources (stacks, buckets and their logs, trails, roles, keys)."
read -r -p "Type 'teardown' to continue: " answer
[ "$answer" = teardown ] || { echo "cancelled"; exit 1; }

echo "== 1. Stop the pipeline and detach the SCP (it would block deleting scp-test and its trail)"
try "disable GitHub deploy workflow" gh workflow disable deploy.yml -R "$GH_OWNER/$GH_REPO"
try "detach ProdGuardrails from Production OU" M organizations detach-policy --policy-id "$SCP_ID" --target-id "$OU_PROD"
sleep 20

echo "== 2. App stacks and certificate (prod)"
CERT=$(P acm list-certificates --query "CertificateSummaryList[?starts_with(DomainName,'sp-app-')].CertificateArn | [0]" --output text 2>/dev/null)
try "delete stack sp-app" P cloudformation delete-stack --stack-name sp-app
echo "  ...   waiting for sp-app to delete (ALB, WAF, Auto Scaling group: 3-6 min)"
try "sp-app deleted" P cloudformation wait stack-delete-complete --stack-name sp-app
[ "$CERT" != "None" ] && [ -n "$CERT" ] && try "delete ACM certificate" P acm delete-certificate --certificate-arn "$CERT"
empty_bucket P "sp-artifacts-${PROD_ACCT}-${R}"
try "delete stack sp-artifacts" P cloudformation delete-stack --stack-name sp-artifacts
try "sp-artifacts deleted" P cloudformation wait stack-delete-complete --stack-name sp-artifacts

echo "== 3. SCP test instance, isolation group, test trail (prod)"
try "terminate scp-test" P ec2 terminate-instances --instance-ids "$TEST_IID"
try "scp-test terminated" P ec2 wait instance-terminated --instance-ids "$TEST_IID"
SG=$(P ec2 describe-security-groups --filters Name=group-name,Values=sp-isolation --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null)
[ "$SG" != "None" ] && [ -n "$SG" ] && try "delete security group sp-isolation" P ec2 delete-security-group --group-id "$SG"
try "delete trail scp-test-trail" P cloudtrail delete-trail --name scp-test-trail
empty_bucket P "scp-test-trail-${PROD_ACCT}-${R}"

echo "== 4. Incident response (Part 3, prod)"
for rule in sp-guardduty-high sp-securityhub-high sp-config-noncompliant; do
  ids=$(P events list-targets-by-rule --rule "$rule" --query 'Targets[].Id' --output text 2>/dev/null)
  [ -n "$ids" ] && P events remove-targets --rule "$rule" --ids $ids >/dev/null
  try "delete EventBridge rule $rule" P events delete-rule --name "$rule"
done
try "delete state machine" P stepfunctions delete-state-machine --state-machine-arn "arn:aws:states:${R}:${PROD_ACCT}:stateMachine:sp-incident-response"
try "delete Lambda sp-incident-handler" P lambda delete-function --function-name sp-incident-handler
try "delete log group /aws/lambda/sp-incident-handler" P logs delete-log-group --log-group-name /aws/lambda/sp-incident-handler
try "delete SNS topic" P sns delete-topic --topic-arn "arn:aws:sns:${R}:${PROD_ACCT}:sp-security-alerts"
empty_bucket P "sp-incidents-${PROD_ACCT}-${R}"
for r in sp-incident-lambda sp-incident-sfn sp-incident-events; do delete_role $r; done

echo "== 5. Compliance and detection services (Part 4, prod)"
try "delete remediation configuration" P configservice delete-remediation-configuration --config-rule-name s3-default-encryption-kms
for rule in s3-default-encryption-kms s3-bucket-server-side-encryption-enabled; do
  try "delete Config rule $rule" P configservice delete-config-rule --config-rule-name $rule
done
try "disable Security Hub (new version)" P securityhub disable-security-hub-v2
try "disable Security Hub CSPM" P securityhub disable-security-hub
try "disable Inspector (all scan types)" P inspector2 disable --account-ids "$PROD_ACCT" \
  --resource-types EC2 ECR LAMBDA LAMBDA_CODE CODE_REPOSITORY
DET=$(P guardduty list-detectors --query 'DetectorIds[0]' --output text 2>/dev/null)
[ "$DET" != "None" ] && [ -n "$DET" ] && try "delete GuardDuty detector $DET" P guardduty delete-detector --detector-id "$DET"
try "stop Config recorder" P configservice stop-configuration-recorder --configuration-recorder-name default
try "delete Config delivery channel" P configservice delete-delivery-channel --delivery-channel-name default
try "delete Config recorder" P configservice delete-configuration-recorder --configuration-recorder-name default
empty_bucket P "sp-config-${PROD_ACCT}-${R}"
for b in $(P s3api list-buckets --query "Buckets[?starts_with(Name,'sp-misconfigured-')].Name" --output text); do empty_bucket P "$b"; done
try "delete SSM document sp-EnableS3BucketKmsEncryption" P ssm delete-document --name sp-EnableS3BucketKmsEncryption
delete_role sp-config-remediation

echo "== 6. Identity and encryption (Parts 2 and 6, prod)"
try "delete SSM parameter /sp/app/api-key" P ssm delete-parameter --name /sp/app/api-key
delete_role DevOpsEngineer
BP=arn:aws:iam::${PROD_ACCT}:policy/DevOpsBoundary
for v in $(P iam list-policy-versions --policy-arn "$BP" --query 'Versions[?IsDefaultVersion==`false`].VersionId' --output text 2>/dev/null); do
  P iam delete-policy-version --policy-arn "$BP" --version-id "$v"
done
try "delete policy DevOpsBoundary" P iam delete-policy --policy-arn "$BP"
try "delete GitHub OIDC provider" P iam delete-open-id-connect-provider \
  --open-id-connect-provider-arn "arn:aws:iam::${PROD_ACCT}:oidc-provider/token.actions.githubusercontent.com"
KEY=$(P kms describe-key --key-id alias/sp-platform --query KeyMetadata.Arn --output text 2>/dev/null)
try "delete alias alias/sp-platform" P kms delete-alias --alias-name alias/sp-platform
[ -n "$KEY" ] && try "schedule KMS key deletion (7 days)" P kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7

echo "== 7. Organization trail, central log bucket, SCP (management and log-archive)"
try "delete organization trail org-trail" M cloudtrail delete-trail --name org-trail
empty_bucket L "$TRAIL_BUCKET"
try "delete SCP ProdGuardrails" M organizations delete-policy --policy-id "$SCP_ID"
try "disable CloudTrail trusted access" M organizations disable-aws-service-access --service-principal cloudtrail.amazonaws.com

echo "== 8. Sweep (anything listed here is still running)"
for a in M P L; do
  case $a in M) n=management;; P) n=prod;; L) n=log-archive;; esac
  echo "-- $n"
  echo "   stacks:     $($a cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE ROLLBACK_COMPLETE DELETE_FAILED --query 'StackSummaries[].StackName' --output text)"
  echo "   buckets:    $($a s3api list-buckets --query "Buckets[?starts_with(Name,'sp-')||starts_with(Name,'scp-')||starts_with(Name,'org-cloudtrail')].Name" --output text)"
  echo "   instances:  $($a ec2 describe-instances --filters Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
  echo "   volumes:    $($a ec2 describe-volumes --query 'Volumes[].VolumeId' --output text)"
  echo "   elastic IPs:$($a ec2 describe-addresses --query 'Addresses[].PublicIp' --output text)"
  echo "   ALBs:       $($a elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName' --output text)"
  echo "   WAF ACLs:   $($a wafv2 list-web-acls --scope REGIONAL --query 'WebACLs[].Name' --output text)"
  echo "   trails:     $($a cloudtrail describe-trails --query 'trailList[].Name' --output text)"
  echo "   GuardDuty:  $($a guardduty list-detectors --query DetectorIds --output text)"
  echo "   SecHub:     $($a securityhub describe-hub --query HubArn --output text 2>/dev/null || echo off)"
  echo "   Config:     $($a configservice describe-configuration-recorders --query 'ConfigurationRecorders[].name' --output text)"
  echo "   Inspector:  $($a inspector2 batch-get-account-status --query 'accounts[0].state.status' --output text 2>/dev/null)"
  echo "   log groups: $($a logs describe-log-groups --query 'logGroups[].logGroupName' --output text)"
  echo "   KMS keys:   $($a kms list-keys --query 'Keys[].KeyId' --output text | tr '\t' '\n' | while read -r k; do [ -n "$k" ] && $a kms describe-key --key-id "$k" --query 'KeyMetadata.[KeyManager,KeyState]' --output text | grep -v '^AWS' | sed "s/^/$k /"; done | tr '\n' ';')"
done
echo
echo "Done: $ok ok, $skipped skipped. Kept: organization, accounts, OUs, service-linked roles (free)."
echo "Restore the screenshot folder: defaults write com.apple.screencapture location ~/Desktop && killall SystemUIServer"
