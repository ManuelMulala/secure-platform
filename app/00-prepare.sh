#!/bin/bash
# Parts 5-6 preparation (run in prod as admin, before the pipeline deploys sp-app). Safe to re-run.
#  - service-linked roles the deploy role is not allowed to create (its boundary has no IAM)
#  - key policy that lets Auto Scaling launch instances with CMK-encrypted EBS volumes
#  - wider DevOpsEngineer permissions for the app stack (boundary unchanged)
#  - Part 6 extras: Lambda environment variables and log group on the CMK, app secret as a SecureString
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
mkdir -p build
KEY_ARN=$(aws kms describe-key --key-id alias/sp-platform --query KeyMetadata.Arn --output text)

echo "== Service-linked roles"
for svc in autoscaling elasticloadbalancing; do
  aws iam create-service-linked-role --aws-service-name $svc.amazonaws.com >/dev/null 2>&1 \
    && echo "created $svc role" || echo "$svc role exists"
done
sleep 10

echo "== Key policy (adds the Auto Scaling role)"
sed -e "s/__ACCT__/$A/g" -e "s/__REGION__/$R/g" compliance/kms-key-policy.json > build/kms-key-policy.json
aws kms put-key-policy --key-id "$KEY_ARN" --policy-name default --policy file://build/kms-key-policy.json
aws kms get-key-policy --key-id "$KEY_ARN" --policy-name default --query Policy --output text \
  | python3 -c 'import json,sys; print("statements:", [s["Sid"] for s in json.load(sys.stdin)["Statement"]])'

echo "== DevOpsEngineer permissions"
bash iam/01-oidc-devops-role.sh | grep -E "updated|created|DevOpsEngineer" || true

echo "== Part 6: Lambda environment variables encrypted with the CMK"
cat > build/lambda-kms-policy.json <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:Decrypt","Resource":"$KEY_ARN"}]}
EOF
aws iam put-role-policy --role-name sp-incident-lambda --policy-name UsePlatformKey --policy-document file://build/lambda-kms-policy.json
sleep 10
aws lambda update-function-configuration --function-name sp-incident-handler --kms-key-arn "$KEY_ARN" >/dev/null
aws lambda wait function-updated --function-name sp-incident-handler
echo "lambda env key: $(aws lambda get-function-configuration --function-name sp-incident-handler --query KMSKeyArn --output text)"

echo "== Part 6: Lambda log group encrypted with the CMK"
aws logs associate-kms-key --log-group-name /aws/lambda/sp-incident-handler --kms-key-id "$KEY_ARN"
aws logs describe-log-groups --log-group-name-prefix /aws/lambda/sp-incident-handler --query 'logGroups[0].[logGroupName,kmsKeyId]' --output text

echo "== Part 6: application secret as an SSM SecureString on the CMK"
if aws ssm get-parameter --name /sp/app/api-key >/dev/null 2>&1; then
  echo "/sp/app/api-key exists"
else
  aws ssm put-parameter --name /sp/app/api-key --type SecureString --key-id "$KEY_ARN" \
    --description "Demo app secret, encrypted with alias/sp-platform" \
    --value "$(openssl rand -hex 24)" >/dev/null
  echo "created /sp/app/api-key"
fi
aws ssm describe-parameters --parameter-filters Key=Name,Values=/sp/app/api-key \
  --query 'Parameters[0].[Name,Type,KeyId]' --output text
echo "Done. Now push to main (or run the deploy workflow) to create sp-app over HTTP, then run app/01-import-cert.sh."
