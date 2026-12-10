#!/bin/bash
# Part 2 (run in prod as admin): GitHub OIDC provider, DevOpsBoundary, DevOpsEngineer role.
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
A=$PROD_ACCT
mkdir -p build
for f in permission-boundary devops-permissions github-oidc-trust; do
  sed "s/__ACCT__/$A/g" iam/$f.json > build/$f.json
  python3 -m json.tool build/$f.json > /dev/null
done
OIDC_ARN=arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com
BOUNDARY_ARN=arn:aws:iam::${A}:policy/DevOpsBoundary

if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$OIDC_ARN" >/dev/null 2>&1; then
  echo "OIDC provider exists"
else
  aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
    --client-id-list sts.amazonaws.com --thumbprint-list 6938fd4d98bab03faadb97b34396831e3780aea1 >/dev/null
  echo "created OIDC provider"
fi

if aws iam get-policy --policy-arn "$BOUNDARY_ARN" >/dev/null 2>&1; then
  for v in $(aws iam list-policy-versions --policy-arn "$BOUNDARY_ARN" --query "Versions[?IsDefaultVersion==\`false\`].VersionId" --output text); do
    aws iam delete-policy-version --policy-arn "$BOUNDARY_ARN" --version-id "$v"
  done
  aws iam create-policy-version --policy-arn "$BOUNDARY_ARN" --policy-document file://build/permission-boundary.json --set-as-default >/dev/null
  echo "updated DevOpsBoundary"
else
  aws iam create-policy --policy-name DevOpsBoundary --description "Ceiling for DevOpsEngineer: no destructive S3, no boundary tampering" \
    --policy-document file://build/permission-boundary.json >/dev/null
  echo "created DevOpsBoundary"
fi

if aws iam get-role --role-name DevOpsEngineer >/dev/null 2>&1; then
  aws iam update-assume-role-policy --role-name DevOpsEngineer --policy-document file://build/github-oidc-trust.json
  echo "updated DevOpsEngineer trust policy"
else
  aws iam create-role --role-name DevOpsEngineer --max-session-duration 3600 \
    --description "GitHub Actions deploy role for ManuelMulala/secure-platform (main only)" \
    --assume-role-policy-document file://build/github-oidc-trust.json \
    --permissions-boundary "$BOUNDARY_ARN" >/dev/null
  echo "created DevOpsEngineer"
fi
aws iam put-role-permissions-boundary --role-name DevOpsEngineer --permissions-boundary "$BOUNDARY_ARN"
aws iam put-role-policy --role-name DevOpsEngineer --policy-name DeployPermissions --policy-document file://build/devops-permissions.json

echo "== DevOpsEngineer"
aws iam get-role --role-name DevOpsEngineer --query "Role.[Arn,PermissionsBoundary.PermissionsBoundaryArn,MaxSessionDuration]" --output text
aws iam get-role --role-name DevOpsEngineer --query "Role.AssumeRolePolicyDocument.Statement[0].Condition" --output json
echo "== static access keys on any user (should be none):"
for u in $(aws iam list-users --query "Users[].UserName" --output text); do aws iam list-access-keys --user-name "$u" --query "AccessKeyMetadata[].AccessKeyId" --output text; done
echo "(end)"
