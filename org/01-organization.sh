#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
if aws organizations describe-organization >/dev/null 2>&1; then
  echo "organization already exists"
else
  aws organizations create-organization --feature-set ALL >/dev/null && echo "organization created (All features)"
fi
ROOT=$(aws organizations list-roots --query "Roots[0].Id" --output text)
ORG_ID=$(aws organizations describe-organization --query "Organization.Id" --output text)
if aws organizations enable-policy-type --root-id "$ROOT" --policy-type SERVICE_CONTROL_POLICY >/dev/null 2>&1; then
  echo "SCPs enabled"
else
  echo "SCPs already enabled"
fi
ou_id() { aws organizations list-organizational-units-for-parent --parent-id "$ROOT" --query "OrganizationalUnits[?Name=='$1'].Id" --output text; }
for ou in Security Production Development; do
  if [ -z "$(ou_id "$ou")" ]; then
    aws organizations create-organizational-unit --parent-id "$ROOT" --name "$ou" >/dev/null
    echo "created OU $ou"
  else
    echo "OU $ou exists"
  fi
done
# Rewrite only the lines this script owns; keep IDs that later scripts added
{
  echo "export ROOT=$ROOT ORG_ID=$ORG_ID"
  echo "export OU_SEC=$(ou_id Security) OU_PROD=$(ou_id Production) OU_DEV=$(ou_id Development)"
  grep -v -e '^export ROOT=' -e '^export OU_SEC=' org/ids.sh 2>/dev/null || true
} > org/ids.tmp
mv org/ids.tmp org/ids.sh
cat org/ids.sh
