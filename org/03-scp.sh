#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
SCP_ID=$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='ProdGuardrails'].Id" --output text)
if [ -z "$SCP_ID" ]; then
  SCP_ID=$(aws organizations create-policy --name ProdGuardrails --type SERVICE_CONTROL_POLICY \
    --description "Production: deny instance termination and disabling or deleting CloudTrail" \
    --content file://org/scp-prod-guardrails.json --query "Policy.PolicySummary.Id" --output text)
  echo "created SCP $SCP_ID"
fi
if aws organizations list-targets-for-policy --policy-id "$SCP_ID" --query "Targets[].TargetId" --output text | grep -q "$OU_PROD"; then
  echo "SCP already attached to Production"
else
  aws organizations attach-policy --policy-id "$SCP_ID" --target-id "$OU_PROD" && echo "SCP attached to Production OU"
fi
echo "export SCP_ID=$SCP_ID" >> org/ids.sh
