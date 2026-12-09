#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh

create_account() {   # prints the account ID on stdout, progress on stderr
  local name=$1 email=$2 id req state reason
  id=$(aws organizations list-accounts --query "Accounts[?Name=='$name'].Id" --output text)
  if [ -n "$id" ]; then echo "$name exists: $id" >&2; echo "$id"; return; fi
  req=$(aws organizations create-account --email "$email" --account-name "$name" --query CreateAccountStatus.Id --output text)
  for _ in $(seq 1 40); do
    read -r state id reason <<< "$(aws organizations describe-create-account-status --create-account-request-id "$req" \
      --query "CreateAccountStatus.[State,AccountId,FailureReason]" --output text)"
    echo "$name: $state" >&2
    case $state in
      SUCCEEDED) echo "$id"; return ;;
      FAILED) echo "$name FAILED: $reason" >&2; exit 1 ;;
    esac
    sleep 10
  done
  echo "$name timed out" >&2; exit 1
}
move_to() {   # account, target OU
  local parent
  parent=$(aws organizations list-parents --child-id "$1" --query "Parents[0].Id" --output text)
  if [ "$parent" != "$2" ]; then
    aws organizations move-account --account-id "$1" --source-parent-id "$parent" --destination-parent-id "$2"
  fi
  echo "$1 is in $2"
}

LOG_ACCT=$(create_account log-archive "$LOG_EMAIL")
PROD_ACCT=$(create_account prod "$PROD_EMAIL")
move_to "$LOG_ACCT" "$OU_SEC"
move_to "$PROD_ACCT" "$OU_PROD"
echo "export LOG_ACCT=$LOG_ACCT PROD_ACCT=$PROD_ACCT" >> org/ids.sh

if ! grep -q '^\[profile prod\]' ~/.aws/config; then
  cat >> ~/.aws/config <<EOF

[profile log-archive]
role_arn = arn:aws:iam::${LOG_ACCT}:role/OrganizationAccountAccessRole
source_profile = default
region = eu-west-1

[profile prod]
role_arn = arn:aws:iam::${PROD_ACCT}:role/OrganizationAccountAccessRole
source_profile = default
region = eu-west-1
EOF
  echo "added CLI profiles prod and log-archive"
fi
for p in log-archive prod; do
  for _ in $(seq 1 12); do
    if arn=$(aws sts get-caller-identity --profile $p --query Arn --output text 2>/dev/null); then echo "$p -> $arn"; break; fi
    echo "waiting for $p role..."; sleep 10
  done
done
