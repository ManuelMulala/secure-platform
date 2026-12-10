#!/bin/bash
# Part 6 HTTPS (run in prod as admin after the first sp-app deploy).
# Domain registration failed, so the certificate is self-signed for the ALB DNS name and
# imported into ACM. The private key stays in build/ (git-ignored) and is never committed.
set -euo pipefail
cd "$(dirname "$0")/.."; source org/env.sh
export AWS_PROFILE=prod
DNS=$(aws cloudformation describe-stacks --stack-name sp-app \
  --query "Stacks[0].Outputs[?OutputKey=='AlbDnsName'].OutputValue" --output text | tr 'A-Z' 'a-z')
echo "ALB DNS name: $DNS"
[ ${#DNS} -le 64 ] || { echo "DNS name is longer than 64 characters, which a certificate CN cannot hold"; exit 1; }

EXISTING=$(aws acm list-certificates --query "CertificateSummaryList[?DomainName=='$DNS'].CertificateArn | [0]" --output text)
if [ "$EXISTING" != "None" ] && [ -n "$EXISTING" ]; then
  echo "certificate already imported: $EXISTING"
else
  mkdir -p build && umask 077
  cat > build/cert.cnf <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $DNS
O = Secure Platform capstone
C = KE
[ext]
subjectAltName = DNS:$DNS
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
EOF
  openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 365 \
    -keyout build/alb-key.pem -out build/alb-cert.pem -config build/cert.cnf 2>/dev/null
  openssl x509 -in build/alb-cert.pem -noout -subject -dates
  EXISTING=$(aws acm import-certificate --certificate fileb://build/alb-cert.pem --private-key fileb://build/alb-key.pem \
    --tags Key=Name,Value=sp-app Key=Project,Value=secure-platform --query CertificateArn --output text)
  echo "imported $EXISTING"
fi
aws acm describe-certificate --certificate-arn "$EXISTING" \
  --query 'Certificate.[DomainName,Type,Status,KeyAlgorithm,NotAfter,InUseBy]' --output text
echo "Now redeploy so the stack adds the HTTPS listener and the HTTP->HTTPS redirect:"
echo "  gh workflow run deploy.yml --ref main -R $GH_OWNER/$GH_REPO"
