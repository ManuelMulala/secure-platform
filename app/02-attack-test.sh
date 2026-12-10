#!/bin/bash
# Scenario 4 and Part 6 checks. Run from AWS CloudShell in the prod account (eu-west-1), so the
# corporate TLS proxy does not get in the way:
#   git clone https://github.com/ManuelMulala/secure-platform && bash secure-platform/app/02-attack-test.sh
# Needs only the AWS CLI, curl and openssl. Order matters: the rate-limit test runs last because it
# blocks this IP for a few minutes.
set -uo pipefail
export AWS_REGION=${AWS_REGION:-eu-west-1} AWS_PAGER=""
DNS=$(aws cloudformation describe-stacks --stack-name sp-app \
  --query "Stacks[0].Outputs[?OutputKey=='AlbDnsName'].OutputValue" --output text | tr 'A-Z' 'a-z')
URL=https://$DNS
code() { curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
START=$(date -u +%s)
echo "target: $URL   from IP $(curl -s https://checkip.amazonaws.com)"

echo; echo "== 1. HTTP -> HTTPS redirect"
curl -sI --max-time 10 "http://$DNS/" | grep -iE '^(HTTP|location)'

echo; echo "== 2. Certificate presented by the ALB"
echo | openssl s_client -connect "$DNS:443" -servername "$DNS" 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null
echo | openssl s_client -connect "$DNS:443" -servername "$DNS" 2>/dev/null | grep -E '^ *(Protocol|Cipher) *:' | head -2

echo; echo "== 3. Normal request (expect 200)"
echo "GET /                      -> $(code "$URL/")"
echo "GET /search?q=shoes        -> $(code "$URL/search?q=shoes")"

echo; echo "== 4. SQL injection (expect 403 from AWSManagedRulesSQLiRuleSet)"
for p in "id=1%27%20OR%20%271%27%3D%271" "q=1%20UNION%20SELECT%20username%2C%20password%20FROM%20users--" "q=%27%3B%20DROP%20TABLE%20accounts%3B--"; do
  echo "GET /search?$p -> $(code "$URL/search?$p")"
done
echo "POST /search body: user=admin' OR 1=1-- -> $(code -X POST --data "user=admin%27%20OR%201%3D1--" "$URL/search")"

echo; echo "== 5. Cross-site scripting (expect 403 from AWSManagedRulesCommonRuleSet)"
for p in "q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E" "q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"; do
  echo "GET /search?$p -> $(code "$URL/search?$p")"
done

echo; echo "== 6. Rate limit: 100 requests per 5 minutes per IP (rounds of 50 until blocked, max 12 rounds)"
for round in $(seq 1 12); do
  res=$(seq 1 50 | xargs -P 10 -I{} curl -sk -o /dev/null -w '%{http_code}\n' --max-time 10 "$URL/" | sort | uniq -c | tr '\n' ' ')
  echo "$(date -u +%H:%M:%S) round $round (total $((round*50))): $res"
  echo "$res" | grep -q ' 403' && { blocked=yes; break; }
  sleep 5
done
[ "${blocked:-}" = yes ] && echo "RATE LIMIT ACTIVE: plain GET / now returns 403" || echo "no 403 yet; WAF can take up to a minute, re-run step 6"

echo; echo "== 7. WAF log summary (CloudWatch Logs Insights on aws-waf-logs-sp-app; waits 90s for delivery)"
sleep 90
Q=$(aws logs start-query --log-group-name aws-waf-logs-sp-app --start-time "$START" --end-time "$(date -u +%s)" \
  --query-string 'stats count(*) as requests by action, terminatingRuleId | sort requests desc' --query queryId --output text)
for i in $(seq 1 20); do
  out=$(aws logs get-query-results --query-id "$Q" --output json)
  echo "$out" | grep -q '"status": "Complete"' && break; sleep 3
done
aws logs get-query-results --query-id "$Q" --output json | python3 -c '
import json, sys
rows = json.load(sys.stdin)["results"]
print("%-8s %-32s %s" % ("action", "terminating rule", "requests"))
for r in rows:
    d = {f["field"]: f["value"] for f in r}
    print("%-8s %-32s %s" % (d.get("action", ""), d.get("terminatingRuleId", ""), d.get("requests", "")))'

echo; echo "== 8. Sampled blocked requests per rule (last 15 minutes)"
ACL=$(aws cloudformation describe-stacks --stack-name sp-app --query "Stacks[0].Outputs[?OutputKey=='WebAclArn'].OutputValue" --output text)
NOW=$(date -u +%s)
for m in RateLimitPerIp AWSManagedRulesSQLiRuleSet AWSManagedRulesCommonRuleSet; do
  n=$(aws wafv2 get-sampled-requests --web-acl-arn "$ACL" --rule-metric-name $m --scope REGIONAL \
    --time-window StartTime=$((NOW-900)),EndTime=$NOW --max-items 100 \
    --query "length(SampledRequests[?Action=='BLOCK'])" --output text 2>/dev/null)
  echo "$m: ${n:-0} sampled BLOCK requests"
done
