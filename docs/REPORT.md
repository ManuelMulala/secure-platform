# Secure, Automated, Multi-Account Cloud Platform: Design and Executive Report

**Author:** Emmanuel Mulala · **Date:** 10 December 2026 · **Region:** eu-west-1 · **Repository:** `ManuelMulala/secure-platform`

## 1. Executive summary

The brief describes a Nairobi fintech, regulated by the Central Bank of Kenya, moving production workloads to AWS. The regulator expects tamper-proof audit logs, separation of duties, encryption of customer data and evidence that controls work. This platform provides those controls and proves each one with a test.

What was built and verified on 10 December 2026:

- **Governance.** An AWS Organization with Security, Production and Development OUs and two new member accounts. An SCP on the Production OU blocked `ec2:TerminateInstances` for a role with `AdministratorAccess`. An organization trail delivers the logs of all three accounts to a separate log-archive account.
- **Identity.** GitHub Actions deploys through OIDC with one-hour credentials and no stored keys. The trust policy accepts only the `main` branch of one repository, identified by its numeric ID. A permission boundary blocked the pipeline from deleting S3 data even though its own policy allowed it.
- **Incident response.** A high-severity GuardDuty finding started a Step Functions workflow that validated the event, saved it to S3, isolated an EC2 instance and emailed the security team in under two seconds.
- **Compliance.** A bucket created without the platform key was detected by AWS Config and fixed by SSM Automation about three minutes after creation, with no human action. Security Hub showed the finding as FAILED and then RESOLVED.
- **Application security.** A web app behind an ALB and AWS WAF blocked all SQL injection and XSS tests and started rate-limiting one IP at 300 requests. In its first 30 minutes online it also blocked a real router exploit and bot scans from the internet. Traffic is HTTPS only (TLS 1.3/1.2), and data at rest uses a customer managed KMS key with yearly rotation.

All resources were then deleted with one script, and a sweep of the three accounts confirmed nothing was left running.

## 2. Architecture

The diagram is in the [README](../README.md#architecture). The platform has six parts.

### 2.1 Accounts and governance

| Account | ID | OU | Purpose |
|---|---|---|---|
| Management | 586481704498 | Root | Organization, SCPs, organization trail. Runs no workloads. |
| log-archive | 511516501520 | Security | Central CloudTrail bucket `org-cloudtrail-o-s1tmd4mi5o-eu-west-1` |
| prod | 994893308148 | Production | All workloads, detection and compliance services |
| (none) | | Development | Kept empty, ready for a dev account |

The three OUs sit directly under Root. The SCP `ProdGuardrails` (p-zxul6w35) is attached to the Production OU and denies `ec2:TerminateInstances`, `cloudtrail:StopLogging` and `cloudtrail:DeleteTrail`. `DeleteTrail` was added to the two required actions because otherwise an attacker could delete a trail instead of stopping it.

A single account was rejected for two reasons: SCPs never apply to the management account, and an attacker who controls the workload account could also delete its logs. Separate accounts give a hard boundary for both blast radius and audit data.

The organization trail is multi-region with log file validation turned on. Its bucket lives in log-archive, is versioned, blocks public access and denies non-HTTPS requests. Only CloudTrail can write to it, under the organization's prefix. Production administrators have no access to it.

### 2.2 Identity flow

1. A push to `main` starts `.github/workflows/deploy.yml`, which has `id-token: write` permission.
2. GitHub issues an OIDC token. Its `sub` claim is `repo:ManuelMulala@230370310/secure-platform@1490329272:ref:refs/heads/main`.
3. STS checks the token against the IAM OIDC provider and the `DevOpsEngineer` trust policy (`StringEquals` on `aud` and `sub`), then returns credentials that last one hour.
4. The role's inline policy allows CloudFormation on `sp-*` stacks and the services those stacks need. Its permission boundary `DevOpsBoundary` limits it further. It caps services to an allow-list, denies destructive S3 actions, denies changing boundaries or policy versions, and denies creating roles or users unless they carry the same boundary.

GitHub now sends the owner and repository IDs in `sub`. The first pipeline run failed because the trust policy used the older name-only format. CloudTrail showed the real claim, and the policy was updated. The ID form is stricter: a deleted repository recreated under the same name gets a new ID and is rejected.

### 2.3 Incident response pipeline

GuardDuty → EventBridge rule `sp-guardduty-high` (`severity >= 7`) → Step Functions `sp-incident-response`:

1. **ValidateFinding** (Lambda) checks the source, the detail type, the required fields, a severity of at least 7 and that the resource is an EC2 instance. A **Choice** state ends invalid events at `NotActionable` without changing anything.
2. **LogFindingToS3** writes the finding JSON to `sp-incidents-…/findings/YYYY/MM/DD/<id>.json` through a direct SDK integration.
3. **IsolateInstance** (Lambda) replaces the instance's security groups with `sp-isolation`, which has no inbound or outbound rules. It tags the instance with `Isolated`, the finding ID and type, the time, and `PreSecurityGroups` so it can be restored after the investigation.
4. **NotifySecurityTeam** publishes a summary to SNS `sp-security-alerts`.

Lambda steps retry on throttling or service errors. If saving the finding or isolating the instance fails, a separate "isolation FAILED" email goes out and the execution ends in a Fail state, so a broken remediation is never silent. Each role is limited to its own actions. The Lambda, for example, can only describe and modify instances and create tags.

### 2.4 Compliance and aggregation

- **AWS Config** records the 19 resource types the platform uses and delivers to a KMS-encrypted bucket. It runs two rules. `s3-bucket-server-side-encryption-enabled` is the rule the brief requires. `s3-default-encryption-kms` requires the platform key and has **automatic remediation** through the SSM document `sp-EnableS3BucketKmsEncryption` (set SSE-KMS, then assert the key ID).
- **Security Hub CSPM** runs the AWS Foundational Security Best Practices standard and imports findings from GuardDuty, Config and Inspector.
- **Inspector** scans EC2 (hybrid mode) and Lambda.
- **EventBridge** sends HIGH or CRITICAL Security Hub findings, and any S3 encryption rule turning NON_COMPLIANT, to the same SNS topic. Input transformers turn each finding into a one-line message.

### 2.5 Application and edge protection

The CloudFormation stack `sp-app` is deployed only by the pipeline. It contains:
- **ALB:** internet-facing across three AZs, dropping invalid header fields. Port 80 redirects to 443 with a 301. Port 443 uses `ELBSecurityPolicy-TLS13-1-2-2021-06`.
- **Instance:** one t3.micro running httpd in an Auto Scaling group. Only the ALB's security group can reach it. IMDSv2 is required, and the root volume is encrypted with the platform key.
- **AWS WAF web ACL:**
  - a rate-based rule blocking an IP above 100 requests in 5 minutes
  - `AWSManagedRulesCommonRuleSet`
  - `AWSManagedRulesSQLiRuleSet`, added because the common rule set covers XSS but not SQL injection
  - full request logs to `aws-waf-logs-sp-app`, encrypted with the key
- **Certificate:** an ACM certificate and a CloudWatch alarm when `DaysToExpiry` drops below 30.

An Auto Scaling group was chosen over a plain instance because of the SCP. Instance replacement, stack rollback and stack deletion all need `TerminateInstances`, which the SCP denies to every principal in prod. Service-linked roles are exempt from SCPs, so the Auto Scaling service can still replace instances, while people and pipelines cannot terminate them.

### 2.6 Encryption paths (KMS and ACM)

One customer managed key, `alias/sp-platform`, with automatic rotation every 365 days, encrypts:

| Data | How |
|---|---|
| S3 (artifacts, incidents, Config, every new bucket) | Default SSE-KMS with S3 Bucket Keys, enforced by the Config rule |
| EBS root volume of the app instance | Launch template; the key policy grants the Auto Scaling service-linked role |
| WAF logs, Lambda logs | CloudWatch Logs log group key |
| Application secret `/sp/app/api-key` | SSM SecureString |
| Lambda environment variables | Function KMS key |

The key policy gives the account root (which enables IAM policies), Config delivery, CloudWatch Logs (limited to this account's log groups) and Auto Scaling only what each needs. The deploy role may use the key only through S3 and EC2 (`kms:ViaService`) and only when it's this key (`kms:ResourceAliases`).

For TLS in transit, the ALB uses a certificate stored in ACM (see section 7 for why it's imported rather than issued by ACM).

## 3. Why these services (exam reasoning)

| Need | Chosen | Alternatives rejected and why |
|---|---|---|
| Preventive guardrail that admins cannot bypass | SCP on an OU | IAM deny policies can be removed by any admin in the account. SCPs are set from outside it. |
| Cap what the deploy role can ever do | Permission boundary | A permissions policy alone can be widened by whoever edits it. The boundary is a ceiling that the boundary-tampering deny protects. |
| CI/CD credentials | GitHub OIDC + STS | IAM user access keys are long-lived and leak through logs, forks and laptops. |
| Tamper-resistant audit | Organization trail into a separate account | A per-account trail can be deleted by that account's admin. |
| Threat detection | GuardDuty | Self-managed IDS on EC2 would need patching, scaling and threat feeds. |
| Remediation orchestration | Step Functions calling Lambda | One large Lambda hides its state, retries and failure branches. Step Functions keeps a visible history of every execution. |
| Configuration compliance | Config + SSM Automation | Scheduled scripts leave gaps between runs. Config is triggered by the configuration change itself. |
| Finding aggregation | Security Hub | Reading GuardDuty, Config and Inspector consoles separately leaves no single view or common format (ASFF). |
| Layer-7 protection | WAF on the ALB | Security groups and NACLs can't inspect HTTP payloads. CloudFront was optional and not needed for a single regional app (Q4). |
| Encryption keys | One CMK | AWS managed keys can't have custom key policies, give no control over who may use them, and can't be disabled. |
| Infrastructure | CloudFormation through the pipeline; CLI scripts for account-level setup | Organization, SCP and trail setup happen once and need the management account, which the pipeline should never reach. |

## 4. Threat model and controls

| Threat | Example | Control | Verified by |
|---|---|---|---|
| Destroying production | Compromised admin terminates instances | SCP deny on `TerminateInstances` | Scenario: admin role denied (screenshot 03) |
| Covering tracks | Stop or delete CloudTrail | SCP deny on `StopLogging` and `DeleteTrail`; logs in another account; log file validation | `06-scp-trail-test.sh`, screenshots 03b, 05c |
| Stolen CI credentials | Keys leaked from a workflow | No static keys; 1-hour OIDC sessions; static key check in `iam/01` shows none | Screenshots 08, 11 |
| CI/CD abuse | Fork, other repo or feature branch deploys to prod | `sub` must equal the main branch of repo ID 1490329272 | Scenario 3 (screenshots 12–14) |
| Privilege escalation by the pipeline | Create a role without limits, edit its own boundary | Boundary denies `CreateRole` without the boundary and denies boundary or policy-version changes | Policy review; boundary attached (screenshot 10) |
| Data destruction | Delete buckets or objects | Boundary denies S3 deletes even though the inline policy allows them | Pipeline step "boundary check" (screenshot 09) |
| Compromised instance | Command-and-control traffic, crypto mining | GuardDuty → automated network isolation | Scenario 2 (screenshots 15–22) |
| Misconfiguration | Bucket without the approved key | Config rule + automatic remediation | Scenario 1 (screenshots 23–28) |
| Web attacks | SQL injection, XSS, scanners | WAF managed rules | Scenario 4 (screenshots 34–38) |
| Denial of service at layer 7 | Request flood from one IP | WAF rate-based rule | Scenario 4 rate test |
| Eavesdropping | Plain HTTP | 301 to HTTPS, TLS 1.2+ only | Screenshots 39, 40 |
| Data exposure at rest | Snapshot or bucket read outside policy | CMK encryption with a restrictive key policy | Screenshots 27, 42b, 44, 45 |
| Certificate outage | Expired certificate | `DaysToExpiry` alarm to SNS | Screenshot 43 |
| Credential theft from the instance | SSRF to the metadata service | IMDSv2 required | Template, stack outputs |

## 5. Attack simulations and validation

### Scenario 1: misconfigured S3 bucket

- **Action:** created `sp-misconfigured-1796894607` with no encryption settings. S3 applied its default SSE-S3, which breaks the platform rule requiring the customer key.
- **Automation:** Config rule `s3-default-encryption-kms` → automatic remediation (SSM) → EventBridge → SNS. Security Hub imported the Config result.
- **Output (EAT):** created 12:23:04 → Security Hub finding created FAILED/NEW 12:25:44 → Config NON_COMPLIANT and SNS email (shown in the 12:25:54 poll) → SSM execution succeeded 12:26:09 → Security Hub FAILED→PASSED and NEW→RESOLVED 12:27:34 → Config COMPLIANT 12:27:37. A new object then reported `aws:kms` with the platform key and Bucket Key enabled.
- **Side effect:** when the rule was first deployed it also found two existing buckets on SSE-S3 (`sp-artifacts`, `scp-test-trail`) and fixed both automatically.

### Scenario 2: malicious network activity

- **Action:** created GuardDuty sample findings `Backdoor:EC2/C&CActivity.B!DNS` and `CryptoCurrency:EC2/BitcoinTool.B!DNS` (both severity 8). Before that, a hand-made severity-2 event was sent straight to the state machine.
- **Automation:** EventBridge → Step Functions → Lambda → S3 + SNS.
- **Output:** the severity-2 event ended at `NotActionable` (`severity 2.0 is below 7.0`) and changed nothing. The CryptoCurrency finding ran the full path in 1.7 s. `scp-test` moved from `sg-0bf8745f0f5b62a64` to `sp-isolation`, the tags were written, the finding was saved to S3 (8.5 KB) and the email arrived.
- **Note:** GuardDuty created both sample findings but delivered one event to EventBridge (the rule metrics show 1 match and 0 failed invocations). The pipeline did not drop anything.

### Scenario 3: CI/CD abuse attempt

| Run | Source | `sub` presented | Result |
|---|---|---|---|
| 48496546024 | `secure-platform`, branch `feature/oidc-test` | `…secure-platform@1490329272:ref:refs/heads/feature/oidc-test` | Denied: `Not authorized to perform sts:AssumeRoleWithWebIdentity` |
| 48496808396 | Separate repo `oidc-unauthorized-test`, branch `main` | `…oidc-unauthorized-test@1490329900:ref:refs/heads/main` | Denied |
| 48496677326 | `secure-platform`, branch `main` | `…secure-platform@1490329272:ref:refs/heads/main` | Allowed, temporary session |

The permission boundary test ran in the deploy pipeline: `delete-object` and `delete-bucket` were both refused with an explicit deny from the permissions boundary.

### Scenario 4: application attack

Run from AWS CloudShell against `https://sp-app-1557182686.eu-west-1.elb.amazonaws.com`:

| Test | Result |
|---|---|
| `GET /`, `GET /search?q=shoes` | 200, 200 |
| 3 SQL injection queries (`' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`) and 1 SQL injection POST body | 4 × 403 (SQLi rule set) |
| 2 XSS queries (`<script>`, `<img onerror>`) | 2 × 403 (common rule set) |
| 300 requests in 28 seconds, 10 in parallel | First 250 got 200, then 403 from the rate rule (WAF counts in near real time, so blocking starts a few seconds after the limit) |

WAF logs for the test window showed 285 allowed requests and blocks by the rate rule (24), the SQLi set (4) and the common set (3). One of the three common-set blocks was not part of the test: at 11:51:27 UTC, `139.135.59.148` sent `POST /GponForm/diag_Form`, a known exploit against home routers, and it was blocked by `GenericRFI_BODY`. Bot scans of `/hudson` were also blocked by `UserAgent_BadBots_HEADER`. Over three hours the dashboard counted 402 requests, 64 of them blocked.

HTTPS checks from the same run: port 80 returned `301` to `https://…:443/`. The ALB presented the certificate for its own DNS name (CN and SAN), valid until 10 December 2027, over TLS 1.3.

## 6. How automation reduces risk

- **Shorter exposure.** The bucket was out of policy for about three minutes and the isolated instance had network access for under two seconds after the event arrived. People on call measure response in tens of minutes.
- **Same response every time.** The state machine and SSM document do the same steps in the same order with retries, whatever the time of day. Every run leaves an execution record that an auditor can replay.
- **Fewer standing privileges.** Nobody needs console access to fix buckets or quarantine instances, so fewer people hold those permissions.
- **Changes are reviewed.** Application infrastructure changes only through Git and the pipeline, so every change has a commit, a review point and a run log. Pushes from other repositories or branches are rejected by STS.
- **Controls test themselves.** The pipeline fails if the boundary stops blocking S3 deletes, and the smoke test fails if the redirect or HTTPS stops working. A silent regression in a guardrail breaks the build.
- **Clean teardown.** `99-teardown.sh` removed 48 resources in order and swept the accounts, so nothing was forgotten and left running.

## 7. Trade-offs, limitations and honest notes

- **Imported certificate instead of an ACM public certificate.** Two Route 53 domain registrations failed (in prod and in management) and ACM can't issue public certificates for `*.elb.amazonaws.com`. The ALB therefore uses a self-signed certificate for its own DNS name, imported into ACM. TLS, the redirect, the listener and expiry monitoring all work. Browsers show a trust warning because no public CA signed it. With a domain, the only change is to request a DNS-validated certificate and pass its ARN to the stack.
- **"Unencrypted bucket" can't be created anymore.** Since January 2023 S3 encrypts every new bucket with SSE-S3, so the required rule `s3-bucket-server-side-encryption-enabled` is always COMPLIANT. The stricter KMS rule was added so that the detection and auto-remediation demo works against a real policy.
- **GuardDuty sample findings point at a fake instance** (`i-99999999`). For sample findings only, the Lambda isolates a designated test instance and says so in the alert. Real findings use the instance named in the finding.
- **Security Hub runs in prod only.** Findings for the workload account are aggregated there, and the audit logs of all accounts are centralized in log-archive. A larger setup would make log-archive or a dedicated security account the delegated administrator for GuardDuty and Security Hub across the organization.
- **Foundational Best Practices score 47%** (47 of 119 checks failed). Most failures concern features a low-cost demo doesn't use (for example GuardDuty runtime monitoring, ECR and Lambda code scanning, default security group rules). They were not hidden or suppressed.
- **Inspector** covered the Lambda function. It could not scan the stopped and isolated test instance, and the app instance lived only a few hours.
- **SCP tests.** In `05-scp-test.sh`, `StopLogging` and `DeleteTrail` on the organization trail were denied for a different reason: the management account owns that trail. `06-scp-trail-test.sh` repeated the test on a trail owned by prod to prove the SCP itself denies it.
- **Operational notes.** CloudShell is unavailable in brand-new accounts, so Scenario 4 ran from CloudShell in the management account with a role assumed into prod. The new Security Hub (separate from Security Hub CSPM) was turned on from its console while collecting evidence. It was in its free trial and was turned off during teardown.

## 8. Alignment with DevOps and AWS best practices

The design follows the AWS Well-Architected Security Pillar:

- **Strong identity foundation:** no IAM users with keys; federated, short-lived role sessions; least-privilege inline policies under a boundary.
- **Traceability:** an organization-wide trail with integrity validation, Config history, Step Functions execution history and WAF request logs.
- **Security at every layer:** SCP (organization), boundary (identity), security groups (network), WAF (application), KMS (data).
- **Automate security best practices:** detection and remediation are code in the repository.
- **Protect data in transit and at rest:** TLS 1.2+ at the edge; a customer key on S3, EBS, logs, secrets and environment variables.
- **Keep people away from data:** remediation runs under service roles, and nobody needs to sign in to production to respond.
- **Prepare for security events:** a written, tested runbook in Step Functions with a failure path that alerts people.

From the DevOps side, everything is in Git, the pipeline is the only way to change the app, each script is safe to re-run, and the pipeline includes its own security tests. Cost was kept to a few dollars by recording only the Config resource types the platform needs, using free trials for GuardDuty, Security Hub and Inspector, and deploying and deleting the paid app stack within one afternoon (about $0.07 an hour while it ran).

## 9. Exam-style answers

### Q1. How do SCPs and permission boundaries differ?

Both set a maximum on permissions and neither grants anything. They differ in scope, owner and purpose.

- **Scope.** An SCP is an AWS Organizations policy attached to the root, an OU or an account. It limits every IAM user and role in those accounts, including the account's root user. A permission boundary is an IAM managed policy attached to one user or role, and it limits only that principal.
- **Owner.** SCPs are managed from the management account, outside the member account, so even a full administrator in the member account can't change them. Boundaries are managed inside the account and are a delegation tool: an administrator lets someone (here, the pipeline) create or use roles without letting them exceed the ceiling.
- **Evaluation.** An action is allowed only if the SCP, the boundary (if any) and an identity or resource policy all allow it. An explicit deny in any of them wins.
- **Exceptions.** SCPs don't affect the management account or service-linked roles. Within one account, a boundary doesn't limit permissions that a resource-based policy grants directly to an IAM user or role session ARN.

In this platform, the SCP stopped `AdministratorAccess` in prod from terminating instances or deleting the trail. The boundary stopped the `DevOpsEngineer` role from deleting S3 data although its own inline policy allowed it, and it stops the role from creating unbounded roles.

### Q2. Why is OIDC preferred over long-lived credentials?

An IAM user access key works until someone rotates or deletes it. If it leaks through a workflow log, a fork, a cached runner or a laptop, an attacker can use it from anywhere for months. With OIDC, the CI system proves its identity for each job with a signed token, and STS returns credentials that expire in an hour (here at most 3600 seconds). There is no secret stored in GitHub to steal or rotate.

The trust policy also checks claims, so access can be tied to an exact repository, branch or environment. This platform accepted only `main` of repository ID 1490329272. A feature branch and a second repository were both refused, and the CloudTrail record of every `AssumeRoleWithWebIdentity` shows which repository and branch asked.

### Q3. How do Step Functions ensure consistent incident remediation?

The state machine is the runbook written as code. The same input always goes through the same steps in the same order: validate, record, isolate, notify. A Choice state decides what is actionable, so low-severity or malformed events are dropped the same way every time.

Each task has explicit retry rules with backoff for temporary errors, and Catch rules send any failure to a branch that alerts people and ends in a Fail state. Partial or silent remediation therefore can't happen. Standard workflows keep the full input, output and timing of every step for 90 days, which gives auditors and responders a record of exactly what was done.

Because the steps are separate, each Lambda stays small and has only the permissions for its step. The workflow can be changed and reviewed in Git without rewriting the functions.

### Q4. Why attach WAF at the ALB rather than CloudFront?

The ALB is the right place here because this platform has one regional application, and the ALB is its only public entry point. A web ACL associated with the ALB inspects every request that reaches the application, keeps WAF logs in the same account and Region as the workload, and adds no extra hop, distribution or cache behaviour to manage. It also sees the real client IP directly, so the rate-based rule works without trusting forwarded headers.

CloudFront with WAF is better when users are global and caching matters, or when you need to absorb large floods at the edge before they reach the Region. In that design the ALB must also be locked to CloudFront (for example with the CloudFront managed prefix list and a secret header). Otherwise attackers can bypass the edge by going straight to the ALB DNS name. Many production designs use both layers. CloudFront was optional in the brief, so a WAF on the ALB gives full protection at the lowest cost and complexity.

### Q5. Why is auto-remediation critical for compliance?

Compliance means the control holds all the time, not on the day of the audit. In a real organization, configuration drifts many times a day through consoles, scripts and new deployments. Manual review finds drift hours or weeks later, and every hour in between is a period of non-compliance and possible data exposure.

Auto-remediation closes the gap between detection and correction. In Scenario 1 the bucket was out of policy for about three minutes and was fixed without anyone acting. It also applies the fix in the same way every time, and records evidence for the auditor: the Config timeline, the SSM execution and the Security Hub finding moving from FAILED to RESOLVED.

Remediation should be targeted and safe to repeat, and it should alert people when it fails. Here the remediation retries five times, the SSM document checks its own result, and NON_COMPLIANT events notify the team.
