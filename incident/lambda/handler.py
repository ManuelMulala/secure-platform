"""Incident handler called by the sp-incident-response state machine.

action=validate: check the EventBridge event is a high-severity GuardDuty EC2 finding.
action=isolate:  swap the instance's security groups for the empty isolation group and tag it.

GuardDuty sample findings point at a fake instance (i-99999999). For those, and only
those, the handler isolates TEST_INSTANCE_ID instead so the isolation can be shown.
"""
import datetime
import os

import boto3

ec2 = boto3.client("ec2")
ISOLATION_SG = os.environ["ISOLATION_SG"]
TEST_INSTANCE_ID = os.environ.get("TEST_INSTANCE_ID", "")
MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "7"))


def handler(event, context):
    action = event.get("action")
    if action == "validate":
        return validate(event.get("event") or {})
    if action == "isolate":
        return isolate(event["validation"])
    raise ValueError(f"unknown action: {action}")


def reject(reason):
    print(f"REJECTED: {reason}")
    return {"valid": False, "reason": reason}


def validate(evt):
    if evt.get("source") != "aws.guardduty" or evt.get("detail-type") != "GuardDuty Finding":
        return reject("not a GuardDuty finding event")
    d = evt.get("detail") or {}
    for key in ("id", "type", "severity", "resource"):
        if key not in d:
            return reject(f"finding is missing '{key}'")
    try:
        severity = float(d["severity"])
    except (TypeError, ValueError):
        return reject("severity is not a number")
    if severity < MIN_SEVERITY:
        return reject(f"severity {severity} is below {MIN_SEVERITY}")
    res = d["resource"]
    if res.get("resourceType") != "Instance":
        return reject(f"resource type {res.get('resourceType')} is not an EC2 instance")
    finding_iid = (res.get("instanceDetails") or {}).get("instanceId", "")
    sample = bool(((d.get("service") or {}).get("additionalInfo") or {}).get("sample"))
    target = TEST_INSTANCE_ID if sample and TEST_INSTANCE_ID else finding_iid
    if not target.startswith("i-"):
        return reject("no instance ID to isolate")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = {
        "valid": True,
        "findingId": d["id"],
        "type": d["type"],
        "severity": severity,
        "sample": sample,
        "findingInstanceId": finding_iid,
        "instanceId": target,
        "s3Key": f"findings/{now:%Y/%m/%d}/{d['id']}.json",
    }
    print(f"VALID: {result}")
    return result


def isolate(v):
    iid = v["instanceId"]
    inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    old = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    already = old == [ISOLATION_SG]
    tags = [
        {"Key": "Isolated", "Value": "true"},
        {"Key": "IsolationFindingId", "Value": v["findingId"]},
        {"Key": "IsolationFindingType", "Value": v["type"][:256]},
        {"Key": "IsolatedAt", "Value": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")},
    ]
    if not already:
        ec2.modify_instance_attribute(InstanceId=iid, Groups=[ISOLATION_SG])
        # Kept so the instance can be restored after the investigation.
        tags.append({"Key": "PreSecurityGroups", "Value": ",".join(old)})
    ec2.create_tags(Resources=[iid], Tags=tags)
    sample_note = f" (sample finding for {v['findingInstanceId']}; test instance used)" if v["sample"] else ""
    action_text = (
        f"was already isolated in {ISOLATION_SG}; tags updated" if already
        else f"isolated: security groups {old or ['none']} replaced with {ISOLATION_SG}"
    )
    summary = (
        f"GuardDuty finding {v['type']} with severity {v['severity']}{sample_note}.\n"
        f"Instance {iid} {action_text}.\n"
        f"Finding ID: {v['findingId']}\n"
        f"Finding JSON saved to S3 key {v['s3Key']}."
    )
    print(summary)
    return {
        "instanceId": iid,
        "previousSecurityGroups": old,
        "isolationSecurityGroup": ISOLATION_SG,
        "alreadyIsolated": already,
        "summary": summary,
    }
