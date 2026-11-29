import json
import time
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from clouddb_mcp.config import settings
from clouddb_mcp.security.audit import log_audit_event
from clouddb_mcp.security.pii_redactor import redact_text

CRITICAL_PORTS = {22, 3389, 5432, 3306, 6379}


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, list):
        return any(_is_public_principal(item) for item in principal)
    if isinstance(principal, dict):
        return _is_public_principal(principal.get("AWS"))
    return False


def _has_public_bucket_policy(policy: dict[str, Any]) -> bool:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    return any(
        statement.get("Effect") == "Allow"
        and _is_public_principal(statement.get("Principal"))
        for statement in statements
        if isinstance(statement, dict)
    )


def get_aws_client(service_name: str):
    return boto3.client(
        service_name,
        region_name=settings.aws_default_region,
        endpoint_url=settings.aws_endpoint_url or None,
        aws_access_key_id=settings.aws_access_key_id,
        aws_secret_access_key=settings.aws_secret_access_key,
        config=Config(retries={"max_attempts": 2, "mode": "standard"}),
    )


def ec2_security_audit() -> dict[str, Any]:
    start = time.perf_counter()
    ec2 = get_aws_client("ec2")

    try:
        instances_resp = ec2.describe_instances()
        sgs_resp = ec2.describe_security_groups()
    except (ClientError, BotoCoreError) as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("aws_ec2_security_audit", False, str(exc), elapsed)
        return {"error": str(exc)}

    findings: list[dict[str, Any]] = []
    security_groups: list[dict[str, Any]] = []

    for sg in sgs_resp.get("SecurityGroups", []):
        open_risks = []
        for perm in sg.get("IpPermissions", []):
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            ip_proto = perm.get("IpProtocol")
            is_critical = ip_proto == "-1" or from_p in CRITICAL_PORTS

            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    open_risks.append(
                        {
                            "severity": "CRITICAL" if is_critical else "WARNING",
                            "cidr": "0.0.0.0/0",
                            "protocol": ip_proto,
                            "from_port": from_p,
                            "to_port": to_p,
                        }
                    )
            for ipv6_range in perm.get("Ipv6Ranges", []):
                if ipv6_range.get("CidrIpv6") == "::/0":
                    open_risks.append(
                        {
                            "severity": "CRITICAL" if is_critical else "WARNING",
                            "cidr": "::/0",
                            "protocol": ip_proto,
                            "from_port": from_p,
                            "to_port": to_p,
                        }
                    )

        if open_risks:
            findings.append(
                {
                    "group_id": sg.get("GroupId"),
                    "group_name": sg.get("GroupName"),
                    "risks": open_risks,
                }
            )
        security_groups.append(
            {"group_id": sg.get("GroupId"), "group_name": sg.get("GroupName")}
        )

    instances = []
    for res in instances_resp.get("Reservations", []):
        for inst in res.get("Instances", []):
            instances.append(
                {
                    "instance_id": inst.get("InstanceId"),
                    "type": inst.get("InstanceType"),
                    "state": inst.get("State", {}).get("Name"),
                    "security_groups": inst.get("SecurityGroups", []),
                }
            )

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("aws_ec2_security_audit", True, "Audited EC2/SGs", elapsed)
    return {
        "endpoint": settings.aws_endpoint_url or "aws-production",
        "instance_count": len(instances),
        "instances": instances,
        "security_groups": security_groups,
        "exposure_findings": findings,
    }


def rds_health(db_identifier: str | None = None) -> dict[str, Any]:
    start = time.perf_counter()
    rds = get_aws_client("rds")
    kwargs = {"DBInstanceIdentifier": db_identifier} if db_identifier else {}
    try:
        resp = rds.describe_db_instances(**kwargs)
    except (ClientError, BotoCoreError) as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("aws_rds_health", False, str(exc), elapsed)
        return {"error": str(exc)}

    dbs = []
    for db in resp.get("DBInstances", []):
        dbs.append(
            {
                "identifier": db.get("DBInstanceIdentifier"),
                "engine": f"{db.get('Engine')} {db.get('EngineVersion', '')}".strip(),
                "status": db.get("DBInstanceStatus"),
                "publicly_accessible": db.get("PubliclyAccessible"),
                "storage_encrypted": db.get("StorageEncrypted"),
                "multi_az": db.get("MultiAZ"),
                "endpoint": db.get("Endpoint", {}).get("Address"),
            }
        )

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("aws_rds_health", True, "Inspected RDS instances", elapsed)
    return {"db_instances": dbs}


def cloudwatch_recent_errors(
    log_group: str, filter_pattern: str = "ERROR", limit: int = 25
) -> dict[str, Any]:
    start = time.perf_counter()
    logs = get_aws_client("logs")
    capped_limit = max(1, min(limit, 50))

    try:
        resp = logs.filter_log_events(
            logGroupName=log_group,
            filterPattern=filter_pattern,
            limit=capped_limit,
        )
    except (ClientError, BotoCoreError) as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("aws_cloudwatch_recent_errors", False, str(exc), elapsed)
        return {"error": str(exc)}

    events = []
    total_redacted = 0
    for ev in resp.get("events", []):
        msg, n = redact_text(ev.get("message", ""), redact_pii=settings.redact_pii)
        total_redacted += n
        events.append(
            {
                "timestamp": ev.get("timestamp"),
                "log_stream": ev.get("logStreamName"),
                "message": msg,
            }
        )

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event(
        "aws_cloudwatch_recent_errors",
        True,
        f"Fetched {len(events)} log events",
        elapsed,
        redacted_fields=total_redacted,
    )
    return {
        "log_group": log_group,
        "event_count": len(events),
        "redacted_fields": total_redacted,
        "events": events,
    }


def s3_security_audit() -> dict[str, Any]:
    start = time.perf_counter()
    s3 = get_aws_client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("aws_s3_security_audit", False, str(exc), elapsed)
        return {"error": str(exc)}

    results = []
    for b in buckets:
        name = b["Name"]
        risks: list[str] = []

        # 1. Check default encryption
        encryption_algo = None
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if rules:
                encryption_algo = (
                    rules[0]
                    .get("ApplyServerSideEncryptionByDefault", {})
                    .get("SSEAlgorithm")
                )
        except ClientError:
            risks.append("NO_DEFAULT_ENCRYPTION")

        # 2. Check S3 Block Public Access
        public_access_blocked = False
        try:
            pab = s3.get_public_access_block(Bucket=name).get(
                "PublicAccessBlockConfiguration", {}
            )
            public_access_blocked = all(
                bool(pab.get(flag))
                for flag in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                )
            )
            if not public_access_blocked:
                risks.append("PUBLIC_ACCESS_BLOCK_INCOMPLETE")
        except ClientError:
            risks.append("PUBLIC_ACCESS_BLOCK_MISSING")

        # 3. Check for public bucket policies
        try:
            policy_response = s3.get_bucket_policy(Bucket=name)
            policy = json.loads(policy_response.get("Policy", "{}"))
            if _has_public_bucket_policy(policy):
                risks.append("PUBLIC_BUCKET_POLICY")
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code")
            if error_code not in {"NoSuchBucketPolicy", "NoSuchPolicy"}:
                risks.append("BUCKET_POLICY_CHECK_FAILED")

        # 4. Check Bucket ACL for AllUsers / AuthenticatedUsers
        try:
            grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
            for grant in grants:
                uri = grant.get("Grantee", {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    risks.append(f"PUBLIC_ACL:{grant.get('Permission')}")
        except ClientError:
            pass

        results.append(
            {
                "bucket": name,
                "encryption": encryption_algo or "NONE",
                "public_access_blocked": public_access_blocked,
                "risk_count": len(risks),
                "risks": risks,
            }
        )

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("aws_s3_security_audit", True, "Audited S3 buckets", elapsed)
    return {"bucket_count": len(results), "buckets": results}
