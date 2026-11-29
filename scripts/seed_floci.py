import json
import time

from dotenv import load_dotenv

load_dotenv()

from clouddb_mcp.tools.aws_ops import get_aws_client  # noqa: E402


def seed_floci() -> None:
    ec2 = get_aws_client("ec2")
    logs = get_aws_client("logs")
    s3 = get_aws_client("s3")

    # 1. Create an insecure Security Group (open 5432 & 22 to 0.0.0.0/0)
    sg_name = "prod-db-exposed-sg"
    existing_sgs = [
        sg["GroupName"] for sg in ec2.describe_security_groups().get("SecurityGroups", [])
    ]
    if sg_name not in existing_sgs:
        sg = ec2.create_security_group(
            GroupName=sg_name,
            Description="Simulated misconfigured SG exposing Postgres and SSH",
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
        )
        ec2.run_instances(
            ImageId="ami-0c55b159cbfafe1f0",
            MinCount=1,
            MaxCount=1,
            InstanceType="t3.medium",
            SecurityGroupIds=[sg_id],
        )
        print(f"Created insecure SG {sg_id} + EC2 instance.")
    else:
        print(f"Security Group '{sg_name}' already exists.")

    # 2. Seed CloudWatch Log Group with errors + accidental leaked secrets/PII
    log_group = "/aws/eks/prod-api/app"
    existing_groups = [
        g["logGroupName"] for g in logs.describe_log_groups().get("logGroups", [])
    ]
    if log_group not in existing_groups:
        logs.create_log_group(logGroupName=log_group)
        stream = "pod-orders-api-7f9b"
        logs.create_log_stream(logGroupName=log_group, logStreamName=stream)
        now_ms = int(time.time() * 1000)
        logs.put_log_events(
            logGroupName=log_group,
            logStreamName=stream,
            logEvents=[
                {
                    "timestamp": now_ms - 60000,
                    "message": "ERROR DBConnectionTimeout on orders table for customer arjun@example-corp.in",
                },
                {
                    "timestamp": now_ms - 30000,
                    "message": "ERROR Auth fallback failed using key AKIAIOSFODNN7EXAMPLE on postgresql://admin:secret@10.0.1.5:5432/prod",
                },
                {
                    "timestamp": now_ms - 10000,
                    "message": "INFO Healthcheck passed",
                },
            ],
        )
        print(f"Seeded CloudWatch logs in {log_group}.")
    else:
        print(f"Log Group '{log_group}' already exists.")

    # 3. Create a public-read S3 bucket policy without Public Access Block
    bucket = "prod-ops-public-backups"
    existing_buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    if bucket not in existing_buckets:
        s3.create_bucket(Bucket=bucket)

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicReadObjects",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{bucket}/*",
                    }
                ],
            }
        ),
    )
    print(f"Created public-read bucket policy for '{bucket}' with public access enabled.")


if __name__ == "__main__":
    seed_floci()
