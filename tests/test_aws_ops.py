from clouddb_mcp.tools.aws_ops import _has_public_bucket_policy


def test_detects_public_bucket_policy():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
        }
    }

    assert _has_public_bucket_policy(policy)


def test_ignores_bucket_policy_with_specific_principal():
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                "Action": "s3:GetObject",
            }
        ]
    }

    assert not _has_public_bucket_policy(policy)
