from clouddb_mcp.security.pii_redactor import redact_text, sanitize_rows


def test_redacts_sensitive_columns_and_patterns():
    rows = [
        {
            "id": 1,
            "email": "manish@example-corp.in",
            "phone": "+91-9876543210",
            "api_key": "sk_live_demo_1234567890abcdef",
            "notes": "Key AKIAIOSFODNN7EXAMPLE leaked in postgresql://admin:pw@db:5432/app",
        }
    ]
    cleaned, count = sanitize_rows(rows, redact_pii=True)
    row = cleaned[0]

    assert row["api_key"] == "[REDACTED_COLUMN]"
    assert row["email"] == "[REDACTED_EMAIL]"
    assert row["phone"] == "[REDACTED_PHONE]"
    assert "[REDACTED_AWS_KEY]" in row["notes"]
    assert "[REDACTED_DB_URI]" in row["notes"]
    assert count >= 5


def test_redact_text_jwt():
    text = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    cleaned, count = redact_text(text)
    assert "[REDACTED_JWT]" in cleaned
    assert count == 1
