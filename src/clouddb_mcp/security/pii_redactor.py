import re
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

SENSITIVE_COLUMNS = {
    "password",
    "password_hash",
    "secret",
    "api_key",
    "access_token",
    "refresh_token",
    "token",
    "ssn",
    "aadhaar",
    "pan_number",
    "credit_card",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "sk_token",
        re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_]{8,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "pg_dsn",
        re.compile(r"postgres(?:ql)?://[^\s'\"]+"),
        "[REDACTED_DB_URI]",
    ),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3,5}\)?[-.\s]?)?\d{3,5}[-.\s]?\d{4,5}\b"),
        "[REDACTED_PHONE]",
    ),
]


def _to_json_safe(val: Any) -> Any:
    if isinstance(val, Decimal):
        return float(val)
    if isinstance(val, (datetime, date, UUID)):
        return str(val)
    return val


def redact_text(text: str, redact_pii: bool = True) -> tuple[str, int]:
    count = 0
    result = text

    for _, pattern, replacement in SECRET_PATTERNS:
        result, n = pattern.subn(replacement, result)
        count += n

    if redact_pii:
        for _, pattern, replacement in PII_PATTERNS:
            result, n = pattern.subn(replacement, result)
            count += n

    return result, count


def sanitize_rows(
    rows: list[dict[str, Any]], redact_pii: bool = True
) -> tuple[list[dict[str, Any]], int]:
    total_redacted = 0
    cleaned_rows: list[dict[str, Any]] = []

    for row in rows:
        cleaned_row: dict[str, Any] = {}
        for col, raw_val in row.items():
            val = _to_json_safe(raw_val)
            if col.lower() in SENSITIVE_COLUMNS and val is not None:
                cleaned_row[col] = "[REDACTED_COLUMN]"
                total_redacted += 1
            elif isinstance(val, str):
                redacted_str, n = redact_text(val, redact_pii=redact_pii)
                cleaned_row[col] = redacted_str
                total_redacted += n
            else:
                cleaned_row[col] = val
        cleaned_rows.append(cleaned_row)

    return cleaned_rows, total_redacted
