import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any

from clouddb_mcp.config import settings

_lock = Lock()


def log_audit_event(
    tool: str,
    allowed: bool,
    reason: str,
    latency_ms: float = 0.0,
    redacted_fields: int = 0,
    details: dict[str, Any] | None = None,
) -> None:
    log_path = Path(settings.audit_log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "allowed": allowed,
        "reason": reason,
        "latency_ms": round(latency_ms, 2),
        "redacted_fields": redacted_fields,
        "details": details or {},
    }

    with _lock:
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def read_recent_audit_events(limit: int = 20) -> list[dict[str, Any]]:
    log_path = Path(settings.audit_log_path)
    if not log_path.exists():
        return []

    safe_limit = max(1, min(int(limit), 100))
    lines = [
        line
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    recent = lines[-safe_limit:]
    return [json.loads(line) for line in reversed(recent)]
