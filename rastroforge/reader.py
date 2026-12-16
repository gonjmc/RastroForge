"""CSV ingestion and basic normalization for demo authentication logs."""

import csv
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from .models import AuthEvent

REQUIRED_FIELDS = {"event_id", "timestamp", "username", "source_ip", "action"}
VALID_ACTIONS = {"login_failed", "login_success"}


def parse_event(row: dict[str, str], line_number: int) -> AuthEvent:
    """Validate one demo log row and normalize timestamps to UTC."""
    try:
        event_id = row["event_id"].strip()
        username = row["username"].strip()
        source_ip = row["source_ip"].strip()
        action = row["action"].strip()
        raw_time = row["timestamp"].strip()

        if not event_id or not username or not source_ip or not raw_time:
            raise ValueError("required values cannot be blank")
        if action not in VALID_ACTIONS:
            raise ValueError(f"unsupported action: {action!r}")

        canonical_ip = str(ipaddress.ip_address(source_ip))
        timestamp = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("timestamps must include a timezone (for example Z)")

        return AuthEvent(
            event_id=event_id,
            timestamp=timestamp.astimezone(timezone.utc),
            username=username,
            source_ip=canonical_ip,
            action=action,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid CSV row {line_number}: {exc}") from exc


def read_csv_events(path: str | Path) -> list[AuthEvent]:
    """Read normalized authentication events from a CSV file."""
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("The CSV file is empty or has no header")
        missing = REQUIRED_FIELDS - set(reader.fieldnames)
        if missing:
            raise ValueError(f"CSV missing required columns: {', '.join(sorted(missing))}")
        return [parse_event(row, line_number) for line_number, row in enumerate(reader, 2)]
