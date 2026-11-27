"""Data models for normalized security events and detection alerts."""

from dataclasses import asdict, dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class AuthEvent:
    event_id: str
    timestamp: datetime
    username: str
    source_ip: str
    action: str


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    rule_id: str
    title: str
    severity: str
    username: str
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    event_ids: tuple[str, ...]
    mitre_attack_technique: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["first_seen"] = self.first_seen.isoformat().replace("+00:00", "Z")
        data["last_seen"] = self.last_seen.isoformat().replace("+00:00", "Z")
        data["event_ids"] = list(self.event_ids)
        data["failure_count"] = len(self.event_ids)
        return data
