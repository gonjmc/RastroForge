"""Simple rule-based detection over normalized authentication events."""

from collections import defaultdict, deque
from datetime import timedelta
from hashlib import sha256

from .models import Alert, AuthEvent

RULE_ID = "AUTH-001"


def detect_failed_logins(
    events: list[AuthEvent], *, threshold: int = 5, window_seconds: int = 300
) -> list[Alert]:
    """Alert when a user+IP pair has >= threshold failures in a sliding window.

    - A duplicate event_id with identical content is counted once.
    - Conflicting events sharing an event_id cause an error.
    - A continuous failure burst generates one alert, not one per new event.
    - A new burst after a sufficiently long quiet interval can generate another alert.
    - Successful logins are retained in input but do not count as failures.
    """
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_seconds < 1:
        raise ValueError("window_seconds must be a positive integer")

    seen: dict[str, AuthEvent] = {}
    for event in events:
        previous = seen.get(event.event_id)
        if previous is not None and previous != event:
            raise ValueError(f"Conflicting events with event_id {event.event_id!r}")
        seen[event.event_id] = event

    failures = sorted(
        (event for event in seen.values() if event.action == "login_failed"),
        key=lambda event: (event.timestamp, event.event_id),
    )
    queues: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
    active: dict[tuple[str, str], bool] = defaultdict(bool)
    window = timedelta(seconds=window_seconds)
    alerts: list[Alert] = []

    for event in failures:
        key = (event.username, event.source_ip)
        recent = queues[key]
        while recent and event.timestamp - recent[0].timestamp > window:
            recent.popleft()
        if len(recent) < threshold:
            active[key] = False
        recent.append(event)

        if len(recent) >= threshold and not active[key]:
            evidence = tuple(item.event_id for item in list(recent)[-threshold:])
            alert_id = sha256(
                f"{RULE_ID}|{event.username}|{event.source_ip}|{event.event_id}".encode()
            ).hexdigest()[:16]
            alerts.append(
                Alert(
                    alert_id=alert_id,
                    rule_id=RULE_ID,
                    title="Multiple failed login attempts",
                    severity="medium",
                    username=event.username,
                    source_ip=event.source_ip,
                    first_seen=recent[0].timestamp,
                    last_seen=event.timestamp,
                    event_ids=evidence,
                    mitre_attack_technique="T1110",
                )
            )
            active[key] = True

    return alerts
