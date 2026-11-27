
"""Detect failed logins from one IP targeting many accounts."""

from collections import defaultdict, deque
from datetime import timedelta
from hashlib import sha256

from .models import Alert, AuthEvent


def detect_password_spraying(
    events: list[AuthEvent], *, min_users: int = 5, window_seconds: int = 300
) -> list[Alert]:
    if min_users < 2 or window_seconds < 1:
        raise ValueError("Invalid detection configuration")

    unique_events = {}
    for event in events:
        previous = unique_events.get(event.event_id)
        if previous is not None and previous != event:
            raise ValueError(f"Conflicting event ID: {event.event_id}")
        unique_events[event.event_id] = event

    failures = sorted(
        (
            event for event in unique_events.values()
            if event.action == "login_failed"
        ),
        key=lambda event: (event.timestamp, event.event_id),
    )

    queues = defaultdict(deque)
    active_ips = set()
    alerts = []
    window = timedelta(seconds=window_seconds)

    for event in failures:
        recent = queues[event.source_ip]

        while recent and event.timestamp - recent[0].timestamp > window:
            recent.popleft()

        if len({item.username for item in recent}) < min_users:
            active_ips.discard(event.source_ip)

        recent.append(event)

        if len({item.username for item in recent}) < min_users:
            continue

        if event.source_ip in active_ips:
            continue

        evidence = []
        seen_users = set()

        for item in reversed(recent):
            if item.username not in seen_users:
                evidence.append(item)
                seen_users.add(item.username)
            if len(evidence) == min_users:
                break

        evidence.reverse()

        alerts.append(
            Alert(
                alert_id=sha256(
                    f"AUTH-002|{event.source_ip}|{event.event_id}".encode()
                ).hexdigest()[:16],
                rule_id="AUTH-002",
                title="Failed logins across multiple accounts",
                severity="medium",
                username="multiple-users",
                source_ip=event.source_ip,
                first_seen=evidence[0].timestamp,
                last_seen=event.timestamp,
                event_ids=tuple(item.event_id for item in evidence),
                mitre_attack_technique="T1110.003",
            )
        )
        active_ips.add(event.source_ip)

    return alerts
