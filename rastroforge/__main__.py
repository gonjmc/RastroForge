"""CLI entry point: python -m rastroforge --input data/demo_events.csv"""

import argparse
import json
from pathlib import Path

from .detector import detect_failed_logins
from .spray_detector import detect_password_spraying
from .reader import read_csv_events


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze sample authentication logs for suspicious failure bursts."
    )
    parser.add_argument("--input", type=Path, required=True, help="CSV log file")
    parser.add_argument(
        "--threshold", type=int, default=5, help="Failed login count per user+IP (default: 5)"
    )
    parser.add_argument(
        "--spray-min-users",
        type=int,
        default=5,
        help="Minimum distinct usernames per IP for password spraying (default: 5)",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=300,
        help="Detection window in seconds (default: 300)",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, help="Optional path to save JSON report")
    args = parser.parse_args()

    try:
        if args.threshold < 2:
            raise ValueError("--threshold must be at least 2")
        if args.spray_min_users < 2:
            raise ValueError("--spray-min-users must be at least 2")
        if args.window_seconds < 1:
            raise ValueError("--window-seconds must be a positive integer")

        events = read_csv_events(args.input)

        alerts = detect_failed_logins(
            events, threshold=args.threshold, window_seconds=args.window_seconds
        )

        spray_alerts = detect_password_spraying(
            events, min_users=args.spray_min_users, window_seconds=args.window_seconds
        )

        alerts.extend(spray_alerts)

        report = {
            "project": "RastroForge",
            "total_events": len(events),
            "failed_logins": sum(event.action == "login_failed" for event in events),
            "alerts_count": len(alerts),
            "alerts": [alert.to_dict() for alert in alerts],
        }

        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )

    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(str(exc))

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(
            f"RastroForge v0.1 | analyzed {len(events)} events | {len(alerts)} alerts"
        )
        for alert in alerts:
            print(
                f"[{alert.severity.upper()}] {alert.title}: "
                f"user={alert.username}, ip={alert.source_ip}, "
                f"failures={len(alert.event_ids)}, MITRE={alert.mitre_attack_technique}"
            )
        if not alerts:
            print("No suspicious failed-login bursts detected.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
