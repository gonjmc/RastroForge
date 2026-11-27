# RastroForge

**RastroForge** is an educational security event analysis project built as a software development + cybersecurity portfolio piece.

> Status: **v0.1 — CLI detection engine**. This is not a production SIEM and does not prove that an attack took place.

## What it does today

- Reads sample authentication events from a **CSV** file.
- Validates input fields, timestamps with timezones, and IP addresses.
- Detects **5 or more failed logins** for the same username and source IP within a **5-minute sliding window**.
- Deduplicates repeated event IDs, sorts out-of-order events, and groups alerts by burst.
- Emits human-readable output or structured **JSON**, including the exact event IDs supporting each alert.
- Associates this rule with **MITRE ATT&CK T1110** (Brute Force), as a *possible* mapping, not a confirmed attack.
- Includes automated tests and a GitHub Actions workflow.

## Quick start

Requires **Python 3.10+**. No external Python dependencies for v0.1.

From the repository root:

```bash
python -m rastroforge --input data/demo_events.csv
```

Expected output:

```text
RastroForge v0.1 | analyzed 10 events | 1 alerts
[MEDIUM] Multiple failed login attempts: user=ana, ip=192.0.2.10, failures=5, MITRE=T1110
```

Get a JSON report in a file:

```bash
python -m rastroforge --input data/demo_events.csv --format json --output reports/demo.json
```

Adjust detection rules from the command line:

```bash
python -m rastroforge --input data/demo_events.csv --threshold 4 --window-seconds 180
```

### Run tests

```bash
python -m unittest discover -s tests -v
```

Windows PowerShell: use `py` in place of `python` if necessary.

## Input format

CSV columns: `event_id,timestamp,username,source_ip,action`

Allowed actions: `login_failed`, `login_success`. Timestamps must be ISO 8601 with a timezone (e.g. `Z` or `+01:00`).

Sample files use reserved documentation IP ranges (RFC 5737) and fictitious users. Do not upload real logs containing personal information or credentials to a public repository.

## Design decisions

- **Why start with Python and the standard library?** Keep the first milestone small and fully understandable.
- **Why group by user and IP?** It provides a simple, explainable detection rule. It will not catch all forms of brute force and may flag legitimate failures.
- **Why preserve event IDs?** A reviewer can inspect the evidence behind every alert.
- **Why only one alert per burst?** Prevent repeated overlapping alerts from one continuous series of failures.

## Planned architecture

```text
React UI -> FastAPI -> Detection engine -> PostgreSQL
                   ^
              CSV/JSON ingestion
```

Upcoming milestones: FastAPI endpoints, PostgreSQL, React dashboard, Docker Compose, more event sources and detection rules. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Important scope

Use this project only with simulated events or logs you own or are authorized to analyze. It is not a real-time monitoring agent or an attack tool.

## License

MIT. See [LICENSE](LICENSE).
