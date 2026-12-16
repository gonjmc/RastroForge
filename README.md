# RastroForge

[![Python tests](https://github.com/gonjmc/RastroForge/actions/workflows/tests.yml/badge.svg)](https://github.com/gonjmc/RastroForge/actions/workflows/tests.yml)

**RastroForge** is an educational security event analysis CLI built in Python (standard library only, zero runtime dependencies) as a software development + cybersecurity / Blue Team portfolio project.

> Status: **v0.1 — CLI detection engine**. This is not a production SIEM and does not prove that an attack took place.

## Detection rules & MITRE ATT&CK mapping

| Rule ID | Detection | MITRE ATT&CK | Default threshold |
| :--- | :--- | :---: | :--- |
| `AUTH-001` | Multiple failed logins for the same `username` + `source_ip` in a sliding window | `T1110` (Brute Force) | `>= 5` failures / 300s |
| `AUTH-002` | Failed logins from a single `source_ip` targeting multiple distinct accounts | `T1110.003` (Password Spraying) | `>= 5` distinct users / 300s |

*MITRE ATT&CK mappings represent possible indicators for analyst triage, not confirmed incidents.*

## What it does today

- Reads authentication events from a **CSV** file and validates schema, required fields, ISO 8601 timestamps with timezones (normalized to UTC), and IP addresses.
- **Canonicalizes IP addresses** (including IPv6 compressed forms) to prevent threshold evasion via equivalent representations.
- Deduplicates repeated `event_id` values, raises errors on conflicting IDs, sorts out-of-order events, and emits one alert per continuous burst.
- Outputs human-readable summaries or structured **JSON** reports preserving the exact `event_ids` behind every alert.
- Runs automated unit/integration tests across Python **3.10–3.13** and **Bandit SAST** in GitHub Actions.

## Quick start

Requires **Python 3.10+**. Zero external runtime dependencies.

From the repository root:

```bash
python -m rastroforge --input data/security_test.csv
```

Expected output:

```text
RastroForge v0.1 | analyzed 10 events | 2 alerts
[MEDIUM] Multiple failed login attempts: user=ana, ip=192.0.2.10, failures=5, MITRE=T1110
[MEDIUM] Failed logins across multiple accounts: user=multiple-users, ip=198.51.100.20, failures=5, MITRE=T1110.003
```

Generate a structured JSON report:

```bash
python -m rastroforge --input data/security_test.csv --format json --output reports/demo.json
```

Sample JSON alert (`AUTH-002` — Password Spraying):

```json
{
  "rule_id": "AUTH-002",
  "title": "Failed logins across multiple accounts",
  "severity": "medium",
  "username": "multiple-users",
  "source_ip": "198.51.100.20",
  "first_seen": "2026-11-27T15:32:00Z",
  "last_seen": "2026-11-27T15:32:20Z",
  "event_ids": ["TEST-006", "TEST-007", "TEST-008", "TEST-009", "TEST-010"],
  "mitre_attack_technique": "T1110.003",
  "failure_count": 5
}
```

Adjust detection parameters from the CLI:

```bash
python -m rastroforge --input data/security_test.csv --threshold 4 --spray-min-users 4 --window-seconds 180
```

### Run tests

```bash
python -m unittest discover -s tests -v
```

Windows PowerShell: use `py` in place of `python` if necessary.

## Input format

CSV columns: `event_id,timestamp,username,source_ip,action`

- Allowed actions: `login_failed`, `login_success`.
- Timestamps must be ISO 8601 with an explicit timezone (e.g. `Z` or `+01:00`).
- `username` correlation is **case-sensitive by design** to preserve exact log fidelity and deterministic `alert_id` hashes.
- Sample files use reserved documentation IP ranges (RFC 5737) and fictitious users. Do not upload real logs containing personal information or credentials to a public repository.

## Design decisions

- **Zero external runtime dependencies:** keeps the attack surface minimal and every line fully auditable.
- **Canonicalized IPs & preserved `event_ids`:** prevents IPv6 representation bypasses and lets an analyst inspect the exact evidence behind every alert.
- **One alert per burst:** avoids alert fatigue from overlapping sliding windows during a single continuous failure sequence.

## Planned architecture

```text
React UI -> FastAPI -> Detection engine -> PostgreSQL
                   ^
              CSV/JSON ingestion
```

Upcoming milestones: FastAPI endpoints, PostgreSQL, React dashboard, Docker Compose, more event sources and detection rules. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Security & scope

Use this project only with simulated events or logs you own or are authorized to analyze. It is not a real-time monitoring agent or an attack tool. See [SECURITY.md](SECURITY.md) for responsible disclosure and threat model details.

## License

MIT. See [LICENSE](LICENSE).
