# Security Policy

## Supported Versions

Only the `main` branch receives security fixes and updates.

## Reporting a Vulnerability

If you discover a security vulnerability or detection bypass in **RastroForge**, please **do not open a public issue**.

Instead, report it privately via:
- **GitHub Private Vulnerability Reporting** (preferred): **Security → Advisories → Report a vulnerability** in this repository.
- **Direct contact:** `gonzalojmc@gmail.com`

You can expect an initial acknowledgment within **72 hours**.

## Threat Model & Safe Usage

- **Offline & zero runtime dependencies:** RastroForge runs locally using only the Python standard library and makes no network requests.
- **Input hygiene:** IP addresses are validated and canonicalized (`ipaddress`) to prevent IPv6 representation bypasses; timestamps require explicit timezone information and are normalized to UTC.
- **Data privacy:** Sample datasets strictly use RFC 5737 documentation IP ranges and fictitious usernames. Users are responsible for sanitizing production logs before sharing reports or opening issues.
