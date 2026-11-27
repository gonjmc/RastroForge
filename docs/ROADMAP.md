# Roadmap

## Milestone 1 — CLI detection engine (v0.1)
- [x] Define a stable CSV event schema
- [x] Parse and validate input
- [x] Detect failed-login bursts (AUTH-001)
- [x] Export JSON alerts
- [x] Unit tests and CI

## Milestone 2 — Backend
- [ ] FastAPI API with `/health`, `/events`, `/alerts`
- [ ] PostgreSQL + database migrations
- [ ] Input validation for event ingestion
- [ ] Integration tests

## Milestone 3 — Frontend
- [ ] React + TypeScript dashboard
- [ ] Alert list, severity filters and evidence detail
- [ ] Accessibility and responsive layout

## Milestone 4 — Delivery & security
- [ ] Docker Compose
- [ ] Secure authentication if user accounts are introduced
- [ ] GitHub Actions checks, dependency updates
- [ ] Technical architecture diagrams and demo video
