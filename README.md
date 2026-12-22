# LFC-Reg-System

LFC-owned attendee registration, capacity, orders, payments, badge and admission authority for Louisiana Furry Convention, LLC. Staff controls event policies through authorized provider APIs; Website presents one public/attendee and staff site. No separate website, cross-service database access or real processor/rail activation.

**Development 0.1.0-dev.1 — Registration 001: independent local scaffold.** Foundation dev.18 exact commit `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8`. Runnable read-only health/readiness, validated configuration, Foundation lifecycle/contract integration and deterministic independent Python zipapp. Payment, real attendee identity/data, protected operations, external listener, production deployment and official release not implemented.

- [Build scope](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [Pinned Foundation candidate](src/reg_system/foundation-pin.json)
- [Health contract](src/reg_system/health-contract.json)

## Local commands

Use Python 3.12 compatible runtime. Prepare the exact Foundation test candidate from the pinned clean checkout using its documented `scripts/release.py candidate` and ephemeral test key; keep artifacts outside this repo. Independent reviewed pin/digests checked before importing verified upstream Python bytes. Never download or implicitly upgrade.

```sh
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --port 8081 serve
python tests/smoke.py /path/to/candidate
python scripts/build.py
python dist/lfc-reg-system-0.1.0-dev.1.pyz --foundation-candidate /path/to/candidate doctor
```

Literal local loopback only, no credentials; `/healthz`, `/readyz`; unknown routes/unsafe methods denied. Separate independent diagnostic service, no Staff or Website runtime required for scaffold, no production listener. Python standard-library transitional local runtime, LFC-owned framework; no external app framework. Tests actual source and packaged HTTP, degraded readiness, invalid config/upstream tamper, byte-identical builds. No GitHub Actions.

Next 002 owning database, event references from Staff, attendee profiles/consent/retention; then 003 identity and 004 catalog before actual Staff 005 policy integration. Final product acceptance remains with Thor.
