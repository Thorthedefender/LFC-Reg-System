# LFC-Reg-System

LFC-owned attendee registration, capacity, orders, payments, badge and admission authority for Louisiana Furry Convention, LLC. Staff controls event policies through authorized provider APIs; Website presents one public/attendee and staff site. No separate website, cross-service database access or real processor/rail activation.

**Development 0.1.0-dev.2 — Registration 002: scoped event references, attendee profile, consent and retention-review data.** Foundation dev.18 exact commit `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8`. Runnable read-only health/readiness, validated configuration, Foundation lifecycle/contract integration and deterministic independent Python zipapp. Actual Reg-owned event reference, attendee profile, versioned consent history and retention-review data; exact Staff provider contract consumed over verified local HTTPS. Real attendee identity/data, protected operations, payment, external listener, production deployment and official release not implemented.

- [Build scope](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [002 evidence](docs/transactions/002-EVENT_REFERENCES_ATTENDEE_DATA.md)
- [Staff reference pin](src/reg_system/integration/staff-provider-pin.json)
- [Pinned Foundation candidate](src/reg_system/foundation-pin.json)
- [Health contract](src/reg_system/health-contract.json)

## Local commands

Use Python 3.12 compatible runtime. Prepare the exact Foundation test candidate from the pinned clean checkout using its documented `scripts/release.py candidate` and ephemeral test key; keep artifacts outside this repo. Independent reviewed pin/digests checked before importing verified upstream Python bytes. Never download or implicitly upgrade.

```sh
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --port 8081 serve
python tests/smoke.py /path/to/candidate
python scripts/build.py
python dist/lfc-reg-system-0.1.0-dev.2.pyz --foundation-candidate /path/to/candidate doctor
```

Literal local loopback only, no credentials; `/healthz`, `/readyz`; unknown routes/unsafe methods denied. Separate independent diagnostic service, no Staff or Website runtime required for scaffold, no production listener. Python standard-library transitional local runtime, LFC-owned framework; no external app framework. Tests actual source and packaged HTTP, degraded readiness, invalid config/upstream tamper, byte-identical builds. No GitHub Actions.

For an isolated test DB use `PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --store-root /path/to/private/scratch migrate`. With the same store root, doctor/serve require exact current schema; without root, scaffold readiness only. Existing store is not auto-migrated. Run `python tests/domain.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz`; build Staff exact pinned commit `a67b1aa43586c22d138cea2d5f8d57d6a49309b7` with its documented build script. Verify Staff package hash and contract before test execution; actual Staff and Reg own separate stores and communicate through verified HTTPS event reference client. Synthetic attendee data, consent history and retention-review only; no auto-deletion or owner-approved policy yet. OpenSSL needed for ephemeral TLS and pinned cryptography venv for backup test; no real credentials. Next 003 attendee identity/session, then 004 catalog and Staff 005 actual policy integration. Final product acceptance remains with Thor.
