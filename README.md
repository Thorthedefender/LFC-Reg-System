# LFC-Reg-System

LFC-owned attendee registration, capacity, orders, payments, badge and admission authority for Louisiana Furry Convention, LLC. Staff controls event policies through authorized provider APIs; Website presents one public/attendee and staff site. No separate website, cross-service database access or real processor/rail activation.

**Development 0.1.0-dev.8 — Registration 007: attendee portal domain API and privacy review.** Foundation dev.18 exact commit `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8`. Runnable read-only health/readiness, validated configuration, Foundation lifecycle/contract integration and deterministic independent Python zipapp. Actual Reg-owned event reference, attendee profile, versioned consent history and retention-review data; exact Staff provider contract consumed over verified local HTTPS. Actual test-profile verified attendee issuer binding, client-bound local session, self-read and recovery revocation; external issuer/code exchange, protected production HTTP, real data, payments, deployment and official release remain open.

- [Build scope](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [002 evidence](docs/transactions/002-EVENT_REFERENCES_ATTENDEE_DATA.md)
- [003 evidence](docs/transactions/003-ATTENDEE_IDENTITY_SESSION.md)
- [004 evidence](docs/transactions/004-CATALOG_CAPACITY_PRICING.md)
- [004.01 policy API evidence](docs/transactions/004.01-CATALOG_POLICY_API.md)
- [005 cart/order evidence](docs/transactions/005-CART_ORDER_LIFECYCLE.md)
- [006 synthetic payments evidence](docs/transactions/006-SYNTHETIC_PAYMENT_LEDGER.md)
- [007 portal evidence](docs/transactions/007-ATTENDEE_PORTAL_DOMAIN_API.md)
- [Portal API contract](src/reg_system/portal/portal-v1.json)
- [Catalog policy contract](src/reg_system/catalog/policy-v1.json)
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
python dist/lfc-reg-system-0.1.0-dev.8.pyz --foundation-candidate /path/to/candidate doctor
```

Literal local loopback only, no credentials; `/healthz`, `/readyz`; unknown routes/unsafe methods denied. Separate independent diagnostic service, no Staff or Website runtime required for scaffold, no production listener. Python standard-library transitional local runtime, LFC-owned framework; no external app framework. Tests actual source and packaged HTTP, degraded readiness, invalid config/upstream tamper, byte-identical builds. No GitHub Actions.

For an isolated test DB use `PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --store-root /path/to/private/scratch migrate`. With the same store root, doctor/serve require exact current schema; without root, scaffold readiness only. Existing store is not auto-migrated. Run `python tests/domain.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz`; build Staff exact pinned commit `a67b1aa43586c22d138cea2d5f8d57d6a49309b7` with its documented build script. Verify Staff package hash and contract before test execution; actual Staff and Reg own separate stores and communicate through verified HTTPS event reference client. Synthetic attendee data, consent history and retention-review only; no auto-deletion or owner-approved policy yet. OpenSSL needed for ephemeral TLS and pinned cryptography venv for backup test; no real credentials. Run `python tests/identity.py /path/to/candidate` for explicit trusted issuer account verification, PKCE flow handoff, bounded hashed client sessions, fresh access proof, self-read/event isolation, recovery challenge and prior local session revocation, wrong issuer/CA denial. Verification/recovery claims are synthetic trusted-issuer integration contract, not client-supplied flags; actual issuer verification/code exchange and recovery delivery remain separate. Website-attendee and reference-test only; Android audience pending. Run `python tests/catalog.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz` for real Staff reference refresh, scoped Reg catalog administration, tier and discount windows, eligibility, exact price snapshots, expired holds and simultaneous reservations that cannot oversell. Explicit test staff configuration, no real funds or order/payment movement yet. Run `python tests/policy.py /path/to/candidate` for verified local TLS scoped Reg policy mutation, exact idempotent PUT, immutable conflict and owning audit. Staff 005 actual consumer is verified in its repository. Run `python tests/orders.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz` for verified scoped carts, reservation expiry/removal, exact immutable fee/tax test snapshots, idempotent checkout, pending cancellation, free confirmation and confirmed capacity retention. Synthetic fee/tax config is not legal/tax policy; no live funds. Run `python tests/payments.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz` for **test-only** durable synthetic rail, authenticated Ed25519 settlement, authoritative balanced Reg ledger, unknown/lost response and safe retry, duplicate/out-of-order denial, two-party partial/full synthetic refund and reconciliation. Requires exact Foundation crypto dependency environment; no real charges, bank/acquirer connections, card fields, financial commitments or production payment approval. Pending unknown intent retains capacity and cannot be cancelled/charged late without recognized evidence. Run `python tests/portal.py /path/to/foundation-candidate /path/to/pinned-staff-dev.5.pyz` for actual local verified TLS attendee portal order/receipt and profile views, pending vs confirmed synthetic payments, self-scoped registration name/consent changes, privacy review request replay and cross-attendee/event denial. Secret session only in protected POST body, no URLs/logs; no real email or privacy data export/deletion. Website UI and secure real issuer remain product gates. Next 008 badge issuance/reissue/check-in. No production policy deployment. Final product acceptance remains with Thor.
