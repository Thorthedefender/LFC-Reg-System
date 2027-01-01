# LFC-Reg-System

LFC-owned attendee registration, capacity, orders, payments, badge and admission authority for Louisiana Furry Convention, LLC. Staff controls event policies through authorized provider APIs; Website presents one public/attendee and staff site. No separate website, cross-service database access or real processor/rail activation.

**Round 3 selected local TEST evidence (2026-12-24):** [Exact signed recovered-v3 continuation](https://github.com/Thorthedefender/LFC-Foundation/blob/388403d2f3572c45aeaaf9cc33d51c891e7a02ab/docs/transactions/021.56-OWNER-SUCCESSOR-SAME-GENERATION.md) and [actual read-only Master report history](https://github.com/Thorthedefender/LFC-Foundation/blob/5e3d47df169891613dc0611aae570b4974534d75/docs/transactions/021.57-SELECTED-OWNER37-ACTUAL-REPORT-HISTORY.md) passed: schema14 selected local migration and separate native/browser attendee recovery; old sessions revoked, existing order/receipt/badge and realm boundaries preserved. Original independent artifact source remains `9faeff7fd8e13e17b60ad57b1bbc36d3635d2f5e`, SHA-256 `6f5046944b8f0b03282319618c74092c641c57fd52c471688fd85f05eb46d862`, version `0.1.0-dev.33`; this evidence-only README update does not rebuild or relabel it. No actual Pi/Windows/phone installation, production, live accounts, real CI publication or payment authorization; the prior physical preparation remains immutable.

**Development 0.1.0-dev.36 (Round 4 successor review, unsigned)** — Exact prospective Foundation dev.67 and Staff dev.40 local-artifact pins; no signed promotion or coordinated release.

**Development 0.1.0-dev.35 (Round 4 working branch, unsigned)** — [Reviewed Staff39 reference candidate](docs/transactions/013.12-ROUND4-STAFF39-REFERENCE-CANDIDATE.md). Scoped provider metadata and successor candidate identity only; no coordinated signed release.

**Development 0.1.0-dev.34 (Round 4 working branch, unsigned)** — [Distinct local package identity](docs/transactions/013.09-ROUND4-UNSIGNED-PACKAGE-IDENTITY.md). Reproducible unsigned Registration package with reviewed catalog/history changes; not a coordinated release or dependency repin.

**Development 0.1.0-dev.33 — [Exact Staff38 provider pin](docs/transactions/013.05-STAFF38_REFERENCE_PIN.md).** Same exact event-reference contract and Reg schema14, optional recovery and existing permissions unchanged. Selected local TEST migration and consumer integration subsequently verified; physical acceptance separate.

**Development 0.1.0-dev.32 — [Private attendee recovery](docs/transactions/013.04-LOCAL_ATTENDEE_RECOVERY.md).** Additive schema14 and separate optional private recovery. No implicit activation.

**Development 0.1.0-dev.31 — [Exact Staff37 provider pin](docs/transactions/013.03-STAFF37_REFERENCE_PIN.md).** Same event-reference contract, Foundation65, Registration schema13 and attendee/provider permissions. The delivered Round 3 signed TEST preparation kit remains Reg30/Staff36; new coordinated cohort requires explicit independent review.

**Development 0.1.0-dev.30 — [Exact Staff36 provider pin](docs/transactions/013.02-STAFF36_COMMON_RUNTIME.md).** Foundation65 and Registration schema13/account routes unchanged; actual packaged Staff36 integration and local credential regression verified. Existing signed host remains unchanged.

**Development 0.1.0-dev.29 — Registration 013.01: LFC-owned synthetic attendee credentials, Foundation65 and Staff33 unchanged.** The [current coordinated development handoff](https://github.com/Thorthedefender/LFC-Foundation/blob/main/docs/ECOSYSTEM_HANDOFF.md) records the current exact connected cohort; older fixture tests retain their own pins. Foundation dev.65 exact commit `d57bba659e6f349414e3659c346775a4575e848f`. Runnable read-only health/readiness, validated configuration, Foundation lifecycle/contract integration and deterministic independent Python zipapp. Actual Reg-owned event reference, attendee profile, versioned consent history and retention-review data; exact Staff provider contract consumed over verified local HTTPS. Actual test-profile verified attendee issuer binding, client-bound local session, self-read and recovery revocation; external issuer/code exchange, protected production HTTP, real data, payments, deployment and official release remain open.

- [Build scope](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [002 evidence](docs/transactions/002-EVENT_REFERENCES_ATTENDEE_DATA.md)
- [003 evidence](docs/transactions/003-ATTENDEE_IDENTITY_SESSION.md)
- [004 evidence](docs/transactions/004-CATALOG_CAPACITY_PRICING.md)
- [004.01 policy API evidence](docs/transactions/004.01-CATALOG_POLICY_API.md)
- [005 cart/order evidence](docs/transactions/005-CART_ORDER_LIFECYCLE.md)
- [006 synthetic payments evidence](docs/transactions/006-SYNTHETIC_PAYMENT_LEDGER.md)
- [007 portal evidence](docs/transactions/007-ATTENDEE_PORTAL_DOMAIN_API.md)
- [008 badge evidence](docs/transactions/008-BADGE_CREDENTIALS_ADMISSION.md)
- [009 staff API evidence](docs/transactions/009-STAFF_API.md)
- [010 offline admission evidence](docs/transactions/010-OFFLINE_ADMISSION.md)
- [011.01 Registration HTTPS provider](docs/transactions/011.01-REGISTRATION_WEB_API.md)
- [012.01 financial verification evidence](docs/transactions/012.01-SCOPED_RECONCILIATION.md)
- [012.02 offline HTTPS adapter](docs/transactions/012.02-OFFLINE_TRANSPORT.md)
- [011.02 returning account evidence](docs/transactions/011.02-RETURNING_ACCOUNT.md)
- [012.03 privacy and retention review](docs/transactions/012.03-PRIVACY_RETENTION.md)
- [012.05 Android attendee provider](docs/transactions/012.05-ANDROID_ATTENDEE_PROVIDER.md)
- [Android registration API contract](src/reg_system/webapi/android-registration-v1.json)
- [Staff desk API contract](src/reg_system/desk/desk-v1.json)
- [Portal API contract](src/reg_system/portal/portal-v1.json)
- [Catalog policy contract](src/reg_system/catalog/policy-v1.json)
- [Staff reference pin](src/reg_system/integration/staff-provider-pin.json)
- [Pinned Foundation candidate](src/reg_system/foundation-pin.json)
- [Health contract](src/reg_system/health-contract.json)

Run `python tests/webapi.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for actual public catalog, verified account/session, profile creation, reservation/cart/order, synthetic payment, history, signed badge, mismatched session and denied private operation via local HTTPS; test rail absent fails closed. No live payments, card input or production account issuance. Website browser integration is 011.02.

## Local commands

Use Python 3.12 compatible runtime. Prepare the exact Foundation test candidate from the pinned clean checkout using its documented `scripts/release.py candidate` and ephemeral test key; keep artifacts outside this repo. Independent reviewed pin/digests checked before importing verified upstream Python bytes. Never download or implicitly upgrade.

```sh
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --port 8081 serve
python tests/smoke.py /path/to/candidate
python scripts/build.py
python dist/lfc-reg-system-0.1.0-dev.27.pyz --foundation-candidate /path/to/candidate doctor
```

Literal local loopback only, no credentials; `/healthz`, `/readyz`; unknown routes/unsafe methods denied. Separate independent diagnostic service, no Staff or Website runtime required for scaffold, no production listener. Python standard-library transitional local runtime, LFC-owned framework; no external app framework. Tests actual source and packaged HTTP, degraded readiness, invalid config/upstream tamper, byte-identical builds. No GitHub Actions.

For an isolated test DB use `PYTHONPATH=src python -m reg_system --foundation-candidate /path/to/candidate --config config/example.json --store-root /path/to/private/scratch migrate`. With the same store root, doctor/serve require exact current schema; without root, scaffold readiness only. Existing store is not auto-migrated. Run `python tests/domain.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz`; build Staff exact pinned commit `9be718f7d50cde3bd4dfd7c341c6ac1039506dc8` with its documented build script. Verify Staff package hash and contract before test execution; actual Staff and Reg own separate stores and communicate through verified HTTPS event reference client. Synthetic attendee data, consent history and retention-review only; no auto-deletion or owner-approved policy yet. OpenSSL needed for ephemeral TLS and pinned cryptography venv for backup test; no real credentials. Run `python tests/identity.py /path/to/candidate` for explicit trusted issuer account verification, PKCE flow handoff, bounded hashed client sessions, fresh access proof, self-read/event isolation, recovery challenge and prior local session revocation, wrong issuer/CA denial. Verification/recovery claims are synthetic trusted-issuer integration contract, not client-supplied flags; actual issuer verification/code exchange and recovery delivery remain separate. Website-attendee and reference-test remain; Android-attendee requires separate exclusive native audience. Run `python tests/catalog.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for real Staff reference refresh, scoped Reg catalog administration, tier and discount windows, eligibility, exact price snapshots, expired holds and simultaneous reservations that cannot oversell. Explicit test staff configuration, no real funds or order/payment movement yet. Run `python tests/policy.py /path/to/candidate` for verified local TLS scoped Reg policy mutation, exact idempotent PUT, immutable conflict and owning audit. Staff 005 actual consumer is verified in its repository. Run `python tests/orders.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for verified scoped carts, reservation expiry/removal, exact immutable fee/tax test snapshots, idempotent checkout, pending cancellation, free confirmation and confirmed capacity retention. Synthetic fee/tax config is not legal/tax policy; no live funds. Run `python tests/payments.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for **test-only** durable synthetic rail, authenticated Ed25519 settlement, authoritative balanced Reg ledger, unknown/lost response and safe retry, duplicate/out-of-order denial, two-party partial/full synthetic refund and reconciliation. Requires exact Foundation crypto dependency environment; no real charges, bank/acquirer connections, card fields, financial commitments or production payment approval. Pending unknown intent retains capacity and cannot be cancelled/charged late without recognized evidence. Run `python tests/portal.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for actual local verified TLS attendee portal order/receipt and profile views, pending vs confirmed synthetic payments, self-scoped registration name/consent changes, privacy review request replay and cross-attendee/event denial. Secret session only in protected POST body, no URLs/logs; no real email or privacy data export/deletion. Website UI and secure real issuer remain product gates. Run `python tests/badges.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for confirmed own order-line badge allocation, signed QR-ready ASCII credential, reissue/old revocation, verified scoped staff scan audit and concurrent exactly-once admission. No plaintext credential persistence or real keys; actual QR graphic rendering and independent decoding verified in Website/Windows; actual physical peripheral scanner and Android client integration remain gates. Run `python tests/desk.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for actual TLS scoped lookup, correction, pending cancellation, badge/reissue/check-in, finance summary, dual-approved synthetic refunds and bounded roster export-once. No real private data exports, live payments, or role grants from clients. Run `python tests/offline.py /path/to/foundation-candidate /path/to/pinned-staff-dev.18.pyz` for test-profile enrollment, signed event/device lease, AES-GCM encrypted bounded cache and separate queue, pending scans, outage/lost reply, authoritative idempotent reconciliation, online race/revocation and tamper denial. No local confirmed admission, no native key storage or real production enrollment, Actual test-only offline HTTPS transport now exposes enrolled device/lease/sync/revoke, signed dataset in bounded chunks, durable lost-ack replay; full 256-badge dataset encrypted cache verified. Native OS key custody and production device attestation remain target integration gates. Website 006.01 browser-style cross-system new-attendee E2E verified in Website repo; new additive registration API 1.1.0 returns current self-owned profile/consent and order line references, issuer-verified recovery challenge/complete, old-session revocation. Returning account and staff desk UI follow. Staff 011 can now pin additive desk contract 1.1.0 for exact scoped settlement proof, pending refund status and signed reconciliation; Reg remains sole ledger owner. Desk 1.2 adds scoped bounded privacy/retention review queues and non-destructive recommendation receipts, with current-schema encrypted restore and bounded local TLS load checks. Actual deletion, privacy export and retention law/policy require owner-approved workflow; no real records removed. Deployment/official release and target acceptance still open. No production policy deployment. Final product acceptance remains with Thor.

**Current integration evidence:** Website 011.02 actual Chrome fixture verified a complete synthetic registration, signed badge and repeated staff check-in through this exact provider; Windows x64 development EXE cross-build and portable C++ typed desk workflow are independently tested. See [development/release runbook](docs/DEVELOPMENT_RELEASE_RUNBOOK.md). Actual production and target acceptance remain gated.

- [012.06 Android receipt](docs/transactions/012.06-ANDROID_RECEIPT.md): existing owner-scoped Portal order projection through native-only read-only command; pending receipts not available, no card/actor/secret fields; website manifest unchanged.

- [012.07 native staff lane](docs/transactions/012.07-ANDROID_STAFF_LANE.md): separate exclusive Android Reg staff audience and admission-only protected endpoints, client-bound lease/reconciliation migration 12. Legacy staff contracts remain unchanged. No live enrollment or production migration.

- [012.08 owner aggregate](docs/transactions/012.08-OWNER_SUMMARY.md): exclusive summary-only service proof and event grant, owning event reference/registration/admission counts and actual signed synthetic rail/ledger reconciliation totals, no record IDs or raw private export. Run payment tests against exact Staff artifact with Foundation dev.21. Prior dev.19 native/website/staff contracts remain independently pinned and unchanged.

**Registration 012.09 — common connection runtime and Staff23 compatibility, dev21:** [Verified Foundation55 and exact Staff23 tests](docs/transactions/012.09-COMMON_CONNECTION_RUNTIME.md) complete local owning identity/checkout/synthetic payment/QR/desk/offline/portal regression. Gateway never replaces owning domain permission or money state; previous R14 Reg20 stays immutable.

**012.10 — Round 2 coordinated current runtime:** use exact Foundation dev.57 and Staff dev.25 artifact from `9cd1cfd2b22e898931cee48dea4cb1cdece83aba` for current tests (older commands above are historical). Owner summary advertises the actual Reg dev.22. All 35 local integration tests and source/packaged smoke passed, preserving protected contract routes and test-only payments. [012.10 evidence](docs/transactions/012.10-COMMON_RUNTIME_HR.md). No production or Actions.

**012.11 — Round 2 Foundation58 / Staff26 alignment:** exact same owning Staff event reference contract; all 35 integration cases and packaged health/migration/tamper checks passed. Registration API/payment behavior unchanged; summary identifies dev.23. [012.11 evidence](docs/transactions/012.11-FOUNDATION58_RUNTIME.md). No Actions or production.

**012.12 — exact Foundation59 and Staff28 common runtime:** exact independent signed Foundation59 pin and reviewed owning Staff28 event reference; no Reg API, policy, real payment or protocol change. [Evidence](docs/transactions/012.12-FOUNDATION59_COMMON_RUNTIME.md).

**012.13 — exact Foundation60 and Staff29 common runtime:** [Evidence](docs/transactions/012.13-FOUNDATION60_COMMON_RUNTIME.md). Owning Staff event reference unchanged; registration, badges, synthetic payment and native/browser scopes unchanged.

**012.14 — exact Foundation61 and Staff31 common runtime:** [Evidence](docs/transactions/012.14-FOUNDATION61_COMMON_RUNTIME.md). Staff event reference unchanged; new staff-only department routes do not change Registration API, authorization or synthetic payment.

**012.15 — exact common runtime repin:** Foundation62 and Staff32 event-reference compatibility. No Registration role or grant changes; Staff role review remains Staff-owned. Prior signed cohort unchanged. No live payments or Actions.

**012.16 — Round 3 common pairing runtime:** exact Foundation65 and Staff33 reference pins, unchanged attendee/orders/checkout/admission/role ownership and API routes; all 12 independent local domain/source/TLS/package entry-point suites and deterministic artifact verified. [Evidence](docs/transactions/012.16-ROUND3_PAIRING_RUNTIME.md). No official release or live payments.

**013.01 — LFC-owned synthetic attendee account creation and login:** [Evidence](docs/transactions/013.01-LOCAL_SYNTHETIC_ATTENDEE_CREDENTIALS.md) and [typed test HTTPS contract](src/reg_system/identity/local-credentials-v1.json). Owning credentials, versioned salted Argon2id, scoped 1600s opaque access, durable rate limits, account self-read, password change and logout; no public or real-identity issuer, Staff/owner role grant, automatic schema migration or production authority.

**013.04 — opt-in attendee recovery:** [Owning scope and migration evidence](docs/transactions/013.04-LOCAL_ATTENDEE_RECOVERY.md). Reg32 one-use offline recovery code, same-client/current-password issue, all-session revocation, separate default-denied TLS contract. Schema14 requires independently reviewed migration; no existing host activation.
