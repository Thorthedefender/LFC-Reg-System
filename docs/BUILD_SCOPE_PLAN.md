# LFC Rebirth — Build and Scope Plan
Status: Draft for owner approval | Baseline: 0.0.0 | Transaction 000
Date: 2026-12-21

## Charter and shared constraints
Clean-room implementation; historical artifacts are reference only. Louisiana Furry Convention, LLC is the proposed organization boundary; support multiple conventions and editions without hardcoded event IDs. Three independent repositories: Thorthedefender/LFC-Reg-System, LFC-Staff-System, LFC-Website. Future Android, iPhone/iPad, Windows EXE and distant-future Linux distribution are API clients; additional repositories TBD. No future client implementation in this scope.
Self-host on existing server initially, then distribute across physical hosts. Prefer direct TLS endpoints without reverse proxies or VPN dependency. With one public IPv4 use distinct HTTPS ports if reachable; standard 443 per service requires separate routable addresses or a routing intermediary. Confirm ISP, DNS, certificate issuance/renewal, IPv6 and venue network constraints before production. Never expose databases, queues or admin management ports. Separate private service networks, firewall allowlists, TLS, least privilege, encrypted backups and restore drills. Do not assume public IPv6 alone provides universal client reachability.
All repositories are public: no credentials, real attendee records, production configuration or private incident data in source, fixtures, logs or CI. Use synthetic fixtures and runtime secrets. External payment processor handles card data; no PAN/CVV storage. 
## Integration contract
Proposed ownership: Registration owns attendee identities, tickets, orders, payments and badge/check-in records; Staff owns staff identities/roles, events/editions, operational schedules and departments; Website owns editorial content and public presentation. Shared identity federation via standards-based OIDC/OAuth2 (issuer deployment and account-linking design TBD); distinct staff and attendee privileges, staff MFA, short-lived scoped tokens, service credentials and explicit event authorization. No direct cross-service database access. Stable opaque IDs, UTC timestamps, explicit currency/minor units, versioned OpenAPI contracts, pagination, structured errors, idempotency keys, signed replay-protected webhooks and contract tests. Each service publishes its own contract; consumers pin compatible versions. Public projections must exclude private fields. Use retries with bounded backoff, durable outbox/inbox where needed, reconciliation and documented degraded modes. No shared gateway required. Native clients use authorization code + PKCE and secure OS credential storage.
## Build governance
Transaction 000: approve architecture, ownership, threat model, stack and deployment choices across all three repositories. Proposed stack: PostgreSQL, containerized services, REST/JSON, OpenAPI, optional Redis only when justified; languages/frameworks TBD. Each subsequent transaction must deliver working code, migrations where needed, tests, docs and rollback notes; no placeholder features counted as complete. Use independent semantic versions, reviewed PRs, reproducible builds, dependency pinning, CI unit/integration/contract/security checks and release artifacts. No production deployment without owner approval. Cross-repo changes use linked PRs and backwards-compatible rollout order (provider before consumer); destructive migrations require backup and tested recovery.
## Shared release gates
Clean checkout builds; automated tests pass; authorization and cross-event isolation tested; secrets/dependency scanning; accessibility checks; load targets agreed and measured; backup/restore verified; TLS renewal tested; outage and recovery exercised; deployment and rollback documented. Record unresolved risks and evidence in each transaction. No live payments or real PII in development.

## Mission and scope
Own attendee lifecycle from account creation to ticket purchase, badge issuance, admission and post-event reconciliation. Staff controls policy through authorized APIs; Website links to registration and reads public availability. Support future native clients without web-only assumptions.
## Build sequence
| Transaction | Deliverable and acceptance |
|---|---|
| 001 | Repository scaffold, local container deployment, configuration validation, health/readiness endpoints; clean build and smoke test. |
| 002 | Database migrations, event references, attendee profiles, consent and retention model; constraints and rollback/restore tested. |
| 003 | Identity federation, account verification/recovery, session controls and event-scoped authorization; abuse and privilege tests. |
| 004 | Ticket catalog, tiers, capacity pools, pricing, sale windows, discounts and eligibility; concurrent reservations cannot oversell. |
| 005 | Cart/order lifecycle, reservation expiry, taxes/fees configuration and immutable price snapshots; idempotent retries. |
| 006 | Payment adapter (Clover historical candidate, provider TBD), hosted checkout, verified webhooks, refunds and reconciliation; sandbox tests for duplicate/out-of-order events. |
| 007 | Attendee portal, confirmations, receipts, registration changes, accessibility and account privacy controls. |
| 008 | Badge IDs, QR credentials, issuance/reissue, check-in and scan audit; duplicate and revoked badge handling. |
| 009 | Staff API for authorized lookup, adjustments, refunds and exports; field-level privacy and audit trails. |
| 010 | Offline venue check-in design and implementation: encrypted limited dataset, device enrollment, queued scans, conflict reconciliation and revocation policy; outage drill. |
| 011 | Website public catalog/availability contract and cross-repo end-to-end tests; degraded service messaging. |
| 012 | Reporting, financial reconciliation, retention/deletion workflows, load and security hardening, deployment/restore runbooks. |
## Data and API boundaries
Attendee, consent, ticket type, capacity pool, reservation, order, payment reference, refund, badge, scan, audit event. Proposed endpoints /v1/events/{id}/ticket-types, /v1/orders, /v1/payments/webhooks/{provider}, /v1/badges, /v1/check-ins; finalize in OpenAPI before implementation. Event metadata is referenced from Staff, not independently authored. Payment status derives from verified processor events, never browser redirects. Staff cannot bypass capacity or refund rules without explicitly authorized audited operations.
## Exclusions and decisions
No card processing engine, native apps, printer drivers or staff HR system. Decide ticket transfer policy, minors/guardian consent, tax rules, refund policy, payment provider, badge format, retention and offline risk tolerance before relevant transactions.
