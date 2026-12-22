# LFC Rebirth — Owner Architecture Directives
Transaction 000 amendment | 2026-12-21

These owner directives supersede conflicting provisional selections in docs/BUILD_SCOPE_PLAN.md. All other scope and acceptance requirements remain in force.

## Owner requirements
- Programming languages and technologies shall include but are not limited to Java, HTML, Python, C, C+, C++, JavaScript, EJS, CSS, Node.js and others as appropriate. C+ is retained verbatim pending clarification; it is not a standard language name. No fixed single-language stack.
- Application frameworks: custom-built and owned by LFC.
- Payment provider/platform: custom-built and owned by LFC.
- Final network configurations: TBD as needs arise. Prefer direct authenticated encrypted connections and avoid proxies where practical; no fixed port assignments or topology are approved.
- Self-hosted infrastructure, independently deployable interconnected repositories and future native clients remain requirements.

## Proposed implementation guardrails
Use established audited cryptography/TLS implementations, OS interfaces, language standard libraries and database drivers rather than inventing security primitives. Distinguish custom application frameworks from underlying runtimes and standards. Choose languages per component with documented interoperability, build and test requirements. PostgreSQL, REST/OpenAPI and OIDC remain provisional, not owner-approved mandates.
The custom payment platform owns checkout, payment orchestration, ledger, refunds, reconciliation and administration. No mandatory Clover/Stripe dependency. Real card authorization, clearing and settlement require appropriate acquiring/network arrangements and compliance; custom ownership does not eliminate these obligations. Do not store CVV or expose real card data in source, logs or fixtures. Keep live card acceptance disabled until legal, security and PCI requirements are established and verified. Use synthetic payment simulations during development.
Network design is deferred until service and deployment requirements are known; do not defer baseline TLS, authentication, firewall and secret-management controls.

## Repository-specific impact
Registration owns the custom payment subsystem initially; its payment transaction scope must implement the LFC-owned platform and simulated settlement interfaces, with real payment rails gated on approval.
