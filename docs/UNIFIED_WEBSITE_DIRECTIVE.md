# Unified Website Directive
Transaction 000 amendment

Owner directive: "1 website, 2 sides... attendee & staff"

LFC-Website is the single unified browser-facing website, with attendee/public and authenticated staff experiences. LFC-Reg-System and LFC-Staff-System remain independent authoritative services, not separate public websites. The website integrates their APIs and owns presentation/editorial content. Staff actions require backend-enforced scoped authorization, not merely hidden navigation. Attendee and staff experiences may share design components but must isolate privileged sessions, data and operations. Public content is accessible without login where appropriate. Future native clients can consume service APIs independently. Exact URL paths, session architecture, deployment topology and network configuration remain TBD. This directive supersedes conflicting scope-plan assumptions about separate browser interfaces. Proposed implementation: move browser-facing portal/dashboard presentation into Website while keeping domain logic in its owning service.
