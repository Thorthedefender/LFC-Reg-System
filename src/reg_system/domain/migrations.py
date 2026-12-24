"""Owning Registration migrations; no cross-service ATTACH or Staff database."""
import re
from lfc_foundation.diagnostic import SqliteAudit
from lfc_foundation.data import LocalStore,Migration,MigrationRunner
from .model import DomainError

MIGRATIONS=(
    Migration(1,"Versioned Staff event reference cache",(
        "CREATE TABLE event_refs(event_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, label TEXT NOT NULL, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL CHECK(ends_at>starts_at), state TEXT NOT NULL CHECK(state IN ('published','closed','cancelled')), revision INTEGER NOT NULL CHECK(revision>=1), contract_version TEXT NOT NULL, fetched_at TEXT NOT NULL, UNIQUE(org_id,event_id))",
        "CREATE INDEX refs_org_state ON event_refs(org_id,state)",
    )),
    Migration(2,"Attendee profile consent and retention review",(
        "CREATE TABLE attendees(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, actor_id TEXT NOT NULL, display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 100), retention_review_at TEXT NOT NULL, UNIQUE(org_id,event_id,id), UNIQUE(org_id,event_id,actor_id), FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE consent_history(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, attendee_id TEXT NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('registration-terms','optional-updates')), policy_version TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('granted','withdrawn')), occurred_at TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=1), UNIQUE(attendee_id,purpose,revision), FOREIGN KEY(org_id,event_id,attendee_id) REFERENCES attendees(org_id,event_id,id))",
        "CREATE INDEX consent_scope ON consent_history(org_id,event_id,attendee_id,purpose,revision)",
        "CREATE INDEX retention_review ON attendees(org_id,event_id,retention_review_at)",
    )),
    Migration(3,"Verified attendee accounts, sessions and recovery handoffs",(
        "CREATE TABLE attendee_accounts(actor_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('active','disabled')), generation INTEGER NOT NULL CHECK(generation>=0), min_issued_at INTEGER NOT NULL, UNIQUE(issuer,subject))",
        "CREATE TABLE attendee_sessions(digest TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id), client TEXT NOT NULL, generation INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))",
        "CREATE TABLE attendee_recoveries(digest TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL CHECK(consumed IN (0,1)))",
        "CREATE TABLE attendee_identity_events(id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id), kind TEXT NOT NULL CHECK(kind IN ('verified','session-opened','session-closed','recovery-started','recovered')), timestamp INTEGER NOT NULL)",
        "CREATE INDEX sessions_actor ON attendee_sessions(actor_id,generation,expires_at)",
    )),
    Migration(4,"Ticket pools tiers discounts and atomic holds",(
        "CREATE TABLE ticket_pools(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, name TEXT NOT NULL, capacity INTEGER NOT NULL CHECK(capacity BETWEEN 1 AND 100000), UNIQUE(org_id,event_id,id), FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE ticket_tiers(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, pool_id TEXT NOT NULL, name TEXT NOT NULL, price_minor INTEGER NOT NULL CHECK(price_minor>=0), sale_starts TEXT NOT NULL, sale_ends TEXT NOT NULL CHECK(sale_ends>sale_starts), eligibility TEXT NOT NULL CHECK(eligibility IN ('verified-attendee','terms-v1')), UNIQUE(org_id,event_id,id), UNIQUE(org_id,event_id,id,pool_id), FOREIGN KEY(org_id,event_id,pool_id) REFERENCES ticket_pools(org_id,event_id,id))",
        "CREATE TABLE ticket_discounts(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, tier_id TEXT NOT NULL, code TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('basis-points','fixed-minor')), value INTEGER NOT NULL CHECK(value>0), sale_starts TEXT NOT NULL, sale_ends TEXT NOT NULL CHECK(sale_ends>sale_starts), max_uses INTEGER NOT NULL CHECK(max_uses>0), UNIQUE(org_id,event_id,tier_id,code), UNIQUE(org_id,event_id,tier_id,id), FOREIGN KEY(org_id,event_id,tier_id) REFERENCES ticket_tiers(org_id,event_id,id))",
        "CREATE TABLE ticket_holds(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, event_id TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id), tier_id TEXT NOT NULL, pool_id TEXT NOT NULL, quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 10), discount_code TEXT, discount_id TEXT, subtotal_minor INTEGER NOT NULL CHECK(subtotal_minor>=0), discount_minor INTEGER NOT NULL CHECK(discount_minor>=0 AND discount_minor<=subtotal_minor), total_minor INTEGER NOT NULL CHECK(total_minor=subtotal_minor-discount_minor), expires_at TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('held','released')), FOREIGN KEY(org_id,event_id,tier_id,pool_id) REFERENCES ticket_tiers(org_id,event_id,id,pool_id), FOREIGN KEY(org_id,event_id,tier_id,discount_id) REFERENCES ticket_discounts(org_id,event_id,tier_id,id))",
        "CREATE INDEX holds_pool_expiry ON ticket_holds(pool_id,state,expires_at)",
        "CREATE INDEX holds_discount_expiry ON ticket_holds(discount_id,state,expires_at)",
    )),
    Migration(5,"Carts immutable order snapshot and synthetic fee policy",(
        "CREATE TABLE fee_policies(org_id TEXT NOT NULL,event_id TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>=1),tax_bps INTEGER NOT NULL CHECK(tax_bps BETWEEN 0 AND 10000),fee_minor INTEGER NOT NULL CHECK(fee_minor>=0),PRIMARY KEY(org_id,event_id,version),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE carts(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),state TEXT NOT NULL CHECK(state IN ('open','checked-out')),UNIQUE(org_id,event_id,id),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE cart_items(cart_id TEXT NOT NULL REFERENCES carts(id),hold_id TEXT PRIMARY KEY REFERENCES ticket_holds(id),active INTEGER NOT NULL CHECK(active IN (0,1)))",
        "CREATE TABLE reg_orders(id TEXT PRIMARY KEY,cart_id TEXT UNIQUE NOT NULL REFERENCES carts(id),org_id TEXT NOT NULL,event_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),subtotal_minor INTEGER NOT NULL CHECK(subtotal_minor>=0),discount_minor INTEGER NOT NULL CHECK(discount_minor BETWEEN 0 AND subtotal_minor),tax_minor INTEGER NOT NULL CHECK(tax_minor>=0),fee_minor INTEGER NOT NULL CHECK(fee_minor>=0),total_minor INTEGER NOT NULL CHECK(total_minor=subtotal_minor-discount_minor+tax_minor+fee_minor),policy_version INTEGER NOT NULL,expires_at TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','confirmed','cancelled')),created_at TEXT NOT NULL,FOREIGN KEY(org_id,event_id,policy_version) REFERENCES fee_policies(org_id,event_id,version))",
        "CREATE TABLE order_lines(order_id TEXT NOT NULL REFERENCES reg_orders(id),hold_id TEXT PRIMARY KEY REFERENCES ticket_holds(id),tier_id TEXT NOT NULL REFERENCES ticket_tiers(id),pool_id TEXT NOT NULL REFERENCES ticket_pools(id),quantity INTEGER NOT NULL CHECK(quantity>0),discount_id TEXT REFERENCES ticket_discounts(id),subtotal_minor INTEGER NOT NULL,discount_minor INTEGER NOT NULL,total_minor INTEGER NOT NULL CHECK(total_minor=subtotal_minor-discount_minor))",
        "CREATE INDEX order_lines_pool ON order_lines(pool_id,order_id)",
        "CREATE INDEX orders_scope ON reg_orders(org_id,event_id,actor_id)",
    )),
    Migration(6,"Signed synthetic checkout settlement ledger and refunds",(
        "CREATE TABLE payment_intents(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,order_id TEXT UNIQUE NOT NULL REFERENCES reg_orders(id),actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),total_minor INTEGER NOT NULL CHECK(total_minor>0),captured_minor INTEGER NOT NULL CHECK(captured_minor>=0 AND captured_minor<=total_minor),refunded_minor INTEGER NOT NULL CHECK(refunded_minor>=0 AND refunded_minor<=captured_minor),sequence INTEGER NOT NULL CHECK(sequence>=0),state TEXT NOT NULL CHECK(state IN ('pending','declined','captured','refunded')),capture_request_id TEXT UNIQUE NOT NULL,FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE refund_requests(id TEXT PRIMARY KEY,payment_id TEXT NOT NULL REFERENCES payment_intents(id),org_id TEXT NOT NULL,event_id TEXT NOT NULL,requester_id TEXT NOT NULL,approver_id TEXT,approval_id TEXT UNIQUE,amount_minor INTEGER NOT NULL CHECK(amount_minor>0),sequence INTEGER NOT NULL,expires_at INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('requested','approved','submitted','settled')),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE settlement_events(id TEXT PRIMARY KEY,request_id TEXT UNIQUE NOT NULL,payment_id TEXT NOT NULL REFERENCES payment_intents(id),sequence INTEGER NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('capture','decline','refund')),amount_minor INTEGER NOT NULL CHECK(amount_minor>=0),body BLOB NOT NULL,signature BLOB NOT NULL,UNIQUE(payment_id,sequence))",
        "CREATE TABLE ledger_postings(event_id TEXT NOT NULL REFERENCES settlement_events(id),account TEXT NOT NULL CHECK(account IN ('synthetic_clearing','synthetic_sales')),amount_minor INTEGER NOT NULL,PRIMARY KEY(event_id,account))",
        "CREATE INDEX refunds_pending ON refund_requests(payment_id,state)",
    )),
    Migration(7,"Attendee profile changes and privacy review requests",(
        "CREATE TABLE profile_changes(attendee_id TEXT NOT NULL REFERENCES attendees(id),revision INTEGER NOT NULL CHECK(revision>=1),field TEXT NOT NULL CHECK(field='display-name'),occurred_at TEXT NOT NULL,PRIMARY KEY(attendee_id,revision))",
        "CREATE TABLE privacy_requests(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,attendee_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),kind TEXT NOT NULL CHECK(kind IN ('export-review','delete-review')),created_at TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','reviewed')),FOREIGN KEY(org_id,event_id,attendee_id) REFERENCES attendees(org_id,event_id,id))",
        "CREATE INDEX privacy_scope ON privacy_requests(org_id,event_id,actor_id)",
    )),
    Migration(8,"Badge allocation, signed credential revision and online scan audit",(
        "CREATE TABLE badges(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,order_id TEXT NOT NULL REFERENCES reg_orders(id),hold_id TEXT NOT NULL REFERENCES order_lines(hold_id),slot INTEGER NOT NULL CHECK(slot>=1),actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),revision INTEGER NOT NULL CHECK(revision>=1),checked_in_at TEXT,UNIQUE(order_id,hold_id,slot),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE badge_credentials(id TEXT PRIMARY KEY,badge_id TEXT NOT NULL REFERENCES badges(id),revision INTEGER NOT NULL,issued_at TEXT NOT NULL,expires_at TEXT NOT NULL,token_sha256 TEXT UNIQUE NOT NULL,state TEXT NOT NULL CHECK(state IN ('active','revoked')),UNIQUE(badge_id,revision))",
        "CREATE TABLE badge_scans(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,actor_id TEXT NOT NULL,badge_id TEXT REFERENCES badges(id),token_sha256 TEXT NOT NULL,scanned_at TEXT NOT NULL,result TEXT NOT NULL,FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE UNIQUE INDEX badge_one_active ON badge_credentials(badge_id) WHERE state='active'",
        "CREATE INDEX scans_scope ON badge_scans(org_id,event_id,scanned_at)",
        "CREATE TABLE badge_reissues(id TEXT PRIMARY KEY,badge_id TEXT NOT NULL REFERENCES badges(id),actor_id TEXT NOT NULL,revision INTEGER NOT NULL)",
    )),
    Migration(9,"Scoped staff export approval records",(
        "CREATE TABLE staff_export_requests(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,requester_id TEXT NOT NULL,approver_id TEXT,approval_id TEXT UNIQUE,expires_at INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('requested','approved','consumed')),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
    )),
    Migration(10,"Scoped offline devices leases and durable reconciliation",(
        "CREATE TABLE offline_devices(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL,org_id TEXT NOT NULL,event_id TEXT NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)),FOREIGN KEY(org_id,event_id) REFERENCES event_refs(org_id,event_id))",
        "CREATE TABLE offline_leases(id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES offline_devices(id),issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))",
        "CREATE TABLE offline_lease_badges(lease_id TEXT NOT NULL REFERENCES offline_leases(id),badge_id TEXT NOT NULL REFERENCES badges(id),revision INTEGER NOT NULL,token_sha256 TEXT NOT NULL,PRIMARY KEY(lease_id,badge_id))",
        "CREATE TABLE offline_sync_results(operation_id TEXT PRIMARY KEY,lease_id TEXT NOT NULL REFERENCES offline_leases(id),fingerprint TEXT NOT NULL,status TEXT NOT NULL,code TEXT NOT NULL,revision INTEGER)",
    )),
    Migration(11, "Non-destructive privacy review receipts", (
        "CREATE UNIQUE INDEX privacy_requests_scope_id ON privacy_requests(org_id,event_id,id)",
        "CREATE TABLE privacy_review_receipts(request_id TEXT PRIMARY KEY,org_id TEXT NOT NULL,event_id TEXT NOT NULL,reviewer TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('retain-for-policy-review','refer-to-owner')),reviewed_at TEXT NOT NULL,FOREIGN KEY(org_id,event_id,request_id) REFERENCES privacy_requests(org_id,event_id,id))",
        "CREATE INDEX privacy_review_scope ON privacy_review_receipts(org_id,event_id,reviewed_at)",
    )),
    Migration(12, "Native offline client enrollment boundary", (
        "CREATE TABLE offline_device_clients(device_id TEXT PRIMARY KEY REFERENCES offline_devices(id),client TEXT NOT NULL CHECK(client IN ('staff','android-staff')))",
    )),
    Migration(13,"LFC-owned synthetic attendee credentials and bounded access",(
        "CREATE TABLE attendee_local_credentials(actor_id TEXT PRIMARY KEY REFERENCES attendee_accounts(actor_id),handle TEXT NOT NULL UNIQUE,scheme TEXT NOT NULL CHECK(scheme='argon2id-v1'),salt BLOB NOT NULL CHECK(length(salt)=16),verifier BLOB NOT NULL CHECK(length(verifier)=32),failures INTEGER NOT NULL CHECK(failures BETWEEN 0 AND 5),locked_until INTEGER NOT NULL CHECK(locked_until>=0))",
        "CREATE TABLE attendee_local_access(digest TEXT PRIMARY KEY CHECK(length(digest)=64),actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),client TEXT NOT NULL CHECK(client IN ('website-attendee','android-attendee')),generation INTEGER NOT NULL CHECK(generation>=0),issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))",
        "CREATE INDEX attendee_local_access_scope ON attendee_local_access(actor_id,client,expires_at)",
        "CREATE TABLE attendee_local_budget(id INTEGER PRIMARY KEY CHECK(id=1),started_at INTEGER NOT NULL CHECK(started_at>=0),attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 20))",
        "CREATE TABLE attendee_local_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),kind TEXT NOT NULL CHECK(kind IN ('created','login','logout','password-changed')),occurred_at INTEGER NOT NULL)",
    )),
    Migration(14,"Separate one-use synthetic attendee recovery codes",(
        "CREATE TABLE attendee_local_recovery_codes(actor_id TEXT PRIMARY KEY REFERENCES attendee_accounts(actor_id),client TEXT NOT NULL CHECK(client IN ('website-attendee','android-attendee')),digest TEXT NOT NULL UNIQUE CHECK(length(digest)=64),generation INTEGER NOT NULL CHECK(generation>=0),issued_at INTEGER NOT NULL CHECK(issued_at>=0),expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),consumed INTEGER NOT NULL CHECK(consumed IN (0,1)))",
        "CREATE TABLE attendee_local_recovery_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES attendee_accounts(actor_id),client TEXT NOT NULL CHECK(client IN ('website-attendee','android-attendee')),kind TEXT NOT NULL CHECK(kind IN ('issued','recovered')),occurred_at INTEGER NOT NULL CHECK(occurred_at>=0))",
    )),
)


def _require(store):
    if type(store) is not LocalStore or store.config.owner!="LFC-Reg-System" or store.config.profile!="test":
        raise DomainError("REG_TEST_STORE_REQUIRED")


def migrate(store):
    _require(store)
    result=MigrationRunner(store).apply(MIGRATIONS)
    SqliteAudit(store.connection,"LFC-Reg-System").create_schema()
    return result


def verify_schema(store):
    _require(store)
    try:
        rows=store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        expected=[(m.number,m.checksum()) for m in MIGRATIONS]
        required={re.match(r"CREATE (?:TABLE|(?:UNIQUE )?INDEX) ([A-Za-z0-9_]+)", ddl).group(1):ddl for m in MIGRATIONS for ddl in m.statements}
        actual=dict(store.connection.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'lfc_%'").fetchall())
        audit=store.connection.execute("SELECT sql FROM sqlite_schema WHERE name='lfc_audit_v1'").fetchone()
        return rows==expected and required==actual and audit==('CREATE TABLE lfc_audit_v1(id TEXT PRIMARY KEY, provider TEXT NOT NULL, payload BLOB NOT NULL)',) and store.connection.execute("PRAGMA foreign_key_check").fetchone() is None and store.connection.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
    except Exception:
        return False
