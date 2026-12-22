"""Owning Registration migrations; no cross-service ATTACH or Staff database."""
import re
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
)


def _require(store):
    if type(store) is not LocalStore or store.config.owner!="LFC-Reg-System" or store.config.profile!="test":
        raise DomainError("REG_TEST_STORE_REQUIRED")


def migrate(store):
    _require(store)
    return MigrationRunner(store).apply(MIGRATIONS)


def verify_schema(store):
    _require(store)
    try:
        rows=store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        expected=[(m.number,m.checksum()) for m in MIGRATIONS]
        required={re.match(r"CREATE (?:TABLE|INDEX) ([A-Za-z0-9_]+)", ddl).group(1):ddl for m in MIGRATIONS for ddl in m.statements}
        actual=dict(store.connection.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'lfc_%'").fetchall())
        return rows==expected and required==actual and store.connection.execute("PRAGMA foreign_key_check").fetchone() is None and store.connection.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
    except Exception:
        return False
