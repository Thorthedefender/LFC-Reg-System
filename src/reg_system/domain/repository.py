"""Scoped Reg reference/profile/consent data. Trusted internal test mutations only."""
from lfc_foundation.values import parse_timestamp,new_id
from .model import DomainError,EventScope,identifier,label
from .migrations import verify_schema

_PURPOSES={"registration-terms","optional-updates"}


class RegRepository:
    def __init__(self,store):
        if not verify_schema(store):
            raise DomainError("SCHEMA_NOT_READY")
        self.store=store

    @staticmethod
    def _scope(scope):
        if type(scope) is not EventScope:
            raise DomainError("INVALID_SCOPE")

    def refresh_event(self,scope,provider,fetched_at):
        self._scope(scope);parse_timestamp(fetched_at)
        # Actual Staff client owns TLS and contract validation. No direct Staff DB path.
        from ..integration import StaffEventClient
        if type(provider) is not StaffEventClient:
            raise DomainError("TRUSTED_STAFF_CLIENT_REQUIRED")
        reference=provider.reference(scope)
        values=(reference["label"],reference["starts_at"],reference["ends_at"],reference["state"],reference["revision"])
        if values[4]<1:
            raise DomainError("INVALID_REFERENCE_REVISION")
        with self.store.transaction() as db:
            row=db.execute("SELECT org_id,label,starts_at,ends_at,state,revision,fetched_at FROM event_refs WHERE event_id=?",(scope.event_id,)).fetchone()
            if row:
                if row[0]!=scope.org_id or row[5]>values[4] or fetched_at<row[6]:
                    return "revision-conflict"
                if row[5]==values[4] and tuple(row[1:6])!=values:
                    return "revision-conflict"
                if row[4] in ("closed","cancelled") and row[4]!=values[3]:
                    return "state-conflict"
                db.execute("UPDATE event_refs SET label=?,starts_at=?,ends_at=?,state=?,revision=?,fetched_at=? WHERE event_id=? AND org_id=?",
                           (*values,fetched_at,scope.event_id,scope.org_id))
                return "refreshed"
            db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",
                       (scope.event_id,scope.org_id,*values,"1.0.0",fetched_at))
            return "created"

    def event(self,scope):
        self._scope(scope)
        row=self.store.connection.execute("SELECT event_id,org_id,label,starts_at,ends_at,state,revision,contract_version,fetched_at FROM event_refs WHERE org_id=? AND event_id=?",
                                          (scope.org_id,scope.event_id)).fetchone()
        return dict(zip(("event_id","org_id","label","starts_at","ends_at","state","revision","contract_version","fetched_at"),row,strict=True)) if row else None

    def create_profile(self,scope,attendee_id,actor_id,display_name,retention_review_at,now,*,guard=None):
        self._scope(scope);identifier(attendee_id);identifier(actor_id);label(display_name)
        if parse_timestamp(retention_review_at)<=parse_timestamp(now):
            raise DomainError("INVALID_RETENTION_REVIEW")
        with self.store.transaction() as db:
            if guard is not None:guard()
            # Reconcile a same-scope receipt if it committed between the API
            # read and this insertion. Other IDs and owners still cannot
            # inherit it; new profiles must pass the event state gate.
            existing=db.execute("SELECT display_name FROM attendees WHERE org_id=? AND event_id=? AND id=? AND actor_id=?",
                                (scope.org_id,scope.event_id,attendee_id,actor_id)).fetchone()
            if existing is not None:return "created" if existing[0]==display_name else "conflict"
            event=db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            if not event or event[0]!="published":
                return "event-unavailable"
            db.execute("INSERT INTO attendees VALUES(?,?,?,?,?,?)",(attendee_id,scope.org_id,scope.event_id,actor_id,display_name,retention_review_at))
            return "created"

    def profile(self,scope,attendee_id,actor_id,*,include_revision=False):
        self._scope(scope);identifier(attendee_id);identifier(actor_id)
        # A revision for editing must describe the same observed profile.
        # Query it with the scoped row instead of reading history later.
        columns="a.id,a.display_name,a.retention_review_at"
        fields=("id","display_name","retention_review_at")
        if include_revision:
            columns+=",coalesce((SELECT max(c.revision) FROM profile_changes c WHERE c.attendee_id=a.id),0)"
            fields+=("revision",)
        row=self.store.connection.execute("SELECT "+columns+" FROM attendees a WHERE a.org_id=? AND a.event_id=? AND a.id=? AND a.actor_id=?",
                                          (scope.org_id,scope.event_id,attendee_id,actor_id)).fetchone()
        return dict(zip(fields,row,strict=True)) if row else None

    def consent(self,scope,attendee_id,actor_id,purpose,policy_version,state,occurred_at,expected_revision,*,guard=None):
        self._scope(scope);identifier(attendee_id);identifier(actor_id);label(policy_version);parse_timestamp(occurred_at)
        if purpose not in _PURPOSES or state not in ("granted","withdrawn") or type(expected_revision) is not int or expected_revision<0:
            raise DomainError("INVALID_CONSENT")
        with self.store.transaction() as db:
            if guard is not None:guard()
            row=db.execute("SELECT 1 FROM attendees WHERE org_id=? AND event_id=? AND id=? AND actor_id=?",
                           (scope.org_id,scope.event_id,attendee_id,actor_id)).fetchone()
            if not row:return "denied"
            prior=db.execute("SELECT revision,policy_version,state,occurred_at FROM consent_history WHERE attendee_id=? AND purpose=? ORDER BY revision DESC LIMIT 1",(attendee_id,purpose)).fetchone()
            revision=prior[0] if prior else 0
            if revision!=expected_revision:return "revision-conflict"
            if prior and (occurred_at<prior[3] or (prior[1],prior[2])==(policy_version,state)):
                return "unchanged-or-stale"
            if state=="withdrawn" and (not prior or prior[2]!="granted" or prior[1]!=policy_version):
                return "invalid-withdrawal"
            db.execute("INSERT INTO consent_history VALUES(?,?,?,?,?,?,?,?,?)",(new_id(),scope.org_id,scope.event_id,attendee_id,purpose,policy_version,state,occurred_at,revision+1))
            return "recorded"

    def retention_due(self,scope,as_of):
        self._scope(scope);parse_timestamp(as_of)
        # Review only; no deletion, retention legal policy remains pending.
        rows=self.store.connection.execute("SELECT id,retention_review_at FROM attendees WHERE org_id=? AND event_id=? AND retention_review_at<=? ORDER BY retention_review_at,id",(scope.org_id,scope.event_id,as_of)).fetchall()
        return [{"attendee_id":row[0],"review_at":row[1]} for row in rows]
