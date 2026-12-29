"""Scoped retention and privacy review, explicitly non-destructive."""
from datetime import datetime,timezone
from lfc_foundation.values import new_id,format_timestamp
from ..domain import DomainError

ACTION="reg.registration.manage"


class PrivacyReview:
    def __init__(self,desk):
        self.desk,self.store=desk,desk.store

    def now(self):
        return format_timestamp(datetime.fromtimestamp(self.desk.now(),tz=timezone.utc))

    def queue(self,token,scope):
        p=self.desk.require(token,scope,ACTION,scope.event_id,"registration")
        values=(scope.org_id,scope.event_id)
        with self.store.transaction() as db:
            observed=self.now()
            # Keep current review work ahead of already-reviewed history.
            rows=db.execute("SELECT id,attendee_id,kind,created_at,state FROM privacy_requests WHERE org_id=? AND event_id=? ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,created_at,id LIMIT 101",
                            values).fetchall()
            due=db.execute("SELECT id,retention_review_at FROM attendees WHERE org_id=? AND event_id=? AND retention_review_at<=? ORDER BY retention_review_at,id LIMIT 101",
                           (*values,observed)).fetchall()
            self.desk.audit(db,p,scope,ACTION,scope.event_id,outcome="allowed")
            return {"requests":[dict(zip(("request_id","attendee_id","kind","created_at","state"),r)) for r in rows[:100]],
                    "retention_due":[dict(zip(("attendee_id","review_at"),r)) for r in due[:100]],
                    "as_of":observed,"truncated":len(rows)>100 or len(due)>100}

    def review(self,token,scope,request,decision):
        if decision not in ("retain-for-policy-review","refer-to-owner"):raise DomainError("INVALID_REVIEW")
        p=self.desk.require(token,scope,ACTION,request,"registration")
        with self.store.transaction() as db:
            row=db.execute("SELECT state FROM privacy_requests WHERE id=? AND org_id=? AND event_id=?",(request,scope.org_id,scope.event_id)).fetchone()
            if not row:return "not-found"
            prior=db.execute("SELECT reviewer,decision FROM privacy_review_receipts WHERE request_id=?",(request,)).fetchone()
            if prior:return "reviewed" if tuple(prior)==(p.actor_id,decision) else "conflict"
            if row[0]!="pending":return "conflict"
            db.execute("INSERT INTO privacy_review_receipts VALUES(?,?,?,?,?,?)",(request,scope.org_id,scope.event_id,p.actor_id,decision,self.now()))
            db.execute("UPDATE privacy_requests SET state='reviewed' WHERE id=?",(request,))
            self.desk.audit(db,p,scope,ACTION,request)
            return "reviewed"
