"""Backend staff lookup, scoped correction, finance and two-party export."""
from datetime import datetime,timezone
from lfc_foundation.identity import IdentityValidator,IdentityError
from lfc_foundation.permissions import ProviderPolicy,RequestScope,Resource,Approval
from lfc_foundation.diagnostic import SqliteAudit,AuditRecord
from lfc_foundation.values import new_id,format_timestamp
from ..domain import DomainError
from ..domain.model import label

EXPORT="reg.export.private"


class Desk:
    def __init__(self,store,trust,introspector,directory,grants,*,clock):
        if store.config.profile!="test" or trust.realm!="staff":raise DomainError("TEST_DESK_REQUIRED")
        self.store,self.grants,self.clock=store,grants,clock
        self.validator=IdentityValidator(trust,introspector,directory,clock=clock)
        self.policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"staff":trust.issuer})

    def now(self):return int(self.clock())

    def require(self,token,scope,action,resource_id,kind,approval=None,preapproval=False):
        try:p=self.validator.authenticate(token)
        except IdentityError as exc:raise DomainError("DESK_DENIED") from exc
        return self.check(p,scope,action,resource_id,kind,approval=approval,preapproval=preapproval)

    def check(self,p,scope,action,resource_id,kind,approval=None,preapproval=False):
        resource=Resource("LFC-Reg-System",kind,scope.org_id,scope.event_id,resource_id)
        d=self.policy.evaluate(action,RequestScope(scope.org_id,scope.event_id),resource,p,self.grants,now=self.now(),approval=approval)
        if d.allowed or (preapproval and d.code=="APPROVAL_REQUIRED") or (approval is not None and d.require_approval_consume):return p
        raise DomainError("DESK_DENIED")

    def audit(self,db,p,scope,action,rid,*,outcome="committed",approval=None):
        timestamp=format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc))
        SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",action,p.actor_id,scope.org_id,
            scope.event_id,rid,new_id(),timestamp,outcome,"DOMAIN_COMMITTED" if outcome=="committed" else "AUTHORIZED",approval_id=approval))

    def lookup(self,token,scope,attendee):
        action="reg.attendee.lookup";p=self.require(token,scope,action,attendee,"attendee")
        with self.store.transaction() as db:
            row=db.execute("SELECT actor_id,display_name FROM attendees WHERE id=? AND org_id=? AND event_id=?",(attendee,scope.org_id,scope.event_id)).fetchone()
            if not row:return None
            orders=db.execute("SELECT o.id,CASE WHEN o.state='pending' AND o.expires_at<=? AND NOT EXISTS(SELECT 1 FROM payment_intents p WHERE p.order_id=o.id AND p.state='pending') THEN 'expired' ELSE o.state END,o.total_minor FROM reg_orders o WHERE o.actor_id=? AND o.org_id=? AND o.event_id=? ORDER BY o.id LIMIT 101",(format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc)),row[0],scope.org_id,scope.event_id)).fetchall()
            badges=db.execute("SELECT id,revision,checked_in_at FROM badges WHERE actor_id=? AND org_id=? AND event_id=? ORDER BY id LIMIT 101",(row[0],scope.org_id,scope.event_id)).fetchall()
            if len(orders)>100 or len(badges)>100:raise DomainError("DESK_LIMIT")
            self.audit(db,p,scope,action,attendee,outcome="allowed")
            return {"attendee_id":attendee,"display_name":row[1],
                    "orders":[{"order_id":o[0],"state":o[1],"total_minor":o[2],"currency":"USD"} for o in orders],
                    "badges":[{"badge_id":b[0],"revision":b[1],"checked_in":b[2] is not None} for b in badges]}

    def adjust_name(self,token,scope,attendee,name,revision):
        action="reg.registration.manage";p=self.require(token,scope,action,attendee,"registration")
        label(name)
        if type(revision) is not int or revision<0:raise DomainError("INVALID_REVISION")
        with self.store.transaction() as db:
            row=db.execute("SELECT 1 FROM attendees WHERE id=? AND org_id=? AND event_id=?",(attendee,scope.org_id,scope.event_id)).fetchone()
            if not row:return "not-found"
            actual=db.execute("SELECT coalesce(max(revision),0) FROM profile_changes WHERE attendee_id=?",(attendee,)).fetchone()[0]
            if revision!=actual:return "conflict"
            db.execute("UPDATE attendees SET display_name=? WHERE id=? AND org_id=? AND event_id=?",(name,attendee,scope.org_id,scope.event_id))
            db.execute("INSERT INTO profile_changes VALUES(?,?,?,?)",(attendee,revision+1,"display-name",format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc))))
            self.audit(db,p,scope,action,attendee)
            return "updated"

    def cancel_pending(self,token,scope,order):
        action="reg.registration.manage";p=self.require(token,scope,action,order,"registration")
        with self.store.transaction() as db:
            row=db.execute("SELECT state,expires_at FROM reg_orders WHERE id=? AND org_id=? AND event_id=?",(order,scope.org_id,scope.event_id)).fetchone()
            if not row:return "not-found"
            if row[0]!="pending":return row[0]
            if db.execute("SELECT 1 FROM payment_intents WHERE order_id=? AND state='pending'",(order,)).fetchone():return "payment-pending"
            if row[1]<=format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc)):return "expired"
            db.execute("UPDATE reg_orders SET state='cancelled' WHERE id=? AND state='pending'",(order,))
            self.audit(db,p,scope,action,order)
            return "cancelled"

    def finance(self,token,scope):
        action="reg.finance.read";p=self.require(token,scope,action,scope.event_id,"financial-report")
        with self.store.transaction() as db:
            row=db.execute("SELECT coalesce(sum(captured_minor),0),coalesce(sum(refunded_minor),0),count(*) FROM payment_intents WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            pending=db.execute("SELECT count(*) FROM payment_intents WHERE org_id=? AND event_id=? AND state='pending'",(scope.org_id,scope.event_id)).fetchone()[0]
            self.audit(db,p,scope,action,scope.event_id,outcome="allowed")
            return {"captured_minor":row[0],"refunded_minor":row[1],"net_minor":row[0]-row[1],
                    "payment_count":row[2],"pending_count":pending,"currency":"USD"}

    def request_export(self,token,scope,request_id):
        p=self.require(token,scope,EXPORT,request_id,"export",preapproval=True)
        with self.store.transaction() as db:
            prior=db.execute("SELECT org_id,event_id,requester_id,state FROM staff_export_requests WHERE id=?",(request_id,)).fetchone()
            if prior:return prior[3] if tuple(prior[:3])==(scope.org_id,scope.event_id,p.actor_id) else "conflict"
            db.execute("INSERT INTO staff_export_requests VALUES(?,?,?,?,?,?,?,?)",(request_id,scope.org_id,scope.event_id,p.actor_id,None,None,self.now()+300,"requested"))
            return "requested"

    def approve_export(self,token,scope,request_id):
        p=self.require(token,scope,EXPORT,request_id,"export",preapproval=True)
        with self.store.transaction() as db:
            row=db.execute("SELECT requester_id,expires_at,state FROM staff_export_requests WHERE id=? AND org_id=? AND event_id=?",(request_id,scope.org_id,scope.event_id)).fetchone()
            if not row or row[0]==p.actor_id or row[1]<=self.now() or row[2]!="requested":return "denied"
            db.execute("UPDATE staff_export_requests SET approver_id=?,approval_id=?,state='approved' WHERE id=?",(p.actor_id,new_id(),request_id))
            return "approved"

    def export(self,token,scope,request_id):
        p=self.require(token,scope,EXPORT,request_id,"export",preapproval=True)
        with self.store.transaction() as db:
            row=db.execute("SELECT requester_id,approver_id,approval_id,expires_at,state FROM staff_export_requests WHERE id=? AND org_id=? AND event_id=?",(request_id,scope.org_id,scope.event_id)).fetchone()
            if not row or row[0]!=p.actor_id or row[3]<=self.now() or row[4]!="approved":return None
            if not any(g.actor_id==row[1] and g.action==EXPORT and g.organization_id==scope.org_id and g.event_id==scope.event_id and g.effect=="allow" and g.expires_at>self.now() and not g.revoked for g in self.grants):
                return None
            if any(g.actor_id==row[1] and g.action==EXPORT and g.organization_id==scope.org_id and g.event_id==scope.event_id and g.effect=="deny" and g.expires_at>self.now() and not g.revoked for g in self.grants):
                return None
            approval=Approval(row[2],row[0],row[1],scope.org_id,scope.event_id,request_id,EXPORT,row[3],"approved")
            self.check(p,scope,EXPORT,request_id,"export",approval=approval)
            rows=db.execute("SELECT id,display_name FROM attendees WHERE org_id=? AND event_id=? ORDER BY id LIMIT 101",(scope.org_id,scope.event_id)).fetchall()
            if len(rows)>100:return None
            db.execute("UPDATE staff_export_requests SET state='consumed' WHERE id=? AND state='approved'",(request_id,))
            self.audit(db,p,scope,EXPORT,request_id,approval=row[2])
            return {"request_id":request_id,"attendees":[{"attendee_id":r[0],"display_name":r[1]} for r in rows]}
