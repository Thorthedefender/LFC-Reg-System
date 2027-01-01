"""Two-party scoped synthetic refund approval, durable request and verified settlement."""
from time import time
from datetime import datetime,timezone
from lfc_foundation.identity import IdentityValidator,IdentityError
from lfc_foundation.permissions import ProviderPolicy,Resource,RequestScope,Approval
from lfc_foundation.diagnostic import AuditRecord,SqliteAudit
from lfc_foundation.values import new_id,parse_id,format_timestamp,Money
from ..domain import DomainError
from .rail import RailUnknown

REQUEST="reg.refund.request"
EXECUTE="reg.refund.execute"


class Refunds:
    def __init__(self,store,trust,introspector,directory,grants,settlement,rail,*,clock=time):
        if store.config.profile!="test" or trust.realm!="staff":raise DomainError("SYNTHETIC_REFUND_ONLY")
        self.store,self.grants,self.settlement,self.rail,self.clock=store,grants,settlement,rail,clock
        self.validator=IdentityValidator(trust,introspector,directory,clock=clock)
        self.policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"staff":trust.issuer})

    def now(self):return int(self.clock())

    def principal(self,token):
        try:return self.validator.authenticate(token)
        except IdentityError as exc:raise DomainError("REFUND_DENIED") from exc

    def require(self,p,scope,request_id,action,approval=None,preapproval=False):
        resource=Resource("LFC-Reg-System","refund",scope.org_id,scope.event_id,request_id)
        decision=self.policy.evaluate(action,RequestScope(scope.org_id,scope.event_id),resource,p,self.grants,now=self.now(),approval=approval)
        if decision.allowed or (preapproval and decision.code=="APPROVAL_REQUIRED") or (approval is not None and decision.require_approval_consume):return
        raise DomainError("REFUND_DENIED")

    def request(self,token,scope,payment_id,request_id,amount):
        p=self.principal(token);parse_id(request_id);parse_id(payment_id)
        if Money(amount,"USD").amount_minor<=0:raise DomainError("INVALID_REFUND_AMOUNT")
        self.require(p,scope,request_id,REQUEST)
        with self.store.transaction() as db:
            p=self.principal(token);self.require(p,scope,request_id,REQUEST)
            payment=db.execute("SELECT captured_minor,refunded_minor,state FROM payment_intents WHERE id=? AND org_id=? AND event_id=?",(payment_id,scope.org_id,scope.event_id)).fetchone()
            if not payment:return "unavailable"
            # A previously accepted request is an observation of its current
            # owning state, not admission of a new refund or renewed approval.
            # Full settlement can consume the balance without erasing that receipt.
            old=db.execute("SELECT org_id,event_id,payment_id,requester_id,amount_minor,state FROM refund_requests WHERE id=?",(request_id,)).fetchone()
            if old:
                if tuple(old[:2])!=(scope.org_id,scope.event_id) or old[3]!=p.actor_id:return "unavailable"
                return old[5] if (old[2],old[4])==(payment_id,amount) else "conflict"
            if payment[2]!="captured" or amount>payment[0]-payment[1]:return "unavailable"
            db.execute("INSERT INTO refund_requests VALUES(?,?,?,?,?,?,?,?,?,?,?)",(request_id,payment_id,scope.org_id,scope.event_id,p.actor_id,None,None,amount,0,self.now()+600,"requested"))
            return "requested"

    def approve(self,token,scope,request_id):
        p=self.principal(token);self.require(p,scope,request_id,EXECUTE,preapproval=True)
        with self.store.transaction() as db:
            row=db.execute("SELECT requester_id,expires_at,state FROM refund_requests WHERE id=? AND org_id=? AND event_id=?",(request_id,scope.org_id,scope.event_id)).fetchone()
            if not row or row[0]==p.actor_id or row[1]<=self.now() or row[2]!="requested":return "denied"
            db.execute("UPDATE refund_requests SET approver_id=?,approval_id=?,state='approved' WHERE id=?",(p.actor_id,new_id(),request_id))
            return "approved"

    def execute(self,token,scope,request_id,*,fault="approve"):
        p=self.principal(token)
        with self.store.transaction() as db:
            row=db.execute("SELECT payment_id,requester_id,approver_id,approval_id,amount_minor,sequence,expires_at,state FROM refund_requests WHERE id=? AND org_id=? AND event_id=?",(request_id,scope.org_id,scope.event_id)).fetchone()
            if not row or row[1]!=p.actor_id:return "denied"
            payment=db.execute("SELECT order_id,captured_minor,refunded_minor,sequence,state FROM payment_intents WHERE id=?",(row[0],)).fetchone()
            if row[7]=="settled":return "settled"
            if row[7] not in ("approved","submitted") or not payment:return "denied"
            if row[7]=="approved":
                if row[6]<=self.now() or payment[4]!="captured" or row[4]>payment[1]-payment[2]:return "unavailable"
                if db.execute("SELECT 1 FROM refund_requests WHERE payment_id=? AND state='submitted'",(row[0],)).fetchone():return "pending-other"
                if not any(g.actor_id==row[2] and g.action==EXECUTE and g.organization_id==scope.org_id and g.event_id==scope.event_id and g.effect=="allow" and not g.revoked and g.expires_at>self.now() for g in self.grants):
                    return "approval-revoked"
                if any(g.actor_id==row[2] and g.action==EXECUTE and g.organization_id==scope.org_id and g.event_id==scope.event_id and g.effect=="deny" and not g.revoked and g.expires_at>self.now() for g in self.grants):
                    return "approval-revoked"
                approval=Approval(row[3],row[1],row[2],scope.org_id,scope.event_id,request_id,EXECUTE,row[6],"approved")
                self.require(p,scope,request_id,EXECUTE,approval=approval)
                seq=payment[3]+1
                db.execute("UPDATE refund_requests SET sequence=?,state='submitted' WHERE id=?",(seq,request_id))
                stamp=format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc))
                SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",EXECUTE,p.actor_id,scope.org_id,scope.event_id,request_id,new_id(),stamp,"committed","DOMAIN_COMMITTED",approval_id=row[3]))
            else:
                # Already consumed approval authorizes only this exact durable request retry.
                self.require(p,scope,request_id,EXECUTE,preapproval=True)
                seq=row[5]
            request={"request_id":request_id,"payment_id":row[0],"org_id":scope.org_id,"event_id":scope.event_id,"order_id":payment[0],
                     "sequence":seq,"kind":"refund","amount_minor":row[4],"currency":"USD"}
        try:signed=self.rail.submit(request,fault=fault)
        except RailUnknown:return "submitted"
        return "settled" if self.settlement.ingest(signed) in ("accepted","replayed") else "submitted"
