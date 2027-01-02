"""Owning issuance, reissue/revocation and exactly-once online admission."""
from datetime import datetime,timezone
from hashlib import sha256
from lfc_foundation.values import new_id,parse_id,format_timestamp
from lfc_foundation.diagnostic import SqliteAudit,AuditRecord
from ..domain import DomainError,RegRepository
from .credential import BadgeCredential

CHECK="reg.badge.checkin"
REPRINT="reg.badge.reprint"


class Badges:
    def __init__(self,store,attendee,staff,staff_client,credential:BadgeCredential,*,clock):
        if store.config.profile!="test" or type(credential) is not BadgeCredential:raise DomainError("TEST_BADGE_REQUIRED")
        self.store,self.attendee,self.staff,self.staff_client,self.credential,self.clock=store,attendee,staff,staff_client,credential,clock
        self.repo=RegRepository(store)

    def now(self):return format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))

    def _refresh(self,scope):
        try:return self.repo.refresh_event(scope,self.staff_client,self.now()) in ("created","refreshed")
        except DomainError:return False

    def _fresh(self,scope):
        try:return self._refresh(scope) and self.repo.event(scope)["state"]=="published"
        except DomainError:return False

    def _eligible(self,db,scope,order,actor=None):
        # A payment order reference is not enough to establish that it
        # belongs to the same attendee, convention and exact total. Observe
        # the owning order and linked intent together under the caller's lock.
        row=db.execute(
            "SELECT o.actor_id,o.total_minor,o.state,p.id,p.org_id,p.event_id,p.actor_id,p.total_minor,"
            "p.captured_minor,p.refunded_minor,p.state FROM reg_orders o LEFT JOIN payment_intents p ON p.order_id=o.id "
            "WHERE o.id=? AND o.org_id=? AND o.event_id=?",(order,scope.org_id,scope.event_id)).fetchone()
        if not row or row[2]!="confirmed" or (actor is not None and row[0]!=actor):return False
        if row[1]==0:return row[3] is None
        if row[3] is None or tuple(row[4:])!=(scope.org_id,scope.event_id,row[0],row[1],row[1],0,"captured"):return False
        # Preserve the existing refund/admission policy. This is not a
        # settlement or ledger repair; a submitted refund holds admission.
        return not db.execute("SELECT 1 FROM refund_requests WHERE payment_id=? AND state='submitted'",(row[3],)).fetchone()

    def _payload(self,badge,credential,scope,rev,issued,expires):
        return {"profile":"test","version":1,"badge_id":badge,"credential_id":credential,"org_id":scope.org_id,
                "event_id":scope.event_id,"revision":rev,"issued_at":issued,"expires_at":expires,"key_id":self.credential.key_id}

    def _mint(self,db,badge,scope,rev,event_end):
        credential=new_id();issued=self.now()
        if issued>=event_end:raise DomainError("BADGE_EXPIRED")
        token=self.credential.mint(self._payload(badge,credential,scope,rev,issued,event_end))
        digest=sha256(token.encode()).hexdigest()
        db.execute("INSERT INTO badge_credentials VALUES(?,?,?,?,?,?,?)",(credential,badge,rev,issued,event_end,digest,"active"))
        return {"badge_id":badge,"revision":rev,"credential":token}

    def _existing(self,db,badge,scope):
        row=db.execute("SELECT id,revision,issued_at,expires_at,token_sha256 FROM badge_credentials WHERE badge_id=? AND state='active'",(badge,)).fetchone()
        if not row:raise DomainError("BADGE_CREDENTIAL_UNAVAILABLE")
        if row[3]<=self.now():raise DomainError("BADGE_EXPIRED")
        token=self.credential.mint(self._payload(badge,row[0],scope,row[1],row[2],row[3]))
        if sha256(token.encode()).hexdigest()!=row[4]:raise DomainError("BADGE_KEY_MISMATCH")
        return {"badge_id":badge,"revision":row[1],"credential":token}

    def issue(self,secret,token,client,scope,order,hold,slot):
        p=self.attendee.session_principal(secret,token,client)
        for v in (order,hold):parse_id(v)
        if "reg.order.read-self" not in p.scopes or type(slot) is not int or slot<1:raise DomainError("BADGE_DENIED")
        if not self._fresh(scope):return None
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            if not self._eligible(db,scope,order,p.actor_id):return None
            line=db.execute("SELECT quantity FROM order_lines WHERE order_id=? AND hold_id=?",(order,hold)).fetchone()
            event=db.execute("SELECT ends_at,state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            if not line or slot>line[0] or not event or event[1]!="published" or self.now()>=event[0]:return None
            old=db.execute("SELECT id FROM badges WHERE order_id=? AND hold_id=? AND slot=?",(order,hold,slot)).fetchone()
            if old:return self._existing(db,old[0],scope)
            badge=new_id()
            db.execute("INSERT INTO badges VALUES(?,?,?,?,?,?,?,1,NULL)",(badge,scope.org_id,scope.event_id,order,hold,slot,p.actor_id))
            return self._mint(db,badge,scope,1,event[0])

    def audit(self,db,p,scope,badge,action,*,observed=None):
        SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",action,p.actor_id,scope.org_id,scope.event_id,badge,new_id(),observed if observed is not None else self.now(),"committed","DOMAIN_COMMITTED"))

    def reissue(self,token,scope,badge,request_id):
        parse_id(request_id)
        p=self.staff.proof(token);self.staff.require(p,scope,badge,REPRINT)
        if not self._fresh(scope):return None
        with self.store.transaction() as db:
            row=db.execute("SELECT order_id,revision FROM badges WHERE id=? AND org_id=? AND event_id=?",(badge,scope.org_id,scope.event_id)).fetchone()
            event=db.execute("SELECT ends_at,state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            if not row or not event or event[1]!="published" or not self._eligible(db,scope,row[0]) or self.now()>=event[0]:return None
            old=db.execute("SELECT badge_id,actor_id,revision FROM badge_reissues WHERE id=?",(request_id,)).fetchone()
            if old:
                if old!=(badge,p.actor_id,row[1]):return None
                return self._existing(db,badge,scope)
            db.execute("UPDATE badge_credentials SET state='revoked' WHERE badge_id=? AND state='active'",(badge,))
            db.execute("UPDATE badges SET revision=revision+1 WHERE id=?",(badge,))
            result=self._mint(db,badge,scope,row[1]+1,event[0])
            db.execute("INSERT INTO badge_reissues VALUES(?,?,?,?)",(request_id,badge,p.actor_id,row[1]+1))
            self.audit(db,p,scope,badge,REPRINT)
            return result

    def scan(self,staff_token,scope,scan_id,qr):
        parse_id(scan_id);p=self.staff.proof(staff_token)
        if type(qr) is not str or len(qr)>2048:raise DomainError("BADGE_INVALID")
        fingerprint=sha256(qr.encode("utf-8")).hexdigest();payload=None
        try:payload=self.credential.verify(qr)
        except DomainError:pass
        badge=payload["badge_id"] if payload else scope.event_id
        self.staff.require(p,scope,badge,CHECK)
        if not self._refresh(scope):return "unavailable"
        with self.store.transaction() as db:
            # The live reference refresh and lock wait can outlast the grant.
            self.staff.require(p,scope,badge,CHECK)
            state=db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            old=db.execute("SELECT org_id,event_id,actor_id,token_sha256,result FROM badge_scans WHERE id=?",(scan_id,)).fetchone()
            # A committed scan receipt is historical, not a new admission.
            # Recover only the exact actor, scope, operation and fingerprint
            # after a verified terminal event reference; keep new scans held.
            exact=old and tuple(old[:4])==(scope.org_id,scope.event_id,p.actor_id,fingerprint)
            if exact and state in (("published",),("closed",),("cancelled",)):return old[4]
            if state!=("published",):return "unavailable"
            if old:return "conflict"
            result="invalid";audit_badge=None;recorded=None
            if payload and (payload["org_id"],payload["event_id"])==(scope.org_id,scope.event_id):
                row=db.execute("SELECT order_id,revision,checked_in_at FROM badges WHERE id=? AND org_id=? AND event_id=?",(badge,scope.org_id,scope.event_id)).fetchone()
                credential=db.execute("SELECT revision,state,token_sha256 FROM badge_credentials WHERE id=? AND badge_id=?",(payload["credential_id"],badge)).fetchone()
                event=db.execute("SELECT starts_at,ends_at,state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
                if row:audit_badge=badge
                if not row or not credential or credential!=(row[1],"active",fingerprint) or payload["revision"]!=row[1]:
                    result="revoked-or-unknown"
                elif not payload["issued_at"]<=self.now()<payload["expires_at"] or not event or event[2]!="published" or not event[0]<=self.now()<event[1]:
                    result="not-admissible"
                elif not self._eligible(db,scope,row[0]):result="not-admissible"
                elif row[2] is not None:result="already-confirmed"
                else:
                    # Eligibility reads may cross the admission deadline. Use one
                    # owning transaction observation for the decision and records.
                    recorded=self.now()
                    if not (payload["issued_at"]<=recorded<payload["expires_at"] and event[0]<=recorded<event[1]):
                        result="not-admissible"
                    else:
                        db.execute("UPDATE badges SET checked_in_at=? WHERE id=? AND checked_in_at IS NULL",(recorded,badge))
                        self.audit(db,p,scope,badge,CHECK,observed=recorded);result="confirmed"
            db.execute("INSERT INTO badge_scans VALUES(?,?,?,?,?,?,?,?)",(scan_id,scope.org_id,scope.event_id,p.actor_id,audit_badge,fingerprint,recorded if recorded is not None else self.now(),result))
            return result
