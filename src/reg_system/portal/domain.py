"""Self-owned attendee views and privacy/registration changes."""
from datetime import datetime,timezone
from lfc_foundation.values import format_timestamp,parse_id
from lfc_foundation.data import DataError
from ..domain import DomainError
from ..domain.model import label
from ..orders import Orders

STATUS={"pending":"Awaiting payment confirmation","confirmed":"Registration confirmed","expired":"Reservation expired","cancelled":"Order cancelled"}


class Portal:
    def __init__(self,authority,*,clock):
        self.auth,self.store,self.clock=authority,authority.store,clock
        # Read/cancel methods never call Staff provider or initiate payment.
        self.orders=Orders(self.store,authority,None,clock=clock)

    def now(self):return format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))

    @staticmethod
    def outcome(value):
        labels={"updated":"Profile updated","recorded":"Consent preference recorded","revision-conflict":"Information changed; refresh and retry",
                "pending":"Privacy request submitted for review","reviewed":"Privacy request reviewed; no export or deletion confirmed","conflict":"Conflicting request","cancelled":"Order cancelled",
                "payment-pending":"Payment outcome pending; cancellation unavailable","expired":"Order expired","confirmed":"Confirmed order requires separate approved change",
                "unchanged-or-stale":"No new change recorded","invalid-withdrawal":"No matching active consent to withdraw","denied":"Action denied"}
        return {"status":value,"status_label":labels.get(value,"Request processed")}

    def order_view(self,secret,token,client,scope,resource):
        order=self.orders.read(secret,token,client,scope,resource,include_payment=True,include_lines=True)
        if not order:return None
        payment=order["_receipt_payment"]
        state=order["state"]
        total=order["total_minor"]
        if payment is None:
            # Only a genuinely free order may be confirmed without an intent.
            if state=="confirmed" and total!=0:raise DataError("ORDER_RECEIPT_INTEGRITY","Inconsistent owning receipt.")
        else:
            payment_state,captured,refunded=payment
            coherent=total>0 and (
                (payment_state=="pending" and state=="pending" and captured==refunded==0)
                or (payment_state=="declined" and state=="cancelled" and captured==refunded==0)
                or (payment_state=="captured" and state=="confirmed" and captured==total and 0<=refunded<captured)
                or (payment_state=="refunded" and state=="confirmed" and captured==refunded==total))
            if not coherent:raise DataError("ORDER_RECEIPT_INTEGRITY","Inconsistent owning receipt.")
        payment_status=payment[0] if payment else ("not-required" if state=="confirmed" and total==0 else ("pending" if state=="pending" else "unavailable"))
        captured,refunded=(payment[1],payment[2]) if payment else (0,0)
        items=[dict(zip(("tier_id","label","quantity","subtotal_minor","discount_minor","total_minor"),row[1:],strict=True))
               for row in order["_receipt_lines"]]
        return {"order_id":resource,"status":state,"status_label":STATUS[state],"payment_status":payment_status,
                "receipt_available":state=="confirmed" and payment_status in ("not-required","captured","refunded"),
                "currency":"USD","captured_minor":captured,"refunded_minor":refunded,"net_paid_minor":captured-refunded,"subtotal_minor":order["subtotal_minor"],"discount_minor":order["discount_minor"],
                "tax_minor":order["tax_minor"],"fee_minor":order["fee_minor"],"total_minor":order["total_minor"],"items":items}

    def profile_view(self,secret,token,client,scope,resource):
        view=self.auth.read_profile(secret,token,client,scope,resource,include_revision=True)
        if not view:return None
        return {"attendee_id":resource,"display_name":view["display_name"],"retention_review_at":view["retention_review_at"],
                "revision":view["revision"],"status_label":"Profile information"}

    def change(self,secret,token,client,scope,resource,name,revision):
        label(name)
        p=self.auth.session_principal(secret,token,client)
        if not self.auth.read_profile(secret,token,client,scope,resource):return None
        with self.store.transaction() as db:
            self.auth.assert_live_session(p,secret,client)
            actual=db.execute("SELECT coalesce(max(revision),0) FROM profile_changes WHERE attendee_id=?",(resource,)).fetchone()[0]
            if actual!=revision:return self.outcome("revision-conflict")
            changed=db.execute("UPDATE attendees SET display_name=? WHERE id=? AND actor_id=? AND org_id=? AND event_id=?",(name,resource,p.actor_id,scope.org_id,scope.event_id))
            if changed.rowcount!=1:return None
            db.execute("INSERT INTO profile_changes VALUES(?,?,?,?)",(resource,actual+1,"display-name",self.now()))
            return self.outcome("updated")

    def consent(self,secret,token,client,scope,resource,body):
        p=self.auth.session_principal(secret,token,client)
        if not self.auth.read_profile(secret,token,client,scope,resource):return None
        result=self.auth.repo.consent(scope,resource,p.actor_id,body["purpose"],body["policy_version"],body["state"],self.now(),body["expected_revision"],guard=lambda:self.auth.assert_live_session(p,secret,client))
        return self.outcome(result)

    def privacy(self,secret,token,client,scope,resource,request_id,kind):
        p=self.auth.session_principal(secret,token,client);parse_id(request_id)
        if not self.auth.read_profile(secret,token,client,scope,resource):return None
        with self.store.transaction() as db:
            self.auth.assert_live_session(p,secret,client)
            old=db.execute("SELECT org_id,event_id,attendee_id,actor_id,kind,state FROM privacy_requests WHERE id=?",(request_id,)).fetchone()
            expected=(scope.org_id,scope.event_id,resource,p.actor_id,kind)
            if old:
                # A retry must reflect the owning request's current review
                # state, not claim new submission or fulfilment. Scope and
                # request kind must match before returning that state.
                return self.outcome(old[5] if tuple(old[:5])==expected else "conflict")
            db.execute("INSERT INTO privacy_requests VALUES(?,?,?,?,?,?,?,?)",(request_id,*expected,self.now(),"pending"))
            return self.outcome("pending")
