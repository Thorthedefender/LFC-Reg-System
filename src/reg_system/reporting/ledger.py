"""Scoped verified signed synthetic settlement and postings; no second ledger."""
from datetime import datetime,timezone
from lfc_foundation.values import format_timestamp
from ..domain import DomainError
from ..payments.events import SignedEvent,verify
from ..payments.rail import SyntheticRail

ACTION="reg.finance.read"
MAX_RECORDS=10000


class LedgerMetrics:
    """Owning internal reconciliation; caller must enforce scoped provider authority."""
    def __init__(self,store,rail,public_key):
        if type(rail) is not SyntheticRail or type(public_key) is not bytes or len(public_key)!=32:
            raise DomainError("TEST_REPORT_REQUIRED")
        self.store,self.rail,self.key=store,rail,public_key

    def rail_snapshot(self,scope):
        result={}
        events=self.rail.events()
        if len(events)>MAX_RECORDS:raise DomainError("REPORT_LIMIT")
        for signed in events:
            event=verify(signed,self.key)
            if (event["org_id"],event["event_id"])!=(scope.org_id,scope.event_id):continue
            if event["id"] in result:raise DomainError("REPORT_INTEGRITY")
            result[event["id"]]=(event,signed)
        return result

    def check_payment(self,db,scope,row,observed):
        payment,order,total,captured,refunded,sequence,state=row
        # A balanced signed ledger is not enough if its owning order's
        # scope, attendee, amount, or lifecycle no longer matches settlement.
        order_state={"pending":"pending","declined":"cancelled",
                     "captured":"confirmed","refunded":"confirmed"}.get(state)
        if order_state is None:return False
        linked=db.execute(
            "SELECT o.total_minor,o.state FROM payment_intents p JOIN reg_orders o "
            "ON o.id=p.order_id AND o.org_id=p.org_id AND o.event_id=p.event_id "
            "AND o.actor_id=p.actor_id WHERE p.id=? AND p.order_id=? AND p.org_id=? AND p.event_id=?",
            (payment,order,scope.org_id,scope.event_id)).fetchone()
        if linked is None or tuple(linked)!=(total,order_state):return False
        events=db.execute("SELECT id,kind,amount_minor,sequence,body,signature FROM settlement_events WHERE payment_id=? ORDER BY sequence LIMIT ?",
                          (payment,MAX_RECORDS+1)).fetchall()
        if len(events)>MAX_RECORDS:return False
        local={}
        cap=0;refund=0
        expected_kind="pending"
        for n,(event_id,kind,amount,seq,body,signature) in enumerate(events,1):
            signed=SignedEvent(body,signature)
            try:event=verify(signed,self.key)
            except DomainError:return False
            if (event["id"],event["kind"],event["amount_minor"],event["sequence"],event["payment_id"],event["order_id"],event["org_id"],event["event_id"])!=(event_id,kind,amount,seq,payment,order,scope.org_id,scope.event_id) or seq!=n:
                return False
            if n==1 and kind=="capture" and amount==total:cap=amount;expected_kind="captured"
            elif n==1 and kind=="decline" and amount==0:expected_kind="declined"
            elif kind=="refund" and expected_kind=="captured" and refund+amount<=cap:
                refund+=amount;expected_kind="refunded" if refund==cap else "captured"
            else:return False
            postings=dict(db.execute("SELECT account,amount_minor FROM ledger_postings WHERE event_id=?",(event_id,)).fetchall())
            expected={} if kind=="decline" else {"synthetic_clearing":amount if kind=="capture" else -amount,"synthetic_sales":-amount if kind=="capture" else amount}
            if postings!=expected:return False
            local[event_id]=(event,signed)
        remote={event_id:v for event_id,v in observed.items() if v[0]["payment_id"]==payment or v[0]["order_id"]==order}
        return (local==remote and (captured,refunded,sequence,state)==(cap,refund,len(events),expected_kind))

    def metrics(self,scope,db,observed):
        rows=db.execute("SELECT id,order_id,total_minor,captured_minor,refunded_minor,sequence,state FROM payment_intents "
                        "WHERE org_id=? AND event_id=? ORDER BY id LIMIT ?",(scope.org_id,scope.event_id,MAX_RECORDS+1)).fetchall()
        if len(rows)>MAX_RECORDS:raise DomainError("REPORT_LIMIT")
        known={row[0] for row in rows}
        mismatch=sum(not self.check_payment(db,scope,row,observed) for row in rows)
        mismatch+=sum(v[0]["payment_id"] not in known for v in observed.values())
        # A confirmation with a positive total but no scoped payment intent
        # has no row in the payment-first reconciliation loop. Count this
        # owning order discrepancy without treating free or pending orders
        # as failed payments, or synthesizing a payment record.
        mismatch+=db.execute(
            "SELECT count(*) FROM reg_orders o WHERE o.org_id=? AND o.event_id=? "
            "AND o.state='confirmed' AND o.total_minor>0 AND NOT EXISTS "
            "(SELECT 1 FROM payment_intents p WHERE p.order_id=o.id "
            "AND p.org_id=o.org_id AND p.event_id=o.event_id)",
            (scope.org_id,scope.event_id)).fetchone()[0]
        pending=sum(row[6]=="pending" for row in rows)
        pending_refunds=db.execute("SELECT count(*) FROM refund_requests WHERE org_id=? AND event_id=? AND state IN ('requested','approved','submitted')",(scope.org_id,scope.event_id)).fetchone()[0]
        captured=sum(row[3] for row in rows);refunded=sum(row[4] for row in rows)
        return {"captured_minor":captured,"refunded_minor":refunded,"net_minor":captured-refunded,"payment_count":len(rows),
                "pending_count":pending,"pending_refund_count":pending_refunds,"mismatch_count":mismatch,"reconciled":mismatch==0 and pending==0 and pending_refunds==0,"currency":"USD"}


class LedgerReport(LedgerMetrics):
    def __init__(self,desk,rail,public_key):
        super().__init__(desk.store,rail,public_key)
        self.desk=desk

    def now(self):
        return format_timestamp(datetime.fromtimestamp(self.desk.now(),tz=timezone.utc))

    def order(self,token,scope,order):
        p=self.desk.require(token,scope,ACTION,order,"financial-report")
        observed=self.rail_snapshot(scope)
        with self.store.transaction() as db:
            data=db.execute("SELECT total_minor,state FROM reg_orders WHERE id=? AND org_id=? AND event_id=?",(order,scope.org_id,scope.event_id)).fetchone()
            if not data:return None
            total,order_state=data
            row=db.execute("SELECT id,order_id,total_minor,captured_minor,refunded_minor,sequence,state FROM payment_intents WHERE order_id=? AND org_id=? AND event_id=?",
                           (order,scope.org_id,scope.event_id)).fetchone()
            state="not-required" if total==0 else "not-started";captured=refunded=0;verified=False;refund_pending=False
            if row:
                captured,refunded,state=row[3],row[4],row[6]
                verified=row[2]==total and self.check_payment(db,scope,row,observed)
                refund_pending=db.execute("SELECT 1 FROM refund_requests WHERE payment_id=? AND state IN ('requested','approved','submitted')",(row[0],)).fetchone() is not None
            if state not in ("pending","declined","captured","refunded","not-required","not-started"):raise DomainError("REPORT_INTEGRITY")
            eligible=verified and order_state=="confirmed" and state=="captured" and total>0 and captured==total and refunded==0 and not refund_pending
            self.desk.audit(db,p,scope,ACTION,order,outcome="allowed")
            return {"order_id":order,"order_state":order_state,"payment_state":state,"total_minor":total,
                    "captured_minor":captured,"refunded_minor":refunded,"currency":"USD","as_of":self.now(),
                    "verified":verified,"refund_pending":refund_pending,"nonrefunded_settlement":eligible}

    def summary(self,token,scope):
        p=self.desk.require(token,scope,ACTION,scope.event_id,"financial-report")
        observed=self.rail_snapshot(scope)
        with self.store.transaction() as db:
            result=self.metrics(scope,db,observed)
            self.desk.audit(db,p,scope,ACTION,scope.event_id,outcome="allowed")
            return {**result,"as_of":self.now()}
