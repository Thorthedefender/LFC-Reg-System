"""Authoritative Reg verified settlement consumption and balanced owning ledger."""
from hashlib import sha256
from lfc_foundation.values import Money
from lfc_foundation.payments import Journal,PaymentScope
from ..domain import DomainError,verify_schema
from .events import verify


class Settlement:
    def __init__(self,store,public_key,*,profile):
        if profile!="test" or not verify_schema(store) or type(public_key) is not bytes or len(public_key)!=32:
            raise DomainError("TEST_SETTLEMENT_REQUIRED")
        self.store,self.public_key=store,public_key

    def ingest(self,signed):
        e=verify(signed,self.public_key)
        scope=(e["org_id"],e["event_id"],e["order_id"])
        with self.store.transaction() as db:
            old=db.execute("SELECT body,signature FROM settlement_events WHERE id=? OR request_id=?",(e["id"],e["request_id"])).fetchone()
            if old:return "replayed" if tuple(old)==(signed.body,signed.signature) else "conflict"
            row=db.execute("SELECT org_id,event_id,order_id,total_minor,captured_minor,refunded_minor,sequence,state,capture_request_id FROM payment_intents WHERE id=?",(e["payment_id"],)).fetchone()
            if not row or tuple(row[:3])!=scope:return "scope-conflict"
            if e["sequence"]!=row[6]+1:return "sequence-conflict"
            amount=e["amount_minor"];kind=e["kind"]
            if kind in ("capture","decline"):
                if row[7]!="pending" or e["request_id"]!=row[8] or e["sequence"]!=1 or (kind=="capture" and amount!=row[3]):
                    return "payment-conflict"
                if not db.execute("SELECT 1 FROM reg_orders WHERE id=? AND org_id=? AND event_id=? AND state='pending'",(e["order_id"],*scope[:2])).fetchone():
                    return "order-conflict"
                db.execute("UPDATE payment_intents SET captured_minor=?,sequence=1,state=? WHERE id=?",(amount,"captured" if kind=="capture" else "declined",e["payment_id"]))
                db.execute("UPDATE reg_orders SET state=? WHERE id=?",("confirmed" if kind=="capture" else "cancelled",e["order_id"]))
            else:
                refund=db.execute("SELECT payment_id,amount_minor,sequence,state FROM refund_requests WHERE id=?",(e["request_id"],)).fetchone()
                if row[7]!="captured" or not refund or tuple(refund)!=(e["payment_id"],amount,e["sequence"],"submitted") or amount>row[4]-row[5]:
                    return "refund-conflict"
                refunded=row[5]+amount
                db.execute("UPDATE payment_intents SET refunded_minor=?,sequence=?,state=? WHERE id=?",(refunded,e["sequence"],"refunded" if refunded==row[4] else "captured",e["payment_id"]))
                db.execute("UPDATE refund_requests SET state='settled' WHERE id=?",(e["request_id"],))
            db.execute("INSERT INTO settlement_events VALUES(?,?,?,?,?,?,?,?)",
                       (e["id"],e["request_id"],e["payment_id"],e["sequence"],kind,amount,signed.body,signed.signature))
            if kind!="decline":
                sign=1 if kind=="capture" else -1
                postings=(("synthetic_clearing",Money(sign*amount,"USD")),("synthetic_sales",Money(-sign*amount,"USD")))
                journal=Journal(e["id"],e["payment_id"],PaymentScope(*scope),kind,Money(amount,"USD"),postings)
                db.executemany("INSERT INTO ledger_postings VALUES(?,?,?)",((e["id"],account,money.amount_minor) for account,money in journal.postings))
            return "accepted"

    def reconcile(self,rail_events):
        local=dict(self.store.connection.execute("SELECT id,body FROM settlement_events").fetchall())
        observed={};duplicates=0;invalid=0
        for signed in rail_events:
            try:event=verify(signed,self.public_key)
            except DomainError:invalid+=1;continue
            if event["id"] in observed:duplicates+=1;continue
            observed[event["id"]]=signed.body
        missing=len(local.keys()-observed.keys());unexpected=len(observed.keys()-local.keys())
        mismatches=sum(local[id]!=observed[id] for id in local.keys()&observed.keys())
        imbalance=self.store.connection.execute("SELECT count(*) FROM (SELECT event_id,sum(amount_minor) AS amount,count(*) AS n FROM ledger_postings GROUP BY event_id HAVING amount!=0 OR n!=2)").fetchone()[0]
        lost=self.store.connection.execute("SELECT count(*) FROM settlement_events e WHERE kind!='decline' AND NOT EXISTS(SELECT 1 FROM ledger_postings p WHERE p.event_id=e.id)").fetchone()[0]
        posting_mismatch=0
        for event_id,kind,amount in self.store.connection.execute("SELECT id,kind,amount_minor FROM settlement_events"):
            postings=dict(self.store.connection.execute("SELECT account,amount_minor FROM ledger_postings WHERE event_id=?",(event_id,)).fetchall())
            sign=1 if kind=="capture" else -1
            expected={} if kind=="decline" else {"synthetic_clearing":sign*amount,"synthetic_sales":-sign*amount}
            if postings!=expected:posting_mismatch+=1
        return {"reconciled":not any((missing,unexpected,mismatches,invalid,duplicates,imbalance,lost,posting_mismatch)),
                "missing":missing,"unexpected":unexpected,"mismatches":mismatches,"invalid":invalid,"duplicates":duplicates,"unbalanced":imbalance,"missing_postings":lost,"posting_mismatch":posting_mismatch}
