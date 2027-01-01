"""Scoped Reg counts and signed synthetic reconciliation without record-level exposure."""
from datetime import datetime,timezone
from importlib.resources import files
import json
from pathlib import Path
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.diagnostic import SqliteAudit,AuditRecord
from lfc_foundation.identity import IdentityError
from lfc_foundation.permissions import OwnerSummaryAuthority
from lfc_foundation.values import format_timestamp,new_id
from ..domain import EventScope,verify_schema
from ..payments.rail import SyntheticRail
from ..reporting.ledger import LedgerMetrics
from .. import VERSION


class OwnerSummaryProvider:
    def __init__(self,root,authority,rail,public_key,*,profile):
        if profile!="test" or type(authority) is not OwnerSummaryAuthority or authority.provider!="LFC-Reg-System" or not isinstance(root,Path) or not root.is_absolute() or type(rail) is not SyntheticRail or type(public_key) is not bytes or len(public_key)!=32:
            raise ValueError("Explicit owning test summary required")
        self.root,self.authority,self.rail,self.public=root,authority,rail,public_key
        self.contract=compile_contract(json.loads(files("reg_system.summary").joinpath("owner-summary-v1.json").read_text()))

    def summary(self,token,org,event):
        try:p=self.authority.require(token,org,event)
        except IdentityError:return 403,{"code":"DENIED"}
        if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            scope=EventScope(org,event)
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                metrics=LedgerMetrics(store,self.rail,self.public)
                observed=metrics.rail_snapshot(scope)
                with store.transaction() as db:
                    row=db.execute("SELECT state,revision FROM event_refs WHERE org_id=? AND event_id=?",(org,event)).fetchone()
                    if not row:return 404,{"code":"NOT_FOUND"}
                    def count(sql):return db.execute(sql,(org,event)).fetchone()[0]
                    stamp=format_timestamp(datetime.fromtimestamp(int(self.authority.clock()),timezone.utc))
                    result={"provider":"LFC-Reg-System","provider_version":VERSION,"contract_version":"1.0.0","org_id":org,"event_id":event,"as_of":stamp,"reference_state":row[0],"reference_revision":row[1],
                        "attendee_count":count("SELECT count(*) FROM attendees WHERE org_id=? AND event_id=?"),
                        "confirmed_orders":count("SELECT count(*) FROM reg_orders WHERE org_id=? AND event_id=? AND state='confirmed'"),
                        # Match owning order history/capacity at the same cutoff.
                        # An expired unpaid order is no longer pending, but an
                        # unresolved payment intent still holds its reservation.
                        "pending_orders":db.execute(
                            "SELECT count(*) FROM reg_orders o WHERE o.org_id=? AND o.event_id=? AND o.state='pending' "
                            "AND (o.expires_at>? OR EXISTS(SELECT 1 FROM payment_intents p WHERE p.order_id=o.id AND p.state='pending'))",
                            (org,event,stamp)).fetchone()[0],
                        "badge_count":count("SELECT count(*) FROM badges WHERE org_id=? AND event_id=?"),
                        "checked_in":count("SELECT count(*) FROM badges WHERE org_id=? AND event_id=? AND checked_in_at IS NOT NULL"),
                        "finance":metrics.metrics(scope,db,observed),"synthetic_only":True}
                    validate_payload(self.contract.operation("getOwnerSummary").responses["200"],result)
                    SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",self.authority.action,p.actor_id,org,event,event,new_id(),stamp,"allowed","AUTHORIZED"))
                    return 200,result
        except Exception:return 503,{"code":"UNAVAILABLE"}
