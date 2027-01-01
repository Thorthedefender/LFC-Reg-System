"""Order-bound test checkout; unknown settlement retains allocation."""
from time import time
from datetime import datetime,timezone
from lfc_foundation.values import parse_id,format_timestamp
from ..domain import DomainError,RegRepository
from .rail import RailUnknown,SyntheticRail
from .settlement import Settlement


class Checkout:
    def __init__(self,store,attendee,settlement:Settlement,rail:SyntheticRail,staff_client,*,clock=time):
        if store.config.profile!="test" or type(settlement) is not Settlement or type(rail) is not SyntheticRail:
            raise DomainError("SYNTHETIC_CHECKOUT_ONLY")
        self.store,self.attendee,self.settlement,self.rail,self.clock=store,attendee,settlement,rail,clock
        self.staff,self.repo=staff_client,RegRepository(store)

    def pay(self,secret,token,client,scope,order_id,payment_id,*,fault="approve"):
        parse_id(order_id);parse_id(payment_id)
        p=self.attendee.session_principal(secret,token,client)
        if "reg.order.read-self" not in p.scopes:raise DomainError("ORDER_PERMISSION_DENIED")
        now=format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))
        prior=self.store.connection.execute("SELECT id,state FROM payment_intents WHERE order_id=? AND actor_id=? AND org_id=? AND event_id=?",(order_id,p.actor_id,scope.org_id,scope.event_id)).fetchone()
        if prior and prior[0]!=payment_id:return {"state":"conflict"}
        if prior and prior[1]=="pending":
            observed=self.rail.lookup(payment_id)
            if observed is not None:self.settlement.ingest(observed)
        fresh=True
        try:
            fresh=self.repo.refresh_event(scope,self.staff,now) in ("created","refreshed")
        except DomainError:fresh=False
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            # The Staff reference and transaction wait can cross the order
            # deadline or overlap a newer local event reference. Admission
            # uses the owning observation, not the pre-refresh timestamp.
            now=format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))
            fresh=fresh and db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()==("published",)
            order=db.execute("SELECT total_minor,state,expires_at FROM reg_orders WHERE id=? AND org_id=? AND event_id=? AND actor_id=?",(order_id,scope.org_id,scope.event_id,p.actor_id)).fetchone()
            if not order:return {"state":"denied"}
            prior=db.execute("SELECT id,state,total_minor FROM payment_intents WHERE order_id=?",(order_id,)).fetchone()
            if prior:
                if prior[0]!=payment_id:return {"state":"conflict"}
                if prior[1]!="pending":return {"state":prior[1],"payment_id":payment_id}
                if not fresh or order[2]<=now:return {"state":"pending","payment_id":payment_id}
            else:
                if not fresh or order[1]!="pending" or order[2]<=now or order[0]<=0:return {"state":"unavailable"}
                db.execute("INSERT INTO payment_intents VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (payment_id,scope.org_id,scope.event_id,order_id,p.actor_id,order[0],0,0,0,"pending",payment_id))
            request={"request_id":payment_id,"payment_id":payment_id,"org_id":scope.org_id,"event_id":scope.event_id,
                     "order_id":order_id,"sequence":1,"kind":"capture","amount_minor":order[0],"currency":"USD"}
        try:signed=self.rail.submit(request,fault=fault)
        except RailUnknown:return {"state":"pending","payment_id":payment_id}
        outcome=self.settlement.ingest(signed)
        if outcome not in ("accepted","replayed"):return {"state":"pending","payment_id":payment_id}
        state=self.store.connection.execute("SELECT state FROM payment_intents WHERE id=?",(payment_id,)).fetchone()[0]
        return {"state":state,"payment_id":payment_id}
