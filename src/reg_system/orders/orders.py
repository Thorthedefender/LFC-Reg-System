"""Reg-owned cart and order lifecycle; no real funds or external payment calls."""
from datetime import datetime,timezone
from time import time
from lfc_foundation.values import Money,parse_id,format_timestamp,parse_timestamp
from lfc_foundation.payments import round_ratio
from lfc_foundation.data import DataError
from lfc_foundation.permissions import RequestScope,Resource
from ..domain import DomainError,RegRepository

READ="reg.order.read-self"


class Orders:
    def __init__(self,store,attendee,staff_client,*,clock=time):
        self.store,self.attendee,self.staff,self.clock=store,attendee,staff_client,clock
        self.repo=RegRepository(store)

    def now(self):
        return format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))

    def _principal(self,secret,token,client):
        p=self.attendee.session_principal(secret,token,client)
        if READ not in p.scopes:raise DomainError("ORDER_PERMISSION_DENIED")
        return p

    def _cart(self,db,scope,cart_id,actor):
        return db.execute("SELECT state FROM carts WHERE id=? AND org_id=? AND event_id=? AND actor_id=?",
                          (cart_id,scope.org_id,scope.event_id,actor)).fetchone()

    def create_cart(self,secret,token,client,scope,cart_id):
        parse_id(cart_id);p=self._principal(secret,token,client)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            if not db.execute("SELECT 1 FROM attendees WHERE org_id=? AND event_id=? AND actor_id=?",(scope.org_id,scope.event_id,p.actor_id)).fetchone():
                return "ineligible"
            old=db.execute("SELECT org_id,event_id,actor_id,state FROM carts WHERE id=?",(cart_id,)).fetchone()
            if old:return "created" if tuple(old[:3])==(scope.org_id,scope.event_id,p.actor_id) else "conflict"
            db.execute("INSERT INTO carts VALUES(?,?,?,?,?)",(cart_id,scope.org_id,scope.event_id,p.actor_id,"open"))
            return "created"

    def add(self,secret,token,client,scope,cart_id,hold_id):
        p=self._principal(secret,token,client);parse_id(hold_id)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            if self._cart(db,scope,cart_id,p.actor_id)!=("open",):return "denied"
            hold=db.execute("SELECT expires_at,state FROM ticket_holds WHERE id=? AND org_id=? AND event_id=? AND actor_id=?",(hold_id,scope.org_id,scope.event_id,p.actor_id)).fetchone()
            if not hold or hold[1]!="held" or hold[0]<=self.now():return "hold-unavailable"
            item=db.execute("SELECT cart_id,active FROM cart_items WHERE hold_id=?",(hold_id,)).fetchone()
            if item:return "added" if item==(cart_id,1) else "conflict"
            if db.execute("SELECT count(*) FROM cart_items WHERE cart_id=? AND active=1",(cart_id,)).fetchone()[0]>=20:return "cart-full"
            db.execute("INSERT INTO cart_items VALUES(?,?,1)",(cart_id,hold_id))
            return "added"

    def remove(self,secret,token,client,scope,cart_id,hold_id):
        p=self._principal(secret,token,client)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            cart=self._cart(db,scope,cart_id,p.actor_id)
            if cart is None:return "denied"
            row=db.execute("SELECT i.active,h.state,EXISTS(SELECT 1 FROM order_lines l WHERE l.hold_id=h.id) "
                           "FROM cart_items i JOIN ticket_holds h ON h.id=i.hold_id "
                           "WHERE i.cart_id=? AND i.hold_id=? AND h.actor_id=? AND h.org_id=? AND h.event_id=?",
                           (cart_id,hold_id,p.actor_id,scope.org_id,scope.event_id)).fetchone()
            # Recover the exact committed removal before gating new writes.
            # A checked-out cart remains immutable; an already released,
            # inactive line not included in any order is a read-only receipt.
            if row==(0,"released",0):return "removed"
            if cart!=("open",):return "denied"
            if row!=(1,"held",0):return "not-found"
            db.execute("UPDATE cart_items SET active=0 WHERE cart_id=? AND hold_id=? AND active=1",(cart_id,hold_id))
            db.execute("UPDATE ticket_holds SET state='released' WHERE id=? AND actor_id=? AND org_id=? AND event_id=? AND state='held'",(hold_id,p.actor_id,scope.org_id,scope.event_id))
            return "removed"

    def _order(self,db,order_id,scope,actor,now,*,include_payment=False):
        # Order and payment are changed together by settlement. Observe both
        # in one statement so a receipt or expiry cannot mix two commits.
        row=db.execute(
            "SELECT o.cart_id,o.subtotal_minor,o.discount_minor,o.tax_minor,o.fee_minor,"
            "o.total_minor,o.policy_version,o.expires_at,o.state,"
            "p.state,p.captured_minor,p.refunded_minor,p.org_id,p.event_id,p.actor_id,p.total_minor FROM reg_orders o "
            "LEFT JOIN payment_intents p ON p.order_id=o.id "
            "WHERE o.id=? AND o.org_id=? AND o.event_id=? AND o.actor_id=?",
            (order_id,scope.org_id,scope.event_id,actor)).fetchone()
        if row is None:return None
        if include_payment and row[9] is not None and tuple(row[12:])!=(scope.org_id,scope.event_id,actor,row[5]):
            # Payment order_id alone does not establish a coherent owning
            # settlement. Never return another scope/actor's payment fields.
            raise DataError("ORDER_RECEIPT_INTEGRITY","Inconsistent owning receipt.")
        return self._order_projection(order_id,row[:12],now,include_payment=include_payment)

    @staticmethod
    def _order_projection(order_id,row,now,*,include_payment=False):
        keys=("cart_id","subtotal_minor","discount_minor","tax_minor","fee_minor","total_minor","policy_version","expires_at","state")
        result=dict(zip(keys,row[:9],strict=True))
        if result["state"]=="pending" and result["expires_at"]<=now and row[9]!="pending":
            result["state"]="expired"
        result.update(order_id=order_id,currency="USD")
        if include_payment:result["_receipt_payment"]=row[9:] if row[9] is not None else None
        return result

    def checkout(self,secret,token,client,scope,cart_id,order_id):
        p=self._principal(secret,token,client);parse_id(order_id);parse_id(cart_id)
        # An exact retry is a current owning observation, not permission
        # inherited from the initial external proof. Keep the local session
        # recheck, timestamp, and joined receipt in the same transaction.
        # Only new requests need the external Staff reference refresh.
        try:
            with self.store.transaction() as db:
                self.attendee.assert_live_session(p,secret,client)
                now=self.now()
                existing=self._order(db,order_id,scope,p.actor_id,now)
                if existing:return existing if existing["cart_id"]==cart_id else {"state":"conflict"}
        except DataError as exc:
            if isinstance(exc.__cause__,DomainError):raise exc.__cause__ from None
            raise
        if self.repo.refresh_event(scope,self.staff,now) not in ("created","refreshed"):
            return {"state":"event-unavailable"}
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            # The external reference and transaction wait can cross a hold
            # deadline. Use one owning observation after acquiring the lock.
            now=self.now()
            old=db.execute("SELECT cart_id,org_id,event_id,actor_id FROM reg_orders WHERE id=?",(order_id,)).fetchone()
            if old:
                return self._order(db,order_id,scope,p.actor_id,now) if tuple(old)==(cart_id,scope.org_id,scope.event_id,p.actor_id) else {"state":"conflict"}
            if self._cart(db,scope,cart_id,p.actor_id)!=("open",):return {"state":"cart-unavailable"}
            if db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()!=("published",):
                return {"state":"event-unavailable"}
            policy=db.execute("SELECT version,tax_bps,fee_minor FROM fee_policies WHERE org_id=? AND event_id=? ORDER BY version DESC LIMIT 1",(scope.org_id,scope.event_id)).fetchone()
            if not policy:return {"state":"policy-required"}
            lines=db.execute("SELECT h.id,h.tier_id,h.pool_id,h.quantity,h.discount_id,h.subtotal_minor,h.discount_minor,h.total_minor,h.expires_at,h.state,h.actor_id,h.org_id,h.event_id FROM cart_items i JOIN ticket_holds h ON h.id=i.hold_id WHERE i.cart_id=? AND i.active=1 ORDER BY h.id",(cart_id,)).fetchall()
            if not lines:return {"state":"empty"}
            if any(l[8]<=now or l[9]!="held" or tuple(l[10:])!=(p.actor_id,scope.org_id,scope.event_id) for l in lines):
                return {"state":"hold-unavailable"}
            subtotal=sum(l[5] for l in lines);discount=sum(l[6] for l in lines);net=sum(l[7] for l in lines)
            if subtotal-discount!=net:raise DomainError("ORDER_PRICE_INTEGRITY")
            tax=round_ratio(Money(net,"USD"),policy[1],10000).amount_minor
            total=Money(net+tax+policy[2],"USD").amount_minor
            expiry=min(l[8] for l in lines)
            state="confirmed" if total==0 else "pending"
            db.execute("INSERT INTO reg_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (order_id,cart_id,scope.org_id,scope.event_id,p.actor_id,subtotal,discount,tax,policy[2],total,policy[0],expiry,state,now))
            db.executemany("INSERT INTO order_lines VALUES(?,?,?,?,?,?,?,?,?)",
                ((order_id,*line[:8]) for line in lines))
            db.execute("UPDATE carts SET state='checked-out' WHERE id=?",(cart_id,))
            return self._order(db,order_id,scope,p.actor_id,now)

    def read(self,secret,token,client,scope,order_id,*,include_payment=False,include_lines=False):
        p=self._principal(secret,token,client)
        # Keep the scoped policy, order/payment projection and optional line
        # observations in one owning transaction. No external proof or
        # service refresh runs while the local store is locked.
        try:
            with self.store.transaction() as db:
                self.attendee.assert_live_session(p,secret,client)
                now=self.now()
                row=db.execute("SELECT actor_id FROM reg_orders WHERE id=? AND org_id=? AND event_id=?",(order_id,scope.org_id,scope.event_id)).fetchone()
                if not row:return None
                resource=Resource("LFC-Reg-System","order",scope.org_id,scope.event_id,order_id,owner_actor_id=row[0])
                decision=self.attendee.policy.evaluate(READ,RequestScope(scope.org_id,scope.event_id),resource,p,(),now=int(parse_timestamp(now).timestamp()))
                if not decision.allowed:return None
                order=self._order(db,order_id,scope,p.actor_id,now,include_payment=include_payment)
                if order is None:return None
                if include_lines:
                    rows=db.execute(
                        "SELECT l.hold_id,l.tier_id,t.name,l.quantity,l.subtotal_minor,l.discount_minor,l.total_minor "
                        "FROM order_lines l LEFT JOIN ticket_tiers t ON t.id=l.tier_id WHERE l.order_id=? "
                        "ORDER BY l.hold_id LIMIT 21",(order_id,)).fetchall()
                    if len(rows)>20 or any(r[2] is None for r in rows):raise DomainError("ORDER_LIMIT")
                    order["_receipt_lines"]=rows
                self.attendee.assert_live_session(p,secret,client)
                return order
        except DataError as exc:
            if isinstance(exc.__cause__,DomainError):raise exc.__cause__ from None
            raise

    def history(self,secret,token,client,scope):
        """Observe the bounded owning order history at one cutoff.
        Each returned order still passes the same scoped self-read policy;
        no network authentication occurs while holding the store transaction.
        """
        p=self._principal(secret,token,client)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            now=self.now()
            epoch=int(parse_timestamp(now).timestamp())
            rows=db.execute(
                "SELECT o.id,o.actor_id,o.cart_id,o.subtotal_minor,o.discount_minor,o.tax_minor,o.fee_minor,"
                "o.total_minor,o.policy_version,o.expires_at,o.state,"
                "p.state,p.captured_minor,p.refunded_minor FROM reg_orders o "
                "LEFT JOIN payment_intents p ON p.order_id=o.id "
                "WHERE o.org_id=? AND o.event_id=? AND o.actor_id=? "
                "ORDER BY o.created_at DESC,o.id LIMIT 101",
                (scope.org_id,scope.event_id,p.actor_id)).fetchall()
            result=[]
            for row in rows[:100]:
                resource=Resource("LFC-Reg-System","order",scope.org_id,scope.event_id,row[0],owner_actor_id=row[1])
                if not self.attendee.policy.evaluate(READ,RequestScope(scope.org_id,scope.event_id),resource,p,(),now=epoch).allowed:
                    break
                result.append(self._order_projection(row[0],row[2:],now))
            else:
                # Recheck local session/account state and expiry before returning.
                self.attendee.assert_live_session(p,secret,client)
                return {"orders":result,"truncated":len(rows)>100}
        # No partial list. Preserve the provider's explicit denial mapping
        # outside the transaction wrapper (which maps exceptions to DataError).
        raise DomainError("ORDER_PERMISSION_DENIED")

    def cancel_pending(self,secret,token,client,scope,order_id):
        p=self._principal(secret,token,client)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(p,secret,client)
            row=self._order(db,order_id,scope,p.actor_id,self.now())
            if not row:return "denied"
            if row["state"]!="pending":return row["state"]
            if db.execute("SELECT 1 FROM payment_intents WHERE order_id=? AND state='pending'",(order_id,)).fetchone():return "payment-pending"
            db.execute("UPDATE reg_orders SET state='cancelled' WHERE id=? AND state='pending'",(order_id,))
            return "cancelled"
