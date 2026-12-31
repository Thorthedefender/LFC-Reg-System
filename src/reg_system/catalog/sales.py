"""Exact-price test reservations; one owning transaction prevents overselling."""
from datetime import datetime,timezone,timedelta
from time import time
from lfc_foundation.values import Money,format_timestamp,parse_id,parse_timestamp
from lfc_foundation.data import DataError
from lfc_foundation.payments import round_ratio
from ..domain import DomainError,RegRepository

class CatalogSales:
    def __init__(self,store,attendee_authority,staff_client,*,clock=time):
        self.store,self.attendee,self.staff,self.clock=store,attendee_authority,staff_client,clock
        self.repo=RegRepository(store)

    def _timestamp(self):
        return format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))

    def _fresh(self,scope,now):
        result=self.repo.refresh_event(scope,self.staff,now)
        if result not in ("created","refreshed"):
            raise DomainError("EVENT_REFERENCE_CONFLICT")

    @staticmethod
    def _available(db,pool,now):
        row=db.execute("SELECT capacity FROM ticket_pools WHERE id=?",(pool,)).fetchone()
        if row is None:return 0
        reserved=db.execute("SELECT coalesce(sum(h.quantity),0) FROM ticket_holds h WHERE h.pool_id=? AND h.expires_at>? AND h.state='held' AND NOT EXISTS(SELECT 1 FROM order_lines l WHERE l.hold_id=h.id)",(pool,now)).fetchone()[0]
        ordered=db.execute("SELECT coalesce(sum(l.quantity),0) FROM order_lines l JOIN reg_orders o ON o.id=l.order_id WHERE l.pool_id=? AND (o.state='confirmed' OR (o.state='pending' AND (o.expires_at>? OR EXISTS(SELECT 1 FROM payment_intents p WHERE p.order_id=o.id AND p.state='pending'))))",(pool,now)).fetchone()[0]
        return max(0,row[0]-reserved-ordered)

    def public_catalog(self,scope):
        return self.public_catalog_observation(scope)[2]

    def public_catalog_observation(self,scope):
        self._fresh(scope,self._timestamp())
        # Staff refresh may take time. Observe the current sale window and all
        # pool quantities under one owning transaction, using one timestamp.
        # Do not hold the database while fetching the external reference.
        with self.store.transaction() as db:
            now=self._timestamp()
            ref=self.repo.event(scope)
            state=ref["state"] if ref is not None else None
            if state!="published":return state,now,[]
            rows=db.execute("SELECT id,pool_id,name,price_minor,sale_starts,sale_ends,eligibility FROM ticket_tiers WHERE org_id=? AND event_id=? AND sale_starts<=? AND sale_ends>? ORDER BY id LIMIT 501",(scope.org_id,scope.event_id,now,now)).fetchall()
            if len(rows)<=500:
                # One read per shared pool, no cross-request cache. The owning
                # reservation still rechecks all eligibility and capacity.
                remaining={}
                result=[]
                for r in rows:
                    pool=r[1]
                    if pool not in remaining:
                        remaining[pool]=self._available(db,pool,now)
                    result.append({"tier_id":r[0],"name":r[2],"price_minor":r[3],"currency":"USD",
                                   "remaining":remaining[pool],"eligibility":r[6]})
                return state,now,result
        # Keep the overflow denial distinct from transaction errors and do
        # not read any capacity for an incomplete catalog.
        raise DomainError("CATALOG_LIMIT")

    def reserve(self,secret,token,client,scope,request_id,tier_id,quantity,discount_code=None):
        principal=self.attendee.session_principal(secret,token,client)
        if "reg.order.read-self" not in principal.scopes:raise DomainError("ORDER_PERMISSION_DENIED")
        parse_id(request_id);parse_id(tier_id)
        if type(quantity) is not int or not 1<=quantity<=10 or (discount_code is not None and (type(discount_code) is not str or len(discount_code)>32)):
            raise DomainError("INVALID_RESERVATION")
        expected=(principal.actor_id,scope.org_id,scope.event_id,tier_id,quantity,discount_code)
        # Observe an already committed request without contacting Staff.
        # The local session recheck and receipt use the same owning snapshot.
        try:
            with self.store.transaction() as db:
                self.attendee.assert_live_session(principal,secret,client)
                now=self._timestamp()
                existing=self._existing_receipt(db,request_id,expected,now)
                if existing is not None:return existing
        except DataError as exc:
            if isinstance(exc.__cause__,DomainError):raise exc.__cause__ from None
            raise
        self._fresh(scope,now)
        with self.store.transaction() as db:
            self.attendee.assert_live_session(principal,secret,client)
            # Use the same post-refresh, locked time for sale eligibility,
            # capacity, discount expiry, and the hold's new deadline.
            now=self._timestamp()
            existing=self._existing_receipt(db,request_id,expected,now)
            if existing is not None:return existing
            event=db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            attendee=db.execute("SELECT id FROM attendees WHERE actor_id=? AND org_id=? AND event_id=?",(principal.actor_id,scope.org_id,scope.event_id)).fetchone()
            if not event or event[0]!="published" or not attendee:return {"status":"ineligible"}
            tier=db.execute("SELECT pool_id,price_minor,sale_starts,sale_ends,eligibility FROM ticket_tiers WHERE id=? AND org_id=? AND event_id=?",(tier_id,scope.org_id,scope.event_id)).fetchone()
            if not tier or not tier[2]<=now<tier[3]:return {"status":"not-for-sale"}
            if tier[4]=="terms-v1":
                terms=db.execute("SELECT state,policy_version FROM consent_history WHERE attendee_id=? AND purpose='registration-terms' ORDER BY revision DESC LIMIT 1",(attendee[0],)).fetchone()
                if terms!=("granted","fixture-v1"):return {"status":"ineligible"}
            if self._available(db,tier[0],now)<quantity:return {"status":"sold-out"}
            subtotal=Money(tier[1]*quantity,"USD")
            discount=Money(0,"USD")
            discount_id=None
            if discount_code is not None:
                deal=db.execute("SELECT id,kind,value,max_uses FROM ticket_discounts WHERE org_id=? AND event_id=? AND tier_id=? AND code=? AND sale_starts<=? AND sale_ends>?",
                                (scope.org_id,scope.event_id,tier_id,discount_code,now,now)).fetchone()
                if not deal:return {"status":"discount-unavailable"}
                uses=db.execute("SELECT count(*) FROM ticket_holds h WHERE h.discount_id=? AND h.state='held' AND h.expires_at>? AND NOT EXISTS(SELECT 1 FROM order_lines l WHERE l.hold_id=h.id)",(deal[0],now)).fetchone()[0]
                uses+=db.execute("SELECT count(*) FROM order_lines l JOIN reg_orders o ON o.id=l.order_id WHERE l.discount_id=? AND (o.state='confirmed' OR (o.state='pending' AND (o.expires_at>? OR EXISTS(SELECT 1 FROM payment_intents p WHERE p.order_id=o.id AND p.state='pending'))))",(deal[0],now)).fetchone()[0]
                if uses>=deal[3]:return {"status":"discount-unavailable"}
                discount=round_ratio(subtotal,deal[2],10000) if deal[1]=="basis-points" else Money(min(deal[2],subtotal.amount_minor),"USD")
                discount_id=deal[0]
            total=subtotal.amount_minor-discount.amount_minor
            expires=min(tier[3],format_timestamp(parse_timestamp(now)+timedelta(minutes=5)))
            db.execute("INSERT INTO ticket_holds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (request_id,scope.org_id,scope.event_id,principal.actor_id,tier_id,tier[0],quantity,discount_code,discount_id,subtotal.amount_minor,discount.amount_minor,total,expires,"held"))
            return self._receipt(request_id,(subtotal.amount_minor,discount.amount_minor,total,expires,"held"),now)

    @classmethod
    def _existing_receipt(cls,db,request_id,expected,now):
        # Hold details and conversion are one SQL observation.
        row=db.execute("SELECT h.actor_id,h.org_id,h.event_id,h.tier_id,h.quantity,h.discount_code,"
                       "h.subtotal_minor,h.discount_minor,h.total_minor,h.expires_at,h.state,"
                       "EXISTS(SELECT 1 FROM order_lines l WHERE l.hold_id=h.id) "
                       "FROM ticket_holds h WHERE h.id=?",(request_id,)).fetchone()
        if row is None:return None
        if tuple(row[:6])!=expected:return {"status":"conflict"}
        if row[11]:return {"status":"converted","reservation_id":request_id}
        return cls._receipt(request_id,row[6:11],now)

    @staticmethod
    def _receipt(request_id,fields,now):
        subtotal,discount,total,expires,state=fields
        return {"status":"held" if state=="held" and expires>now else "expired","reservation_id":request_id,
                "subtotal_minor":subtotal,"discount_minor":discount,"total_minor":total,"currency":"USD","expires_at":expires}
