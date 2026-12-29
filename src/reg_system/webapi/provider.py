"""Strict test-only Registration API over owning domains."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
from time import time
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.values import format_timestamp,parse_timestamp
from lfc_foundation.permissions import ProviderPolicy,RequestScope,Resource
from ..domain import EventScope,DomainError,RegRepository,verify_schema
from ..identity import AttendeeAuthority
from ..identity.session import ANDROID_CLIENT,ANDROID_AUDIENCE
from ..catalog import CatalogSales
from ..orders import Orders
from ..payments import Checkout,Settlement,SyntheticRail
from ..badges import Badges
from ..badges.credential import BadgeCredential
from ..portal.domain import Portal

CLIENT="website-attendee"


FIELDS={
    "onboard": (), "session-open": (), "session-close": ("session",),
    "profile-current": ("session",),
    "recovery-begin": (), "recovery-complete": ("challenge",),
    "order-lines": ("session","order_id"),
    "profile-create": ("session","attendee_id","display_name"),
    "reserve": ("session","request_id","tier_id","quantity","discount_code"),
    "cart-create": ("session","cart_id"),
    "cart-add": ("session","cart_id","hold_id"),
    "cart-remove": ("session","cart_id","hold_id"),
    "checkout": ("session","cart_id","order_id"),
    "test-payment": ("session","order_id","payment_id"),
    "badge-issue": ("session","order_id","hold_id","slot"),
    "history": ("session",),
}


ANDROID_FIELDS={**FIELDS,"receipt":("session","order_id")}


class RegistrationProvider:
    def __init__(self,root:Path,trust,introspector,staff_client,*,profile,clock=time,
                 rail=None,settlement_key=None,badge_credential=None,client=CLIENT):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute() or trust.realm!="attendee":
            raise DomainError("TEST_REGISTRATION_REQUIRED")
        if rail is not None and (type(rail) is not SyntheticRail or type(settlement_key) is not bytes):
            raise DomainError("SYNTHETIC_PAYMENT_REQUIRED")
        if badge_credential is not None and type(badge_credential) is not BadgeCredential:
            raise DomainError("TEST_BADGE_REQUIRED")
        if client not in (CLIENT,ANDROID_CLIENT) or (client==ANDROID_CLIENT)!=(trust.audience==ANDROID_AUDIENCE):
            raise DomainError("REGISTRATION_CLIENT_AUDIENCE_DENIED")
        self.client=client
        self.root,self.trust,self.introspector,self.staff,self.clock=root,trust,introspector,staff_client,clock
        self.rail,self.settlement_key,self.badge=rail,settlement_key,badge_credential
        self.public_policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"attendee":trust.issuer})

    def now(self):
        return format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))

    def public(self,org,event):
        try:
            scope=EventScope(org,event)
            if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                sales=CatalogSales(store,None,self.staff,clock=self.clock)
                tiers=sales.public_catalog(scope)
                ref=RegRepository(store).event(scope)
                if not ref or not self.public_policy.evaluate("reg.catalog.public",RequestScope(org,event),
                    Resource("LFC-Reg-System","catalog",org,event,event,published=ref["state"]=="published"),now=int(self.clock())).allowed:
                    return 404,{"code":"NOT_FOUND"}
                if len(tiers)>500:return 503,{"code":"UNAVAILABLE"}
                return 200,{"org_id":org,"event_id":event,"as_of":self.now(),"tiers":tiers}
        except Exception:return 503,{"code":"UNAVAILABLE"}

    def invoke(self,token,org,event,command,body):
        fields=(ANDROID_FIELDS if self.client==ANDROID_CLIENT else FIELDS).get(command)
        if fields is None or type(body) is not dict or set(body)!=set(fields):
            return 400,{"code":"INVALID_REQUEST"}
        try:
            scope=EventScope(org,event)
            if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                authority=AttendeeAuthority(store,self.trust,self.introspector,clock=self.clock)
                if command=="onboard":
                    actor=authority.onboard(token)
                    return (200,{"state":"verified"}) if actor else (409,{"code":"UNAVAILABLE"})
                if command=="session-open":
                    session=authority.open_session(token,self.client)
                    return (200,{"session":session.secret,"expires_at_epoch":session.expires}) if session else (409,{"code":"SESSION_LIMIT"})
                if command=="recovery-begin":
                    state=authority.begin_recovery(token)
                    return (200,{"challenge":state}) if state else (409,{"code":"RECOVERY_LIMIT"})
                if command=="recovery-complete":
                    result=authority.complete_recovery(body["challenge"],token)
                    return (200,{"state":result}) if result=="recovered" else (403,{"code":"DENIED"})
                session=body["session"]
                p=authority.session_principal(session,token,self.client)
                if command=="session-close":
                    authority.close_session(session,token,self.client)
                    return 200,{"state":"closed"}
                args=(session,token,self.client,scope)
                repo=RegRepository(store)
                if command=="profile-current":
                    if "reg.attendee.read-self" not in p.scopes:return 403,{"code":"DENIED"}
                    row=store.connection.execute("SELECT id FROM attendees WHERE org_id=? AND event_id=? AND actor_id=?",
                                                 (scope.org_id,scope.event_id,p.actor_id)).fetchone()
                    if row is None:return 200,{"profile":None,"consents":[]}
                    view=Portal(authority,clock=self.clock).profile_view(*args,row[0])
                    if view is None:return 403,{"code":"DENIED"}
                    consents=store.connection.execute("SELECT h.purpose,h.policy_version,h.state,h.revision FROM consent_history h WHERE h.attendee_id=? "
                        "AND h.revision=(SELECT max(c.revision) FROM consent_history c WHERE c.attendee_id=h.attendee_id AND c.purpose=h.purpose) ORDER BY h.purpose",(row[0],)).fetchall()
                    return 200,{"profile":view,"consents":[dict(zip(("purpose","policy_version","state","revision"),r)) for r in consents]}
                if command=="profile-create":
                    if repo.refresh_event(scope,self.staff,self.now()) not in ("created","refreshed"):
                        return 503,{"code":"UNAVAILABLE"}
                    ref=repo.event(scope)
                    if not ref or ref["state"]!="published":return 409,{"code":"UNAVAILABLE"}
                    if "reg.attendee.read-self" not in p.scopes:return 403,{"code":"DENIED"}
                    existing=repo.profile(scope,body["attendee_id"],p.actor_id)
                    if existing is not None:
                        return 200,{"state":"created" if existing["display_name"]==body["display_name"] else "conflict"}
                    # Explicit development-only review schedule; not owner-approved retention.
                    review=format_timestamp(max(parse_timestamp(ref["ends_at"]),parse_timestamp(self.now()))+timedelta(days=90))
                    result=authority.create_profile(*args,body["attendee_id"],body["display_name"],review,self.now())
                else:
                    if "reg.order.read-self" not in p.scopes:return 403,{"code":"DENIED"}
                    result=self.order_operation(store,authority,p,scope,command,body,args)
                if result is None:return 404,{"code":"NOT_FOUND"}
                if type(result) is str:result={"state":result}
                if result.get("state")=="denied":return 403,{"code":"DENIED"}
                return 200,result
        except DomainError as exc:
            if "DENIED" in str(exc) or "VERIFICATION_REQUIRED" in str(exc):return 403,{"code":"DENIED"}
            return 409,{"code":"UNAVAILABLE"}
        except (DataError,RuntimeError):return 503,{"code":"UNAVAILABLE"}
        except (ValueError,TypeError,KeyError):return 400,{"code":"INVALID_REQUEST"}

    def order_operation(self,store,authority,principal,scope,command,body,args):
        orders=Orders(store,authority,self.staff,clock=self.clock)
        if command=="reserve":
            return CatalogSales(store,authority,self.staff,clock=self.clock).reserve(*args,body["request_id"],body["tier_id"],body["quantity"],body["discount_code"])
        if command=="cart-create":return orders.create_cart(*args,body["cart_id"])
        if command=="cart-add":return orders.add(*args,body["cart_id"],body["hold_id"])
        if command=="cart-remove":return orders.remove(*args,body["cart_id"],body["hold_id"])
        if command=="checkout":return orders.checkout(*args,body["cart_id"],body["order_id"])
        if command=="test-payment":
            if self.rail is None:return {"state":"payment-unavailable"}
            settlement=Settlement(store,self.settlement_key,profile="test")
            return Checkout(store,authority,settlement,self.rail,self.staff,clock=self.clock).pay(*args,body["order_id"],body["payment_id"])
        if command=="badge-issue":
            if self.badge is None:return {"state":"badge-unavailable"}
            # Attendee-only issue path; no staff authority is installed in this adapter.
            return Badges(store,authority,None,self.staff,self.badge,clock=self.clock).issue(*args,body["order_id"],body["hold_id"],body["slot"])
        if command=="receipt" and self.client==ANDROID_CLIENT:
            return Portal(authority,clock=self.clock).order_view(*args,body["order_id"])
        if command=="order-lines":
            order=orders.read(*args,body["order_id"])
            if order is None:return None
            rows=store.connection.execute("SELECT hold_id,quantity FROM order_lines WHERE order_id=? ORDER BY hold_id LIMIT 21",(body["order_id"],)).fetchall()
            if len(rows)>20:raise DomainError("ORDER_LIMIT")
            return {"order_id":body["order_id"],"state":order["state"],"lines":[{"hold_id":r[0],"quantity":r[1]} for r in rows]}
        if command=="history":
            # Select recent orders before applying the existing bounded view.
            # The UUID is a stable tie-breaker, not a creation timestamp.
            rows=store.connection.execute("SELECT id FROM reg_orders WHERE org_id=? AND event_id=? AND actor_id=? ORDER BY created_at DESC,id LIMIT 101",
                                          (scope.org_id,scope.event_id,principal.actor_id)).fetchall()
            return {"orders":[orders.read(*args,r[0]) for r in rows[:100]],"truncated":len(rows)>100}
        raise DomainError("INVALID_COMMAND")
