"""Scoped staff catalog changes; Reg owns capacity and pricing."""
from dataclasses import dataclass
from datetime import datetime,timezone
from time import time
from lfc_foundation.identity import IdentityValidator,SubjectBinding,TrustPolicy,IdentityError
from lfc_foundation.permissions import ProviderPolicy,Resource,RequestScope,Grant
from lfc_foundation.diagnostic import AuditRecord,SqliteAudit
from lfc_foundation.values import new_id,parse_id,format_timestamp,MAX_MINOR
from ..domain import DomainError,verify_schema
from ..domain.model import label,dates

ACTION="reg.catalog.manage"
MAX_PRICE=100_000_000


@dataclass(frozen=True)
class CatalogStaffDirectory:
    issuer:str
    subject:str
    actor:str
    active:bool=True
    def __post_init__(self):
        parse_id(self.subject);parse_id(self.actor)
    def resolve(self,issuer,subject):
        if (issuer,subject)==(self.issuer,self.subject):
            return SubjectBinding(self.actor,"staff",self.active)
        return None


class CatalogAdmin:
    def __init__(self,store,trust:TrustPolicy,introspector,directory:CatalogStaffDirectory,grants:tuple[Grant,...],*,clock=time):
        if (not verify_schema(store) or trust.realm!="staff" or type(directory) is not CatalogStaffDirectory or
                type(grants) is not tuple or any(type(g) is not Grant or g.realm!="staff" or g.action!=ACTION for g in grants)):
            raise DomainError("TEST_CATALOG_ADMIN_REQUIRED")
        self.store,self.clock,self.grants=store,clock,grants
        self.validator=IdentityValidator(trust,introspector,directory,clock=clock)
        self.policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"staff":trust.issuer})

    def require(self,token,scope,resource_id):
        try:principal=self.validator.authenticate(token)
        except IdentityError as exc:raise DomainError("CATALOG_DENIED") from exc
        resource=Resource("LFC-Reg-System","catalog",scope.org_id,scope.event_id,resource_id)
        if not self.policy.evaluate(ACTION,RequestScope(scope.org_id,scope.event_id),resource,principal,self.grants,now=int(self.clock())).allowed:
            raise DomainError("CATALOG_DENIED")
        return principal

    def audit(self,db,principal,scope,resource):
        stamp=format_timestamp(datetime.fromtimestamp(int(self.clock()),tz=timezone.utc))
        SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",ACTION,principal.actor_id,
            scope.org_id,scope.event_id,resource,new_id(),stamp,"committed","DOMAIN_COMMITTED"))

    def pool(self,token,scope,pool_id,name,capacity):
        parse_id(pool_id);label(name)
        if type(capacity) is not int or not 1<=capacity<=100000:
            raise DomainError("INVALID_CAPACITY")
        principal=self.require(token,scope,pool_id)
        with self.store.transaction() as db:
            old=db.execute("SELECT org_id,event_id,name,capacity FROM ticket_pools WHERE id=?",(pool_id,)).fetchone()
            # Exact immutable acknowledgements do not reopen a closed event.
            if old and tuple(old)==(scope.org_id,scope.event_id,name,capacity):return "created"
            event=db.execute("SELECT state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            if not event or event[0]!="published":return "event-unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",(pool_id,scope.org_id,scope.event_id,name,capacity))
            self.audit(db,principal,scope,pool_id)
            return "created"

    def tier(self,token,scope,tier_id,pool_id,name,price,starts,ends,eligibility):
        parse_id(tier_id);parse_id(pool_id);label(name);dates(starts,ends)
        if type(price) is not int or not 0<=price<=MAX_PRICE or eligibility not in ("verified-attendee","terms-v1"):
            raise DomainError("INVALID_TIER")
        principal=self.require(token,scope,tier_id)
        with self.store.transaction() as db:
            values=(scope.org_id,scope.event_id,pool_id,name,price,starts,ends,eligibility)
            old=db.execute("SELECT org_id,event_id,pool_id,name,price_minor,sale_starts,sale_ends,eligibility FROM ticket_tiers WHERE id=?",(tier_id,)).fetchone()
            if old and tuple(old)==values:return "created"
            pool=db.execute("SELECT 1 FROM ticket_pools p JOIN event_refs e ON e.event_id=p.event_id AND e.org_id=p.org_id WHERE p.id=? AND p.org_id=? AND p.event_id=? AND e.state='published'",(pool_id,scope.org_id,scope.event_id)).fetchone()
            if not pool:return "pool-unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",(tier_id,*values))
            self.audit(db,principal,scope,tier_id)
            return "created"

    def discount(self,token,scope,discount_id,tier_id,code,kind,value,starts,ends,max_uses):
        parse_id(discount_id);parse_id(tier_id);dates(starts,ends)
        if (type(code) is not str or not code.isascii() or not code.isalnum() or not 4<=len(code)<=32 or code!=code.upper() or
                kind not in ("basis-points","fixed-minor") or type(value) is not int or
                not 0<value<=(10000 if kind=="basis-points" else MAX_PRICE) or type(max_uses) is not int or not 1<=max_uses<=100000):
            raise DomainError("INVALID_DISCOUNT")
        principal=self.require(token,scope,tier_id)
        with self.store.transaction() as db:
            if not db.execute("SELECT 1 FROM ticket_tiers WHERE id=? AND org_id=? AND event_id=?",(tier_id,scope.org_id,scope.event_id)).fetchone():
                return "tier-unavailable"
            values=(scope.org_id,scope.event_id,tier_id,code,kind,value,starts,ends,max_uses)
            old=db.execute("SELECT org_id,event_id,tier_id,code,kind,value,sale_starts,sale_ends,max_uses FROM ticket_discounts WHERE id=?",(discount_id,)).fetchone()
            # An exact immutable retry acknowledges a committed coupon even
            # after closure. New or changed coupons require a published event.
            if old and tuple(old)==values:return "created"
            if not db.execute("SELECT 1 FROM event_refs WHERE org_id=? AND event_id=? AND state='published'",(scope.org_id,scope.event_id)).fetchone():
                return "event-unavailable"
            if old:return "conflict"
            # A duplicate code in the same tier is an expected business
            # conflict, not a storage failure. Check under the insertion lock.
            if db.execute("SELECT 1 FROM ticket_discounts WHERE org_id=? AND event_id=? AND tier_id=? AND code=?",
                          (scope.org_id,scope.event_id,tier_id,code)).fetchone():
                return "conflict"
            db.execute("INSERT INTO ticket_discounts VALUES(?,?,?,?,?,?,?,?,?,?)",(discount_id,*values))
            self.audit(db,principal,scope,tier_id)
            return "created"

    def fee_policy(self,token,scope,version,tax_bps,fee_minor):
        # Explicit synthetic configuration only; no assumption about lawful jurisdictional tax.
        if any(type(v) is not int for v in (version,tax_bps,fee_minor)) or not 1<=version<=10000 or not 0<=tax_bps<=10000 or not 0<=fee_minor<=MAX_PRICE:
            raise DomainError("INVALID_FEE_POLICY")
        principal=self.require(token,scope,scope.event_id)
        with self.store.transaction() as db:
            old=db.execute("SELECT tax_bps,fee_minor FROM fee_policies WHERE org_id=? AND event_id=? AND version=?",(scope.org_id,scope.event_id,version)).fetchone()
            if old and old==(tax_bps,fee_minor):return "created"
            if not db.execute("SELECT 1 FROM event_refs WHERE org_id=? AND event_id=? AND state='published'",(scope.org_id,scope.event_id)).fetchone():return "event-unavailable"
            if old:return "conflict"
            previous=db.execute("SELECT coalesce(max(version),0) FROM fee_policies WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()[0]
            if version!=previous+1:return "revision-conflict"
            db.execute("INSERT INTO fee_policies VALUES(?,?,?,?,?)",(scope.org_id,scope.event_id,version,tax_bps,fee_minor))
            self.audit(db,principal,scope,scope.event_id)
            return "created"
