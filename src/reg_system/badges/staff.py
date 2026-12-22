"""Scoped staff badge proof and owning grants."""
from dataclasses import dataclass
from lfc_foundation.identity import IdentityValidator,SubjectBinding,IdentityError
from lfc_foundation.permissions import ProviderPolicy,RequestScope,Resource
from lfc_foundation.values import parse_id
from ..domain import DomainError


@dataclass(frozen=True)
class BadgeDirectory:
    issuer:str
    subject:str
    actor:str
    def __post_init__(self):parse_id(self.subject);parse_id(self.actor)
    def resolve(self,issuer,subject):
        if (issuer,subject)==(self.issuer,self.subject):return SubjectBinding(self.actor,"staff",True)
        return None


class BadgeStaff:
    def __init__(self,trust,introspector,directory,grants,*,clock,profile):
        if profile!="test" or trust.realm!="staff" or not callable(getattr(directory,"resolve",None)):
            raise DomainError("TEST_BADGE_STAFF_REQUIRED")
        self.validator=IdentityValidator(trust,introspector,directory,clock=clock)
        self.policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"staff":trust.issuer})
        self.grants,self.clock=grants,clock

    def proof(self,token):
        try:return self.validator.authenticate(token)
        except IdentityError as exc:raise DomainError("BADGE_STAFF_DENIED") from exc

    def require(self,principal,scope,badge,action):
        resource=Resource("LFC-Reg-System","badge",scope.org_id,scope.event_id,badge)
        if not self.policy.evaluate(action,RequestScope(scope.org_id,scope.event_id),resource,principal,self.grants,now=int(self.clock())).allowed:
            raise DomainError("BADGE_STAFF_DENIED")
