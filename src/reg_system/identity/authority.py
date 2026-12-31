"""Verified attendee identity, bounded opaque local sessions, recovery and scoped self-read."""
from time import time
import secrets

from lfc_foundation.config import Config
from lfc_foundation.identity import TrustPolicy,SubjectBinding,IdentityValidator,IdentityError,AuthorizationFlowStore
from lfc_foundation.permissions import ProviderPolicy,Resource,RequestScope
from lfc_foundation.values import new_id
from ..domain import DomainError,RegRepository,verify_schema
from .session import Session,CLIENTS,ANDROID_CLIENT,ANDROID_AUDIENCE,digest

READ_SELF="reg.attendee.read-self"


class Directory:
    def __init__(self,store):
        self.store=store
    def resolve(self,issuer,subject):
        row=self.store.connection.execute("SELECT actor_id,state FROM attendee_accounts WHERE issuer=? AND subject=?",(issuer,subject)).fetchone()
        return SubjectBinding(row[0],"attendee",row[1]=="active") if row else None


class BoundDirectory:
    def __init__(self,issuer,subject,actor):
        self.expected=(issuer,subject);self.actor=actor
    def resolve(self,issuer,subject):
        return SubjectBinding(self.actor,"attendee",True) if (issuer,subject)==self.expected else None


class SnapshotIntrospector:
    """Only trusted backend obtains this snapshot; prevents two introspection reads diverging."""
    def __init__(self,claims):
        self.claims=claims
    def inspect(self,_token):
        return self.claims


class AttendeeAuthority:
    def __init__(self,store,trust:TrustPolicy,introspector,*,clock=time):
        if not verify_schema(store) or trust.realm!="attendee" or store.config.profile!="test":
            raise DomainError("TEST_ATTENDEE_AUTHORITY_REQUIRED")
        self.store,self.trust,self.introspector,self.clock=store,trust,introspector,clock
        self.directory=Directory(store)
        self.policy=ProviderPolicy("LFC-Reg-System",trust.audience,{"attendee":trust.issuer})
        self.repo=RegRepository(store)

    def now(self):
        return int(self.clock())

    def flow(self,redirect_uri,*,clock=None):
        options={} if clock is None else {"clock":clock}
        # Callback proof/PKCE comes from Foundation; actual issuer code exchange remains external.
        return AuthorizationFlowStore(Config(profile="test"),self.trust.issuer,redirect_uri,**options)

    def _claims(self,token):
        try:
            from lfc_foundation.identity.claims import validate_token
            claims=self.introspector.inspect(validate_token(token))
            if type(claims) is not dict or claims.get("lfc_account_verified") is not True:
                raise DomainError("ACCOUNT_VERIFICATION_REQUIRED")
            if self.trust.audience==ANDROID_AUDIENCE and claims.get("aud") not in (ANDROID_AUDIENCE,[ANDROID_AUDIENCE]):
                raise DomainError("ANDROID_AUDIENCE_DENIED")
            return claims
        except DomainError:
            raise
        except Exception as exc:
            raise DomainError("IDENTITY_UNAVAILABLE") from exc

    def _proof(self,token,claims,directory):
        try:
            return IdentityValidator(self.trust,SnapshotIntrospector(claims),directory,clock=self.clock).authenticate(token)
        except IdentityError as exc:
            raise DomainError("ATTENDEE_AUTHENTICATION_DENIED") from exc

    def _account(self,principal):
        row=self.store.connection.execute("SELECT generation,min_issued_at,state FROM attendee_accounts WHERE actor_id=? AND issuer=? AND subject=?",
                                          (principal.actor_id,principal.issuer,principal.subject)).fetchone()
        if not row or row[2]!="active" or principal.issued_at<row[1]:
            raise DomainError("ACCOUNT_DENIED")
        return row

    def onboard(self,token):
        claims=self._claims(token)
        subject=claims.get("sub")
        existing=self.directory.resolve(self.trust.issuer,subject)
        if existing:
            principal=self._proof(token,claims,self.directory)
            self._account(principal)
            return principal.actor_id
        actor=new_id()
        principal=self._proof(token,claims,BoundDirectory(self.trust.issuer,subject,actor))
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",
                       (actor,principal.issuer,principal.subject,"active",0,principal.issued_at))
            self._event(db,actor,"verified")
        return actor

    def authenticate(self,token):
        claims=self._claims(token)
        principal=self._proof(token,claims,self.directory)
        self._account(principal)
        return principal

    def _event(self,db,actor,kind):
        db.execute("INSERT INTO attendee_identity_events VALUES(?,?,?,?)",(new_id(),actor,kind,self.now()))

    def open_session(self,token,client):
        if client not in CLIENTS or (client==ANDROID_CLIENT)!=(self.trust.audience==ANDROID_AUDIENCE):
            raise DomainError("CLIENT_DENIED")
        principal=self.authenticate(token)
        now=self.now();expires=min(principal.expires_at,now+300)
        secret=secrets.token_urlsafe(32)
        with self.store.transaction() as db:
            generation=self._account(principal)[0]
            count=db.execute("SELECT count(*) FROM attendee_sessions WHERE actor_id=? AND revoked=0 AND expires_at>? AND generation=?",(principal.actor_id,now,generation)).fetchone()[0]
            if count>=8:
                return None
            db.execute("INSERT INTO attendee_sessions VALUES(?,?,?,?,?,0)",(digest(secret),principal.actor_id,client,generation,expires))
            self._event(db,principal.actor_id,"session-opened")
        return Session(secret,client,expires)

    def session_principal(self,secret,token,client):
        if client not in CLIENTS or (client==ANDROID_CLIENT)!=(self.trust.audience==ANDROID_AUDIENCE):
            raise DomainError("CLIENT_DENIED")
        principal=self.authenticate(token)
        self.assert_live_session(principal,secret,client)
        return principal

    def assert_live_session(self,principal,secret,client):
        """Recheck local generation/revocation inside owning mutations without network calls."""
        generation=self._account(principal)[0]
        row=self.store.connection.execute("SELECT actor_id,client,generation,expires_at,revoked FROM attendee_sessions WHERE digest=?",(digest(secret),)).fetchone()
        if not row or tuple(row[:3])!=(principal.actor_id,client,generation) or min(row[3],principal.expires_at)<=self.now() or row[4]:
            raise DomainError("SESSION_DENIED")

    def close_session(self,secret,token,client):
        principal=self.session_principal(secret,token,client)
        with self.store.transaction() as db:
            db.execute("UPDATE attendee_sessions SET revoked=1 WHERE digest=? AND actor_id=?",(digest(secret),principal.actor_id))
            self._event(db,principal.actor_id,"session-closed")

    def begin_recovery(self,token):
        """After issuer verification, create bounded opaque local recovery handoff, never reset passwords."""
        principal=self.authenticate(token)
        state=secrets.token_urlsafe(32)
        with self.store.transaction() as db:
            active=db.execute("SELECT count(*) FROM attendee_recoveries WHERE actor_id=? AND consumed=0 AND expires_at>?",(principal.actor_id,self.now())).fetchone()[0]
            if active>=2:return None
            db.execute("INSERT INTO attendee_recoveries VALUES(?,?,?,?,0)",(digest(state),principal.actor_id,self.now(),self.now()+300))
            self._event(db,principal.actor_id,"recovery-started")
        return state

    def complete_recovery(self,state,token):
        """Requires independent issuer verified recovery evidence bound to exact challenge."""
        claims=self._claims(token)
        principal=self._proof(token,claims,self.directory)
        hashed=digest(state)
        if claims.get("lfc_recovery_verified") is not True or claims.get("lfc_recovery_challenge")!=hashed:
            raise DomainError("RECOVERY_DENIED")
        with self.store.transaction() as db:
            row=db.execute("SELECT actor_id,created_at,expires_at,consumed FROM attendee_recoveries WHERE digest=?",(hashed,)).fetchone()
            if (not row or row[0]!=principal.actor_id or row[3] or row[2]<=self.now() or
                    principal.issued_at<=row[1] or principal.issued_at<self._account(principal)[1]):
                return "denied"
            updated=db.execute("UPDATE attendee_recoveries SET consumed=1 WHERE digest=? AND consumed=0",(hashed,))
            if updated.rowcount!=1:return "denied"
            db.execute("UPDATE attendee_accounts SET generation=generation+1,min_issued_at=? WHERE actor_id=?",(principal.issued_at,principal.actor_id))
            db.execute("UPDATE attendee_sessions SET revoked=1 WHERE actor_id=?",(principal.actor_id,))
            # Revoke any other outstanding local recovery state, preserve history.
            db.execute("UPDATE attendee_recoveries SET consumed=1 WHERE actor_id=?",(principal.actor_id,))
            self._event(db,principal.actor_id,"recovered")
            return "recovered"

    def create_profile(self,secret,token,client,scope,attendee_id,display_name,review_at,now):
        principal=self.session_principal(secret,token,client)
        if READ_SELF not in principal.scopes:
            raise DomainError("ATTENDEE_PERMISSION_DENIED")
        # Trusted self-onboarding only, no caller-supplied actor ID; no external HTTP endpoint.
        return self.repo.create_profile(scope,attendee_id,principal.actor_id,display_name,review_at,now,guard=lambda:self.assert_live_session(principal,secret,client))

    def read_profile(self,secret,token,client,scope,attendee_id,*,include_revision=False):
        principal=self.session_principal(secret,token,client)
        row=self.store.connection.execute("SELECT actor_id FROM attendees WHERE org_id=? AND event_id=? AND id=?",(scope.org_id,scope.event_id,attendee_id)).fetchone()
        if not row:return None
        resource=Resource("LFC-Reg-System","attendee",scope.org_id,scope.event_id,attendee_id,owner_actor_id=row[0])
        decision=self.policy.evaluate(READ_SELF,RequestScope(scope.org_id,scope.event_id),resource,principal,(),now=self.now())
        return self.repo.profile(scope,attendee_id,principal.actor_id,include_revision=include_revision) if decision.allowed else None
