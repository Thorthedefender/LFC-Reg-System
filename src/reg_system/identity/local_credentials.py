"""Reg-owned private synthetic attendee account creation and login.

No staff roles, real email verification, public route or
production credential issuer. Passwords and access secrets are never
persisted or logged; only versioned password verifiers and token hashes.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from time import time
import re,secrets

from lfc_foundation.identity import TrustPolicy
from lfc_foundation.values import new_id
from ..domain import DomainError,verify_schema
from .local_password import SCHEME,DUMMY_SALT,normalized,fresh,matches

ISSUER="https://reg-local-account.synthetic.invalid"
AUDIENCES={"website-attendee":"lfc-reg-api","android-attendee":"lfc-reg-android-api"}
SCOPES="reg.attendee.read-self reg.order.read-self"
ACCESS_SECONDS=1600
WINDOW_SECONDS=60
MAX_WINDOW=20
MAX_FAILURES=5
LOCK_SECONDS=120
MAX_ACCOUNTS=128
MAX_ACTIVE=8
_HANDLE=re.compile(r"test-[a-z0-9][a-z0-9._-]{2,31}")
_TOKEN=re.compile(r"[A-Za-z0-9_-]{43}")


def _handle(value):
    if type(value) is not str or not value.isascii() or not _HANDLE.fullmatch(value.lower()):
        raise DomainError("LOCAL_CREDENTIAL_DENIED")
    return value.lower()


def _client(value):
    if type(value) is not str or value not in AUDIENCES:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    return value


def _digest(token):
    if type(token) is not str or not _TOKEN.fullmatch(token):raise DomainError("LOCAL_CREDENTIAL_DENIED")
    return sha256(token.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class LocalAccess:
    token:str=field(repr=False)
    client:str
    expires_at:int


class LocalIntrospector:
    """One issuer and one exact audience, not a caller-selected scope."""
    def __init__(self,credentials,client):
        self.credentials=credentials;self.client=_client(client)
    def inspect(self,token):
        return self.credentials.inspect(token,self.client)


class LocalAttendeeCredentials:
    def __init__(self,store,*,clock=time):
        if store.config.profile!="test" or not verify_schema(store):
            raise DomainError("REG_TEST_STORE_REQUIRED")
        self.store,self.clock=store,clock

    def _now(self):
        try:now=int(self.clock())
        except (ValueError,TypeError,OverflowError):raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE") from None
        if not 0<=now<=2**53-1-ACCESS_SECONDS:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        return now

    def trust(self,client):
        return TrustPolicy(ISSUER,AUDIENCES[_client(client)],"attendee",max_access_seconds=ACCESS_SECONDS)

    def introspector(self,client):
        return LocalIntrospector(self,client)

    @staticmethod
    def _event(db,actor,kind,now):
        db.execute("INSERT INTO attendee_local_events VALUES(?,?,?,?)",(new_id(),actor,kind,now))

    @staticmethod
    def _budget(db,now):
        row=db.execute("SELECT started_at,attempts FROM attendee_local_budget WHERE id=1").fetchone()
        if row is None:
            db.execute("INSERT INTO attendee_local_budget VALUES(1,?,1)",(now,));return True
        start,count=row
        if now<start:return False
        if now-start>=WINDOW_SECONDS:
            db.execute("UPDATE attendee_local_budget SET started_at=?,attempts=1 WHERE id=1",(now,));return True
        if count>=MAX_WINDOW:return False
        db.execute("UPDATE attendee_local_budget SET attempts=attempts+1 WHERE id=1");return True

    @staticmethod
    def _row(db,handle):
        return db.execute("""SELECT c.actor_id,c.scheme,c.salt,c.verifier,c.failures,c.locked_until,
            a.subject,a.state,a.generation,a.min_issued_at
            FROM attendee_local_credentials c JOIN attendee_accounts a ON a.actor_id=c.actor_id
            WHERE c.handle=? AND a.issuer=?""",(handle,ISSUER)).fetchone()

    def create(self,handle,password):
        handle=_handle(handle);password=normalized(password);actor=None;now=self._now()
        with self.store.transaction() as db:
            if self._budget(db,now):
                # Same expensive derivation for a duplicate, no account enumeration
                # detail or arbitrary external issuer/account link.
                salt,verifier=fresh(password)
                count=db.execute("SELECT count(*) FROM attendee_local_credentials").fetchone()[0]
                if count<MAX_ACCOUNTS and self._row(db,handle) is None:
                    actor=new_id();subject=new_id()
                    db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(actor,ISSUER,subject,"active",0,now))
                    db.execute("INSERT INTO attendee_identity_events VALUES(?,?,?,?)",(new_id(),actor,"verified",now))
                    db.execute("INSERT INTO attendee_local_credentials VALUES(?,?,?,?,?,?,?)",(actor,handle,SCHEME,salt,verifier,0,0))
                    self._event(db,actor,"created",now)
        if actor is None:raise DomainError("LOCAL_CREDENTIAL_DENIED")
        return actor

    def _password_actor(self,db,handle,password,now):
        row=self._row(db,handle)
        if row is None:
            matches(password,DUMMY_SALT,b"\0"*32)
            return None
        actor,scheme,salt,verifier,failures,locked,subject,state,generation,min_issued=row
        if scheme!=SCHEME:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        correct=matches(password,salt,verifier)
        if state!="active" or now<locked or now<min_issued:return None
        if not correct:
            failures=(0 if locked else failures)+1
            lock=now+LOCK_SECONDS if failures==MAX_FAILURES else 0
            db.execute("UPDATE attendee_local_credentials SET failures=?,locked_until=? WHERE actor_id=?",(failures,lock,actor))
            return None
        db.execute("UPDATE attendee_local_credentials SET failures=0,locked_until=0 WHERE actor_id=?",(actor,))
        return actor,generation

    def login(self,handle,password,client):
        handle=_handle(handle);password=normalized(password);client=_client(client);now=self._now();access=None
        with self.store.transaction() as db:
            if self._budget(db,now):
                authenticated=self._password_actor(db,handle,password,now)
                if authenticated:
                    actor,generation=authenticated
                    # Expired proof hashes are operational, not the append-only event log.
                    db.execute("DELETE FROM attendee_local_access WHERE expires_at<=?",(now,))
                    count=db.execute("SELECT count(*) FROM attendee_local_access WHERE actor_id=? AND revoked=0 AND expires_at>?",(actor,now)).fetchone()[0]
                    if count<MAX_ACTIVE:
                        token=secrets.token_urlsafe(32);expires=now+ACCESS_SECONDS
                        db.execute("INSERT INTO attendee_local_access VALUES(?,?,?,?,?,?,0)",(_digest(token),actor,client,generation,now,expires))
                        self._event(db,actor,"login",now)
                        access=LocalAccess(token,client,expires)
        if access is None:raise DomainError("LOCAL_CREDENTIAL_DENIED")
        return access

    @staticmethod
    def _live(db,token,client,now):
        row=db.execute("""SELECT p.actor_id,a.subject,c.handle,p.generation,p.issued_at,p.expires_at
            FROM attendee_local_access p JOIN attendee_accounts a ON a.actor_id=p.actor_id
            JOIN attendee_local_credentials c ON c.actor_id=p.actor_id
            WHERE p.digest=? AND p.client=? AND p.revoked=0 AND p.issued_at<=? AND p.expires_at>?
            AND a.issuer=? AND a.state='active' AND a.generation=p.generation AND p.issued_at>=a.min_issued_at""",
            (_digest(token),client,now,now,ISSUER)).fetchone()
        return row

    def inspect(self,token,client):
        try:
            client=_client(client);row=self._live(self.store.connection,token,client,self._now())
        except DomainError:return {"active":False}
        if row is None:return {"active":False}
        _,subject,_,_,issued,expires=row
        return {"active":True,"iss":ISSUER,"aud":AUDIENCES[client],"sub":subject,"token_type":"Bearer",
                "iat":issued,"exp":expires,"auth_time":issued,"scope":SCOPES,"lfc_account_verified":True}

    def account(self,token,client):
        client=_client(client);row=self._live(self.store.connection,token,client,self._now())
        if row is None:raise DomainError("LOCAL_CREDENTIAL_DENIED")
        return {"actor_id":row[0],"handle":row[2],"client":client,"expires_at":row[5]}

    def logout(self,token,client):
        client=_client(client);now=self._now();digest=_digest(token);logged_out=False
        with self.store.transaction() as db:
            row=self._live(db,token,client,now)
            if row is not None:
                actor=row[0]
                db.execute("UPDATE attendee_local_access SET revoked=1 WHERE digest=?",(digest,))
                # Existing provider sessions are client-scoped, not token-family
                # bound; invalidate that client's local sessions to prevent reuse.
                db.execute("UPDATE attendee_sessions SET revoked=1 WHERE actor_id=? AND client=?",(actor,client))
                self._event(db,actor,"logout",now);logged_out=True
        if not logged_out:raise DomainError("LOCAL_CREDENTIAL_DENIED")

    @staticmethod
    def _replace_password(db,actor,new,now):
        """Same generation/revocation boundary for every local password replacement."""
        salt,verifier=fresh(new)
        db.execute("UPDATE attendee_local_credentials SET salt=?,verifier=?,failures=0,locked_until=0 WHERE actor_id=?",(salt,verifier,actor))
        db.execute("UPDATE attendee_accounts SET generation=generation+1,min_issued_at=? WHERE actor_id=?",(now,actor))
        db.execute("UPDATE attendee_local_access SET revoked=1 WHERE actor_id=?",(actor,))
        db.execute("UPDATE attendee_sessions SET revoked=1 WHERE actor_id=?",(actor,))
        db.execute("UPDATE attendee_recoveries SET consumed=1 WHERE actor_id=?",(actor,))
        db.execute("UPDATE attendee_local_recovery_codes SET consumed=1 WHERE actor_id=?",(actor,))

    def change_password(self,token,client,current,new):
        client=_client(client);_digest(token);current=normalized(current);new=normalized(new);now=self._now();changed=False
        if current==new:raise DomainError("LOCAL_CREDENTIAL_DENIED")
        with self.store.transaction() as db:
            if self._budget(db,now):
                row=self._live(db,token,client,now)
                if row is not None:
                    actor,_,handle,_,_,_=row
                    proof=self._password_actor(db,handle,current,now)
                    if proof is not None and proof[0]==actor:
                        self._replace_password(db,actor,new,now)
                        self._event(db,actor,"password-changed",now);changed=True
        if not changed:raise DomainError("LOCAL_CREDENTIAL_DENIED")


class OwningStoreIntrospector:
    """Thread-independent test provider adapter over the same Reg-owned store."""
    def __init__(self,root,client,*,clock=time):
        from pathlib import Path
        if not isinstance(root,Path) or not root.is_absolute():raise DomainError("REG_TEST_STORE_REQUIRED")
        self.root,self.client,self.clock=root,_client(client),clock
    def inspect(self,token):
        from lfc_foundation.data import LocalStore,StoreConfig
        if not (self.root/"reg.sqlite3").is_file():return {"active":False}
        with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
            return LocalAttendeeCredentials(store,clock=self.clock).inspect(token,self.client)
