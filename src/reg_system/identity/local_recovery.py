"""Separate TEST-only attendee account recovery, never an email/owner reset.

An authenticated current-password proof creates one high-entropy code for
the exact client. The caller stores it offline. Only its digest is stored;
a successful recovery consumes it and atomically revokes all account access.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from hmac import compare_digest
import secrets
from lfc_foundation.values import new_id
from lfc_foundation.security import SecretValue
from ..domain import DomainError
from .local_credentials import LocalAttendeeCredentials,_handle,_client,_digest,ISSUER
from .local_password import normalized,matches,SCHEME

RECOVERY_SECONDS=604800
_DOMAIN=b"LFC-REG-LOCAL-TEST-RECOVERY-V1\0"


def _code_digest(secret):
    if type(secret) is not SecretValue:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    try:raw=secret.reveal_text()
    except (ValueError,RuntimeError):raise DomainError("LOCAL_CREDENTIAL_DENIED") from None
    # Same canonical 256-bit token alphabet, but independent domain digest.
    _digest(raw)
    return sha256(_DOMAIN+raw.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class RecoveryCode:
    code:SecretValue=field(repr=False)
    client:str
    expires_at:int


class LocalAttendeeRecovery:
    def __init__(self,store,*,clock):
        self.local=LocalAttendeeCredentials(store,clock=clock)
        self.store=store

    def _now(self):
        value=self.local._now()
        if value>2**53-1-RECOVERY_SECONDS:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        return value

    @staticmethod
    def _event(db,actor,client,kind,now):
        db.execute("INSERT INTO attendee_local_recovery_events VALUES(?,?,?,?,?)",(new_id(),actor,client,kind,now))

    def issue(self,token,client,current):
        client=_client(client);_digest(token);current=normalized(current);now=self._now();result=None
        with self.store.transaction() as db:
            if self.local._budget(db,now):
                live=self.local._live(db,token,client,now)
                if live is not None:
                    actor,_,handle,generation,_,_=live
                    if self.local._password_actor(db,handle,current,now)==(actor,generation):
                        code=SecretValue(secrets.token_urlsafe(32).encode("ascii"));expires=now+RECOVERY_SECONDS
                        db.execute("""INSERT INTO attendee_local_recovery_codes VALUES(?,?,?,?,?,?,0)
                            ON CONFLICT(actor_id) DO UPDATE SET client=excluded.client,digest=excluded.digest,
                            generation=excluded.generation,issued_at=excluded.issued_at,expires_at=excluded.expires_at,consumed=0""",
                            (actor,client,_code_digest(code),generation,now,expires))
                        self._event(db,actor,client,"issued",now)
                        result=RecoveryCode(code,client,expires)
        if result is None:raise DomainError("LOCAL_CREDENTIAL_DENIED")
        return result

    def recover(self,handle,client,code,new):
        handle=_handle(handle);client=_client(client);digest=_code_digest(code);new=normalized(new);now=self._now();done=False
        with self.store.transaction() as db:
            if self.local._budget(db,now):
                row=self.local._row(db,handle)
                saved=None if row is None else db.execute(
                    "SELECT client,digest,generation,issued_at,expires_at,consumed FROM attendee_local_recovery_codes WHERE actor_id=?",(row[0],)).fetchone()
                equal=compare_digest(saved[1] if saved is not None else "0"*64,digest)
                if row is not None and saved is not None and equal:
                    actor,scheme,salt,verifier,_,_,_,state,generation,min_issued=row
                    if (scheme==SCHEME and state=="active" and saved[0]==client and saved[2]==generation and
                            min_issued<=saved[3]<=now<saved[4] and saved[5]==0 and
                            not matches(new,salt,verifier)):
                        if db.execute("UPDATE attendee_local_recovery_codes SET consumed=1 WHERE actor_id=? AND digest=? AND consumed=0",
                                      (actor,digest)).rowcount!=1:
                            raise DomainError("LOCAL_CREDENTIAL_DENIED")
                        self.local._replace_password(db,actor,new,now)
                        self._event(db,actor,client,"recovered",now);done=True
        if not done:raise DomainError("LOCAL_CREDENTIAL_DENIED")
