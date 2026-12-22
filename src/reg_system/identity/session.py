"""Opaque local session/recovery values; no plaintext secret persistence."""
from dataclasses import dataclass,field
from hashlib import sha256
from ..domain import DomainError

CLIENTS={"website-attendee","reference-test"}


def digest(secret):
    if type(secret) is not str or len(secret)!=43 or not secret.isascii():
        raise DomainError("SESSION_DENIED")
    return sha256(secret.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Session:
    secret: str=field(repr=False)
    client: str
    expires: int
