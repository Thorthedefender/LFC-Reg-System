"""Domain-separated audited Ed25519 settlement envelope, exact canonical values."""
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical,decode_canonical,parse_id,Money

from ..domain import DomainError

DOMAIN=b"LFC-Reg/synthetic-settlement/v1\0"


@dataclass(frozen=True)
class SignedEvent:
    body:bytes
    signature:bytes


def validate(event):
    fields={"schema_version","profile","id","request_id","payment_id","org_id","event_id","order_id","sequence","kind","amount_minor","currency"}
    if type(event) is not dict or set(event)!=fields or type(event["schema_version"]) is not int or event["schema_version"]!=1 or event["profile"]!="test":
        raise DomainError("SETTLEMENT_INVALID")
    for key in ("id","request_id","payment_id","org_id","event_id","order_id"):parse_id(event[key])
    if type(event["sequence"]) is not int or not 1<=event["sequence"]<=100000 or event["kind"] not in ("capture","decline","refund"):
        raise DomainError("SETTLEMENT_INVALID")
    money=Money(event["amount_minor"],event["currency"])
    if money.currency!="USD" or (event["kind"]=="decline" and money.amount_minor!=0) or (event["kind"]!="decline" and money.amount_minor<=0):
        raise DomainError("SETTLEMENT_INVALID")
    return event


def sign(event,key:SecretValue):
    body=encode_canonical(validate(event))
    if type(key) is not SecretValue or len(key.reveal_bytes())!=32:raise DomainError("SETTLEMENT_KEY_INVALID")
    return SignedEvent(body,Ed25519PrivateKey.from_private_bytes(key.reveal_bytes()).sign(DOMAIN+body))


def verify(signed:SignedEvent,key:bytes):
    if type(signed) is not SignedEvent or type(key) is not bytes or len(key)!=32 or type(signed.signature) is not bytes or len(signed.signature)!=64:
        raise DomainError("SETTLEMENT_SIGNATURE_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signed.signature,DOMAIN+signed.body)
        return validate(decode_canonical(signed.body))
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise DomainError("SETTLEMENT_SIGNATURE_INVALID") from exc
