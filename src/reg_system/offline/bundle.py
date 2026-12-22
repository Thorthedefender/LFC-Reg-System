"""Signed minimal offline lease and dataset, separate from badge/payment signing domains."""
from dataclasses import dataclass
from hashlib import sha256
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from lfc_foundation.values import encode_canonical,decode_canonical,parse_id
from lfc_foundation.offline import DeviceScope,OfflineLease
from lfc_foundation.security import SecretValue
from ..domain import DomainError

DOMAIN=b"LFC-Reg/offline-admission-lease/test/v1\0"


@dataclass(frozen=True)
class SignedBundle:
    raw:bytes
    signature:bytes


def parse(raw):
    data=decode_canonical(raw)
    if type(data) is not dict or set(data)!={"schema_version","profile","lease","badges"} or type(data["schema_version"]) is not int or data["schema_version"]!=1 or data["profile"]!="test":
        raise DomainError("OFFLINE_BUNDLE_INVALID")
    l=data["lease"]
    if set(l)!={"id","scope","issued_at","expires_at","actions"} or set(l["scope"])!={"device_id","actor_id","organization_id","event_id"}:
        raise DomainError("OFFLINE_BUNDLE_INVALID")
    lease=OfflineLease(l["id"],DeviceScope(**l["scope"]),l["issued_at"],l["expires_at"],tuple(l["actions"]))
    badges=data["badges"]
    if type(badges) is not list or len(badges)>256:
        raise DomainError("OFFLINE_DATASET_LIMIT")
    seen=set()
    for row in badges:
        if type(row) is not dict or set(row)!={"badge_id","revision","token_sha256"}:
            raise DomainError("OFFLINE_BUNDLE_INVALID")
        parse_id(row["badge_id"])
        if row["badge_id"] in seen or type(row["revision"]) is not int or not 2<=row["revision"]<=20000 or row["revision"]%2 or type(row["token_sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",row["token_sha256"]):
            raise DomainError("OFFLINE_BUNDLE_INVALID")
        seen.add(row["badge_id"])
    return lease,badges


def sign_bundle(lease,badges,key:SecretValue):
    raw=encode_canonical({"schema_version":1,"profile":"test","lease":lease.wire(),"badges":badges})
    parse(raw)
    if type(key) is not SecretValue or len(key.reveal_bytes())!=32:raise DomainError("OFFLINE_KEY_INVALID")
    signature=Ed25519PrivateKey.from_private_bytes(key.reveal_bytes()).sign(DOMAIN+raw)
    return SignedBundle(raw,signature)


def verify_bundle(bundle,key):
    if type(bundle) is not SignedBundle or type(key) is not bytes or len(key)!=32:
        raise DomainError("OFFLINE_KEY_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(bundle.signature,DOMAIN+bundle.raw)
        return parse(bundle.raw)
    except (ValueError,InvalidSignature,TypeError,KeyError) as exc:raise DomainError("OFFLINE_BUNDLE_INVALID") from exc
