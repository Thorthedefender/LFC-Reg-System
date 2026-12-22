"""Versioned ASCII QR-ready credential; audited Ed25519, no PII or payment fields."""
from base64 import urlsafe_b64encode,urlsafe_b64decode
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from lfc_foundation.values import encode_canonical,decode_canonical,parse_id,parse_timestamp
from lfc_foundation.security import SecretValue
from ..domain import DomainError

DOMAIN=b"LFC-Reg/test-badge/v1\0"


def b64(raw):return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64(value):
    if not value or not value.isascii() or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise DomainError("BADGE_INVALID")
    raw=urlsafe_b64decode(value+"="*((-len(value))%4))
    if b64(raw)!=value:raise DomainError("BADGE_INVALID")
    return raw


def validate(data,key_id):
    fields={"profile","version","badge_id","credential_id","org_id","event_id","revision","issued_at","expires_at","key_id"}
    if type(data) is not dict or set(data)!=fields or data["profile"]!="test" or type(data["version"]) is not int or data["version"]!=1 or data["key_id"]!=key_id:
        raise DomainError("BADGE_INVALID")
    for field in ("badge_id","credential_id","org_id","event_id"):parse_id(data[field])
    if type(data["revision"]) is not int or not 1<=data["revision"]<=10000 or parse_timestamp(data["issued_at"])>=parse_timestamp(data["expires_at"]):
        raise DomainError("BADGE_INVALID")
    return data


class BadgeCredential:
    def __init__(self,key:SecretValue,public:bytes,*,profile):
        if profile!="test" or type(key) is not SecretValue or len(key.reveal_bytes())!=32 or type(public) is not bytes or len(public)!=32:
            raise DomainError("TEST_BADGE_REQUIRED")
        self.private=Ed25519PrivateKey.from_private_bytes(key.reveal_bytes())
        if self.private.public_key().public_bytes_raw()!=public:raise DomainError("BADGE_KEY_MISMATCH")
        self.public=Ed25519PublicKey.from_public_bytes(public)
        self.key_id=sha256(public).hexdigest()

    def mint(self,data):
        raw=encode_canonical(validate(data,self.key_id))
        return "LFCB1."+b64(raw)+"."+b64(self.private.sign(DOMAIN+raw))

    def verify(self,token):
        try:
            if type(token) is not str or len(token)>2048:raise DomainError("BADGE_INVALID")
            prefix,body,signature=token.split(".")
            if prefix!="LFCB1":raise DomainError("BADGE_INVALID")
            raw=unb64(body);sig=unb64(signature)
            self.public.verify(sig,DOMAIN+raw)
            return validate(decode_canonical(raw),self.key_id)
        except (InvalidSignature,ValueError,TypeError) as exc:raise DomainError("BADGE_INVALID") from exc
