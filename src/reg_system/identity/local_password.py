"""Versioned password verifier for synthetic local attendee accounts only."""
from hmac import compare_digest
import secrets
import unicodedata
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from lfc_foundation.security import SecretValue,SecurityError
from ..domain import DomainError

SCHEME="argon2id-v1"
# Pinned cryptography implementation; modest-memory OWASP Argon2id profile.
# Physical Pi2 performance and production policy are independent gates.
MEMORY_KIB=19456
ITERATIONS=2
LANES=1
DUMMY_SALT=b"lfc-test-dummy!!"
# Only a small fixture blocklist. Production breached-password screening
# and real identity verification must be reviewed independently.
_BLOCKED=frozenset(("passwordpassword","123456789012345","letmeinletmeinletmein","qwertyqwertyqwerty"))


def normalized(value):
    if type(value) is not SecretValue:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    try:
        text=unicodedata.normalize("NFC",value.reveal_text())
        raw=text.encode("utf-8")
    except (ValueError,UnicodeError,SecurityError):raise DomainError("LOCAL_CREDENTIAL_DENIED") from None
    if (not 15<=len(text)<=128 or len(raw)>512 or any(unicodedata.category(ch) in ("Cc","Cs") for ch in text)
            or text.casefold() in _BLOCKED):
        raise DomainError("LOCAL_CREDENTIAL_DENIED")
    return raw


def derive(password,salt):
    if type(password) is not bytes or not 1<=len(password)<=512 or type(salt) is not bytes or len(salt)!=16:
        raise DomainError("LOCAL_CREDENTIAL_DENIED")
    try:return Argon2id(salt=salt,length=32,iterations=ITERATIONS,lanes=LANES,memory_cost=MEMORY_KIB).derive(password)
    except Exception:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE") from None


def fresh(password):
    salt=secrets.token_bytes(16)
    return salt,derive(password,salt)


def matches(password,salt,expected):
    if type(expected) is not bytes or len(expected)!=32:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
    return compare_digest(derive(password,salt),expected)
