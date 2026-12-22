"""Bounded signed bundle transport and queue lease wire profile."""
import re
from lfc_foundation.offline import DeviceScope,OfflineLease
from ..domain import DomainError
from .bundle import SignedBundle

CHUNK_BYTES=4000
MAX_BUNDLE=100000


def lease_from_wire(value):
    if type(value) is not dict or set(value)!={"id","scope","issued_at","expires_at","actions"} or type(value["scope"]) is not dict or set(value["scope"])!={"device_id","actor_id","organization_id","event_id"} or type(value["actions"]) is not list:
        raise DomainError("OFFLINE_WIRE_INVALID")
    return OfflineLease(value["id"],DeviceScope(**value["scope"]),value["issued_at"],value["expires_at"],tuple(value["actions"]))


def bundle_wire(bundle):
    if type(bundle) is not SignedBundle or not 1<=len(bundle.raw)<=MAX_BUNDLE or len(bundle.signature)!=64:
        raise DomainError("OFFLINE_WIRE_INVALID")
    return {"raw_chunks":[bundle.raw[i:i+CHUNK_BYTES].hex() for i in range(0,len(bundle.raw),CHUNK_BYTES)],
            "signature":bundle.signature.hex()}


def bundle_from_wire(value):
    if type(value) is not dict or set(value)!={"raw_chunks","signature"}:
        raise DomainError("OFFLINE_WIRE_INVALID")
    chunks=value["raw_chunks"];sig=value["signature"]
    if type(chunks) is not list or not 1<=len(chunks)<=MAX_BUNDLE//CHUNK_BYTES or type(sig) is not str or not re.fullmatch(r"[a-f0-9]{128}",sig):
        raise DomainError("OFFLINE_WIRE_INVALID")
    if any(type(c) is not str or not 2<=len(c)<=CHUNK_BYTES*2 or len(c)%2 or not re.fullmatch(r"[a-f0-9]+",c) for c in chunks):
        raise DomainError("OFFLINE_WIRE_INVALID")
    if any(len(c)!=CHUNK_BYTES*2 for c in chunks[:-1]):raise DomainError("OFFLINE_WIRE_INVALID")
    return SignedBundle(b"".join(bytes.fromhex(c) for c in chunks),bytes.fromhex(sig))
