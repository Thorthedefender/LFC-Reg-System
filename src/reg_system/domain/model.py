from dataclasses import dataclass
from lfc_foundation.values import parse_id, parse_timestamp


class DomainError(ValueError):
    """Safe domain failure without SQL or supplied personal data."""


def identifier(value):
    try:
        return parse_id(value)
    except ValueError as exc:
        raise DomainError("INVALID_ID") from exc


def label(value):
    if type(value) is not str or not (1 <= len(value) <= 100) or value != value.strip() or any(ord(c) < 32 for c in value):
        raise DomainError("INVALID_LABEL")
    return value


def dates(start, end):
    try:
        if parse_timestamp(start) >= parse_timestamp(end):
            raise DomainError("INVALID_DATES")
    except ValueError as exc:
        raise DomainError("INVALID_DATES") from exc
    return start, end


@dataclass(frozen=True)
class EventScope:
    org_id: str
    event_id: str

    def __post_init__(self):
        identifier(self.org_id)
        identifier(self.event_id)
