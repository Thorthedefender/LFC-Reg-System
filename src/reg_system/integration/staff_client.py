"""Pinned Staff event contract over fixed verified HTTPS."""
from importlib.resources import files
import json
from hashlib import sha256
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.contracts import compile_contract,validate_payload,negotiate
from lfc_foundation.values import parse_id,parse_timestamp
from lfc_foundation.security import SecretValue,TlsClientPolicy
from ..domain.model import DomainError


class StaffEventClient:
    def __init__(self,origin,token_supplier,tls: TlsClientPolicy,*,profile: str):
        if profile!="test" or type(tls) is not TlsClientPolicy or not callable(token_supplier):
            raise DomainError("REFERENCE_TEST_PROFILE_REQUIRED")
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=2,base_delay=0.01,max_delay=0.02))
        self.token_supplier=token_supplier
        package=files("reg_system.integration")
        raw=package.joinpath("event-reference-v1.json").read_bytes()
        pin=json.loads(package.joinpath("staff-provider-pin.json").read_bytes())
        if sha256(raw).hexdigest()!=pin["contract_sha256"]:
            raise DomainError("REFERENCE_CONTRACT_MISMATCH")
        self.contract=compile_contract(json.loads(raw))
        negotiation=negotiate(self.contract,major=1,tested_versions=[pin["api_version"]],required_capabilities=["staff.event.reference"])
        if not negotiation["compatible"] or self.contract.provider!="LFC-Staff-System":
            raise DomainError("REFERENCE_CONTRACT_MISMATCH")

    def reference(self,scope):
        parse_id(scope.org_id);parse_id(scope.event_id)
        token=self.token_supplier()
        if type(token) is not SecretValue:
            raise DomainError("REFERENCE_TOKEN_UNAVAILABLE")
        try:
            result=self.client.request("GET",f"/internal/v1/orgs/{scope.org_id}/events/{scope.event_id}/reference",
                                         authorization="Bearer "+token.reveal_text(),timeout=3).value
            validate_payload(self.contract.operation("getEventReference").responses["200"],result)
        except (CommunicationError,ValueError) as exc:
            raise DomainError("REFERENCE_UNAVAILABLE") from exc
        if (result["org_id"],result["event_id"])!=(scope.org_id,scope.event_id) or parse_timestamp(result["starts_at"])>=parse_timestamp(result["ends_at"]):
            raise DomainError("REFERENCE_SCOPE_MISMATCH")
        return result
