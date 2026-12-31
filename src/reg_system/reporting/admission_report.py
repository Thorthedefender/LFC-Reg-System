"""Local candidate for authorized Registration aggregate observation.

No HTTP route or consumer grant is added here. The existing owning Desk
permission check and audit remain the boundary for any future provider
exposure; ordinary badge-scanning permission does not authorize the report.
"""
from datetime import datetime,timezone
from importlib.resources import files
import json
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.values import format_timestamp
from ..domain import DomainError,EventScope
from .admissions import admission_metrics

ACTION="reg.registration.manage"
CANDIDATE_PATH="/staff/v1/orgs/{org_id}/events/{event_id}/admission-summary/{resource_id}"

def candidate_operation():
    raw=files("reg_system.reporting").joinpath("admission-observation-v1.json").read_text()
    contract=compile_contract(json.loads(raw))
    operation=contract.operation("admissionSummary")
    if (contract.provider!="LFC-Reg-System" or set(contract.operations)!={(CANDIDATE_PATH,"post")}
            or operation.security!=("staffBearer",) or operation.permissions!=(ACTION,)):
        raise DomainError("ADMISSION_CONTRACT_MISMATCH")
    return operation

class AdmissionReport:
    def __init__(self,desk):
        self.desk,self.store=desk,desk.store
        self.operation=candidate_operation()

    def summary(self,token,scope):
        if type(scope) is not EventScope:raise DomainError("INVALID_SCOPE")
        principal=self.desk.require(token,scope,ACTION,scope.event_id,"registration")
        with self.store.transaction() as db:
            as_of=format_timestamp(datetime.fromtimestamp(self.desk.now(),tz=timezone.utc))
            report=admission_metrics(db,scope,as_of)
            result={"schema_version":1,"provider":"LFC-Reg-System","synthetic_only":True,
                    "observation":report}
            validate_payload(self.operation.responses["200"],result)
            self.desk.audit(db,principal,scope,ACTION,scope.event_id,outcome="allowed")
            return result
