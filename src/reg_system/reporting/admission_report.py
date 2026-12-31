"""Local candidate for authorized Registration aggregate observation.

No HTTP route or consumer grant is added here. The existing owning Desk
permission check and audit remain the boundary for any future provider
exposure; ordinary badge-scanning permission does not authorize the report.
"""
from datetime import datetime,timezone
from lfc_foundation.values import format_timestamp
from ..domain import DomainError,EventScope
from .admissions import admission_metrics

ACTION="reg.registration.manage"

class AdmissionReport:
    def __init__(self,desk):
        self.desk,self.store=desk,desk.store

    def summary(self,token,scope):
        if type(scope) is not EventScope:raise DomainError("INVALID_SCOPE")
        principal=self.desk.require(token,scope,ACTION,scope.event_id,"registration")
        with self.store.transaction() as db:
            as_of=format_timestamp(datetime.fromtimestamp(self.desk.now(),tz=timezone.utc))
            report=admission_metrics(db,scope,as_of)
            self.desk.audit(db,principal,scope,ACTION,scope.event_id,outcome="allowed")
            return {"schema_version":1,"provider":"LFC-Reg-System","synthetic_only":True,
                    "observation":report}
