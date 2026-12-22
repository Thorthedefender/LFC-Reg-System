"""Actual Reg scoped staff operations provider; no direct Staff database access."""
from importlib.resources import files
import json
from time import time
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.values import parse_id
from ..domain import DomainError,EventScope,verify_schema
from ..identity.native_staff import StaffRouteProof,ANDROID_STAFF_ROUTE
from ..badges import Badges,BadgeStaff
from ..payments import Settlement,Refunds
from .domain import Desk
from ..reporting import LedgerReport
from ..reporting.privacy import PrivacyReview

OPS={"lookup":"lookupAttendee","adjust":"adjustRegistration","cancel-pending":"cancelPending","checkin":"checkIn","reissue":"reissueBadge",
     "finance":"financeSummary","settlement-status":"settlementStatus","reconciliation":"reconciliationSummary","privacy-queue":"privacyQueue","privacy-review":"privacyReview","refund-request":"requestRefund","refund-approve":"approveRefund","refund-execute":"executeRefund",
     "export-request":"requestExport","export-approve":"approveExport","export":"exportRoster"}


class DeskProvider:
    def __init__(self,root,trust,introspector,directory,grants,staff_client,credential,rail,settlement_public,*,profile,clock=time):
        if profile!="test" or not root.is_absolute() or trust.realm!="staff":raise DomainError("TEST_DESK_REQUIRED")
        proof=StaffRouteProof(trust,introspector);self.route=proof.route
        self.root,self.trust,self.introspector,self.directory,self.grants=root,trust,proof,directory,grants
        self.staff_client,self.credential,self.rail,self.public,self.clock=staff_client,credential,rail,settlement_public,clock
        self.contract=compile_contract(json.loads(files("reg_system.desk").joinpath("desk-v1.json").read_text()))

    def invoke(self,token,org,event,action,resource,body):
        try:
            for value in (org,event,resource):parse_id(value)
            if action not in OPS or (self.route==ANDROID_STAFF_ROUTE and action not in ("checkin","lookup","reissue")):return 404,{"code":"NOT_FOUND"}
            operation=self.contract.operation(OPS[action])
            validate_payload(operation.request[1],body)
        except ValueError:return 400,{"code":"INVALID_REQUEST"}
        if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        scope=EventScope(org,event)
        try:
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                desk=Desk(store,self.trust,self.introspector,self.directory,self.grants,clock=self.clock)
                if action=="lookup":result=desk.lookup(token,scope,resource)
                elif action=="adjust":result={"status":desk.adjust_name(token,scope,resource,body["display_name"],body["expected_revision"])}
                elif action=="cancel-pending":result={"status":desk.cancel_pending(token,scope,resource)}
                elif action=="finance":
                    if resource!=event:return 400,{"code":"INVALID_REQUEST"}
                    result=desk.finance(token,scope)
                elif action in ("settlement-status","reconciliation"):
                    report=LedgerReport(desk,self.rail,self.public)
                    if action=="settlement-status":result=report.order(token,scope,resource)
                    else:
                        if resource!=event:return 400,{"code":"INVALID_REQUEST"}
                        result=report.summary(token,scope)
                elif action in ("privacy-queue","privacy-review"):
                    review=PrivacyReview(desk)
                    if action=="privacy-queue":
                        if resource!=event:return 400,{"code":"INVALID_REQUEST"}
                        result=review.queue(token,scope)
                    else:result={"status":review.review(token,scope,resource,body["decision"])}
                elif action in ("checkin","reissue"):
                    staff=BadgeStaff(self.trust,self.introspector,self.directory,self.grants,clock=self.clock,profile="test")
                    badges=Badges(store,None,staff,self.staff_client,self.credential,clock=self.clock)
                    result={"status":badges.scan(token,scope,resource,body["credential"])} if action=="checkin" else badges.reissue(token,scope,resource,body["request_id"])
                elif action.startswith("refund-"):
                    refunds=Refunds(store,self.trust,self.introspector,self.directory,self.grants,Settlement(store,self.public,profile="test"),self.rail,clock=self.clock)
                    if action=="refund-request":result={"status":refunds.request(token,scope,body["payment_id"],resource,body["amount_minor"])}
                    elif action=="refund-approve":result={"status":refunds.approve(token,scope,resource)}
                    else:result={"status":refunds.execute(token,scope,resource)}
                elif action=="export-request":result={"status":desk.request_export(token,scope,resource)}
                elif action=="export-approve":result={"status":desk.approve_export(token,scope,resource)}
                else:result=desk.export(token,scope,resource)
                if result is None:return 404,{"code":"NOT_FOUND"}
                validate_payload(operation.responses["200"],result)
                return 200,result
        except DomainError:return 403,{"code":"DENIED"}
        except (DataError,ValueError):return 503,{"code":"UNAVAILABLE"}
