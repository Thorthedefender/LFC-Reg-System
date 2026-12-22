"""Strict attendee portal API dispatch: verified access/session and owning projection."""
from importlib.resources import files
import json
from time import time
from pathlib import Path
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.values import parse_id
from ..domain import EventScope,DomainError,verify_schema
from ..identity import AttendeeAuthority
from .domain import Portal


class PortalProvider:
    def __init__(self,root:Path,trust,introspector,*,profile,clock=time):
        if profile!="test" or not root.is_absolute() or trust.realm!="attendee":raise DomainError("TEST_PORTAL_REQUIRED")
        self.root,self.trust,self.introspector,self.clock=root,trust,introspector,clock
        self.contract=compile_contract(json.loads(files("reg_system.portal").joinpath("portal-v1.json").read_text()))

    def invoke(self,token,org,event,category,resource,action,body):
        operations={("orders","view"):"orderView",("orders","cancel"):"cancelOrder",("profiles","view"):"profileView",
                    ("profiles","change"):"changeProfile",("profiles","consent"):"changeConsent",("profiles","privacy"):"privacyRequest"}
        try:
            if (category,action) not in operations:return 404,{"code":"NOT_FOUND"}
            for item in (org,event,resource):parse_id(item)
            operation=self.contract.operation(operations[(category,action)])
            validate_payload(operation.request[1],body)
        except ValueError:return 400,{"code":"INVALID_REQUEST"}
        if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                authority=AttendeeAuthority(store,self.trust,self.introspector,clock=self.clock)
                portal=Portal(authority,clock=self.clock)
                scope=EventScope(org,event);args=(body["session"],token,body["client"],scope,resource)
                if category=="orders":
                    if action=="view":result=portal.order_view(*args)
                    else:
                        if not portal.order_view(*args):result=None
                        else:result=portal.outcome(portal.orders.cancel_pending(*args))
                elif action=="view":result=portal.profile_view(*args)
                elif action=="change":result=portal.change(*args,body["display_name"],body["expected_revision"])
                elif action=="consent":result=portal.consent(*args,body)
                else:result=portal.privacy(*args,body["request_id"],body["kind"])
                if result is None:return 404,{"code":"NOT_FOUND"}
                validate_payload(operation.responses["200"],result)
                return 200,result
        except DomainError:return 403,{"code":"DENIED"}
        except (DataError,ValueError):return 503,{"code":"UNAVAILABLE"}
