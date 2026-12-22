"""Scoped Registration catalog policy API backed by actual Reg owning persistence."""
from importlib.resources import files
from pathlib import Path
import json
from time import time
from lfc_foundation.contracts import compile_contract, validate_payload
from lfc_foundation.data import LocalStore, StoreConfig, DataError
from lfc_foundation.values import parse_id
from ..domain import EventScope,DomainError,verify_schema
from .admin import CatalogAdmin,CatalogStaffDirectory

OPERATIONS={"pools":"putPool","tiers":"putTier","discounts":"putDiscount"}


class CatalogPolicyProvider:
    def __init__(self,root:Path,trust,introspector,directory,grants,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute() or type(directory) is not CatalogStaffDirectory:
            raise DomainError("TEST_POLICY_PROVIDER_REQUIRED")
        self.root,self.trust,self.introspector,self.directory,self.grants,self.clock=root,trust,introspector,directory,grants,clock
        self.contract=compile_contract(json.loads(files("reg_system.catalog").joinpath("policy-v1.json").read_text()))

    def put(self,token,org,event,kind,resource,key,body):
        try:
            for value in (org,event,resource,key):parse_id(value)
            if key!=resource or kind not in OPERATIONS:return 400,{"code":"INVALID_KEY"}
            operation=self.contract.operation(OPERATIONS[kind])
            validate_payload(operation.request[1],body)
        except ValueError:
            return 400,{"code":"INVALID_REQUEST"}
        if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                admin=CatalogAdmin(store,self.trust,self.introspector,self.directory,self.grants,clock=self.clock)
                scope=EventScope(org,event)
                if kind=="pools":result=admin.pool(token,scope,resource,body["name"],body["capacity"])
                elif kind=="tiers":result=admin.tier(token,scope,resource,body["pool_id"],body["name"],body["price_minor"],body["sale_starts"],body["sale_ends"],body["eligibility"])
                else:result=admin.discount(token,scope,resource,body["tier_id"],body["code"],body["kind"],body["value"],body["sale_starts"],body["sale_ends"],body["max_uses"])
                if result!="created":return 409,{"code":"CONFLICT"}
                payload={"status":"created","resource_id":resource}
                validate_payload(operation.responses["200"],payload)
                return 200,payload
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="CATALOG_DENIED" else (400,{"code":"INVALID_REQUEST"})
        except DataError:
            # Do not disclose DB details. Caller may repeat exact immutable PUT.
            return 503,{"code":"UNAVAILABLE"}
