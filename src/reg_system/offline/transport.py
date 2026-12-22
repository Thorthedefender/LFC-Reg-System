"""Owning offline admission transport: scoped verified staff and actual local TLS."""
from pathlib import Path
from time import time
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,re
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.offline import QueueOperation,SyncUnavailable,OfflineError
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import decode_canonical,parse_id
from ..domain import DomainError,EventScope,verify_schema
from ..identity.native_staff import StaffRouteProof
from ..badges import Badges,BadgeStaff
from .provider import OfflineAdmission
from .wire import lease_from_wire,bundle_wire

ROUTE=re.compile(r"/(staff|android-staff)/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/offline/([a-f0-9-]{36})/(enroll|lease|sync|revoke)")
FIELDS={"enroll":set(),"lease":{"ttl"},"sync":{"lease","operation"},"revoke":set()}


class OfflineProvider:
    def __init__(self,root:Path,trust,introspector,directory,grants,staff_client,credential,sign_key,*,profile,clock=time):
        if profile!="test" or not root.is_absolute() or trust.realm!="staff":raise DomainError("OFFLINE_TEST_REQUIRED")
        proof=StaffRouteProof(trust,introspector);self.route=proof.route
        self.root,self.trust,self.introspector,self.directory,self.grants=root,trust,proof,directory,grants
        self.staff_client,self.credential,self.sign_key,self.clock=staff_client,credential,sign_key,clock

    def invoke(self,token,org,event,device,command,body):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:return 400,{"code":"INVALID_REQUEST"}
        try:
            scope=EventScope(org,event);parse_id(device)
            if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                staff=BadgeStaff(self.trust,self.introspector,self.directory,self.grants,clock=self.clock,profile="test")
                badges=Badges(store,None,staff,self.staff_client,self.credential,clock=self.clock)
                owner=OfflineAdmission(store,staff,self.staff_client,badges,self.sign_key,clock=self.clock,client=self.route)
                if command=="enroll":return 200,{"state":owner.enroll(token,scope,device)}
                if command=="revoke":return 200,{"state":owner.revoke(token,scope,device)}
                if command=="lease":
                    lease,bundle=owner.issue(token,scope,device,body["ttl"])
                    return 200,{"lease":lease.wire(),"bundle":bundle_wire(bundle)}
                lease=lease_from_wire(body["lease"]);operation=QueueOperation.from_wire(body["operation"])
                if (lease.scope.organization_id,lease.scope.event_id,lease.scope.device_id)!=(org,event,device) or operation.status!="pending":
                    return 400,{"code":"INVALID_REQUEST"}
                result=owner.sync_adapter(token,device).apply(lease,operation,now=0)
                return 200,{"operation_id":result.operation_id,"status":result.status,"code":result.code,"revision":result.revision}
        except SyncUnavailable:return 503,{"code":"UNAVAILABLE"}
        except DomainError:return 403,{"code":"DENIED"}
        except (OfflineError,ValueError,KeyError,TypeError):return 400,{"code":"INVALID_REQUEST"}
        except (DataError,RuntimeError):return 503,{"code":"UNAVAILABLE"}


class OfflineServer(HTTPServer):
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not OfflineProvider or type(tls) is not TlsServerPolicy:raise ValueError("TEST_OFFLINE_REQUIRED")
        self.provider=provider
        super().__init__(("127.0.0.1",port),Handler)
        try:self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:self.server_close();raise

    def get_request(self):
        sock,address=super().get_request();sock.settimeout(3);return sock,address


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,status,value):
        raw=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(raw)))
        self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(raw)
        self.close_connection=True

    def do_POST(self):
        match=ROUTE.fullmatch(self.path);auth=self.headers.get("Authorization","")
        if not match or match.group(1)!=self.server.provider.route:return self.respond(404,{"code":"NOT_FOUND"})
        if len(self.headers.get_all("Authorization",[]))!=1 or not auth.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        if self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Type")!="application/json" or len(self.headers.get_all("Content-Length",[]))!=1:
            return self.respond(400,{"code":"INVALID_REQUEST"})
        try:
            n=int(self.headers["Content-Length"])
            if not 0<n<=16384:raise ValueError
            raw=self.rfile.read(n)
            if len(raw)!=n:raise ValueError
            body=decode_canonical(raw)
        except (ValueError,OSError):return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,value=self.server.provider.invoke(auth[7:],*match.groups()[1:],body)
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)

    def do_GET(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_PUT=do_PATCH=do_DELETE=do_HEAD=do_GET
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
