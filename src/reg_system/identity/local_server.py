"""Explicit private loopback HTTPS credential provider for synthetic accounts.

Never expose this issuer as a public listener, allow browser cross-origin
credential submission, or auto-initialize owning databases.
"""
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from time import time
import re
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import TlsServerPolicy,SecretValue
from lfc_foundation.values import decode_canonical,encode_canonical
from ..domain import DomainError
from .local_credentials import LocalAttendeeCredentials

PREFIX="/local-attendee/v1/"
FIELDS={
    "create":{"handle","password"},
    "login":{"handle","password","client"},
    "account":{"client"},
    "logout":{"client"},
    "change-password":{"client","current_password","new_password"},
}
UNAUTHENTICATED={"create","login"}
MAX_BODY=4096
_TOKEN=re.compile(r"Bearer ([A-Za-z0-9_-]{43})")


def _secret(value):
    if type(value) is not str:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    try:return SecretValue(value.encode("utf-8"))
    except (ValueError,UnicodeError,RuntimeError):raise DomainError("LOCAL_CREDENTIAL_DENIED") from None


class LocalCredentialProvider:
    def __init__(self,root:Path,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute():
            raise DomainError("REG_TEST_STORE_REQUIRED")
        self.root,self.clock=root,clock

    def invoke(self,command,body,token):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:
            return 400,{"code":"INVALID_REQUEST"}
        if (command in UNAUTHENTICATED)!=(token is None):return 403,{"code":"DENIED"}
        try:
            if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                local=LocalAttendeeCredentials(store,clock=self.clock)
                if command=="create":
                    local.create(body["handle"],_secret(body["password"]))
                    return 201,{"state":"created"}
                if command=="login":
                    grant=local.login(body["handle"],_secret(body["password"]),body["client"])
                    return 200,{"access_token":grant.token,"client":grant.client,"expires_at_epoch":grant.expires_at}
                if command=="account":return 200,local.account(token,body["client"])
                if command=="logout":
                    local.logout(token,body["client"]);return 200,{"state":"closed"}
                local.change_password(token,body["client"],_secret(body["current_password"]),_secret(body["new_password"]))
                return 200,{"state":"password-changed","login_required":True}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="LOCAL_CREDENTIAL_DENIED" else (503,{"code":"UNAVAILABLE"})
        except (DataError,ValueError,TypeError,RuntimeError,OSError):
            return 503,{"code":"UNAVAILABLE"}


class LocalCredentialServer(HTTPServer):
    # Single-threaded and bounded handshake/body timeout limits concurrent KDF
    # work on the TEST bench. Owning persistent rate budget is separate.
    def __init__(self,provider,tls,*,profile,port=0,recovery=None):
        if profile!="test" or type(provider) is not LocalCredentialProvider or type(tls) is not TlsServerPolicy:
            raise DomainError("REG_TEST_STORE_REQUIRED")
        if recovery is not None:
            from .local_recovery_server import LocalRecoveryProvider
            if type(recovery) is not LocalRecoveryProvider or recovery.root!=provider.root or recovery.clock is not provider.clock:
                raise DomainError("REG_TEST_STORE_REQUIRED")
        self.recovery=recovery
        self.provider,self.tls=provider,tls.context()
        super().__init__(("127.0.0.1",port),Handler)
        self.authority=f"127.0.0.1:{self.server_port}"

    def get_request(self):
        sock,address=super().get_request()
        sock.settimeout(4)
        try:return self.tls.wrap_socket(sock,server_side=True),address
        except BaseException:sock.close();raise

    def handle_error(self,request,client_address):pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass

    def respond(self,status,value):
        raw=encode_canonical(value)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Connection","close")
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(raw)
        self.close_connection=True

    def do_POST(self):
        if (self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[self.server.authority]
                or any(self.headers.get_all(k) is not None for k in ("Cookie","Origin","Referer","Forwarded","X-Forwarded-For","X-Forwarded-Proto","Sec-Fetch-Site","Sec-Fetch-Mode","Transfer-Encoding"))):
            return self.respond(403,{"code":"DENIED"})
        prefix,fields,unauthenticated,provider=PREFIX,FIELDS,UNAUTHENTICATED,self.server.provider
        if self.server.recovery is not None:
            from .local_recovery_server import PREFIX as RECOVERY_PREFIX,FIELDS as RECOVERY_FIELDS,UNAUTHENTICATED as RECOVERY_UNAUTHENTICATED
            if self.path.startswith(RECOVERY_PREFIX):
                prefix,fields,unauthenticated,provider=RECOVERY_PREFIX,RECOVERY_FIELDS,RECOVERY_UNAUTHENTICATED,self.server.recovery
        if not self.path.startswith(prefix) or self.path[len(prefix):] not in fields:
            return self.respond(404,{"code":"NOT_FOUND"})
        command=self.path[len(prefix):]
        headers=self.headers.get_all("Authorization",[])
        if command in unauthenticated:
            if headers:return self.respond(403,{"code":"DENIED"})
            token=None
        else:
            if len(headers)!=1 or not _TOKEN.fullmatch(headers[0]):return self.respond(403,{"code":"DENIED"})
            token=_TOKEN.fullmatch(headers[0]).group(1)
        if self.headers.get_all("Content-Type")!=["application/json"] or len(self.headers.get_all("Content-Length",[]))!=1:
            return self.respond(400,{"code":"INVALID_REQUEST"})
        try:
            length=self.headers["Content-Length"]
            if not re.fullmatch(r"[0-9]{1,4}",length) or not 1<=int(length)<=MAX_BODY:raise ValueError
            raw=self.rfile.read(int(length))
            if len(raw)!=int(length):raise ValueError
            value=decode_canonical(raw)
        except (ValueError,OSError):return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,result=provider.invoke(command,value,token)
        except Exception:status,result=503,{"code":"UNAVAILABLE"}
        self.respond(status,result)

    def do_GET(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_HEAD=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_GET

    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
