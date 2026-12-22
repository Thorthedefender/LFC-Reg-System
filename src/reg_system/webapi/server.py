"""Explicit loopback TLS provider; no cookie, URL secret or logging."""
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,re
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import decode_canonical
from .provider import RegistrationProvider,ANDROID_CLIENT

PUBLIC=re.compile(r"/public/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/catalog")
PRIVATE=re.compile(r"/(attendee|android-attendee)/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/registration/([a-z-]{1,40})")


class RegistrationServer(HTTPServer):
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not RegistrationProvider or type(tls) is not TlsServerPolicy:
            raise ValueError("TEST_REGISTRATION_REQUIRED")
        self.provider=provider
        super().__init__(("127.0.0.1",port),Handler)
        try:self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:self.server_close();raise

    def get_request(self):
        sock,address=super().get_request();sock.settimeout(3);return sock,address


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass

    def respond(self,status,value):
        data=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(data)))
        self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(data)
        self.close_connection=True

    def do_GET(self):
        route=PUBLIC.fullmatch(self.path)
        if self.headers.get("Authorization") is not None or self.headers.get("Cookie") is not None:
            return self.respond(400,{"code":"CREDENTIALS_NOT_ACCEPTED"})
        if not route:return self.respond(404,{"code":"NOT_FOUND"})
        try:status,value=self.server.provider.public(*route.groups())
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)

    def do_POST(self):
        match=PRIVATE.fullmatch(self.path);header=self.headers.get("Authorization","")
        if not match:return self.respond(404,{"code":"NOT_FOUND"})
        expected="android-attendee" if self.server.provider.client==ANDROID_CLIENT else "attendee"
        if match.group(1)!=expected:return self.respond(404,{"code":"NOT_FOUND"})
        if len(self.headers.get_all("Authorization",[]))!=1 or not header.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        if self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Type")!="application/json" or len(self.headers.get_all("Content-Length",[]))!=1:
            return self.respond(400,{"code":"INVALID_REQUEST"})
        try:
            n=int(self.headers["Content-Length"])
            if not 0<n<=8192:raise ValueError
            raw=self.rfile.read(n)
            if len(raw)!=n:raise ValueError
            body=decode_canonical(raw)
        except (OSError,ValueError):return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,value=self.server.provider.invoke(header[7:],*match.groups()[1:],body)
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)

    def do_PUT(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_DELETE=do_PATCH=do_HEAD=do_PUT
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
