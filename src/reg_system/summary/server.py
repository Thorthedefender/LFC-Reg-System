"""Dedicated literal-loopback test-only TLS aggregate read listener."""
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,re
from lfc_foundation.security import TlsServerPolicy
from .provider import OwnerSummaryProvider

ROUTE=re.compile(r"/internal/owner-summary/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})")


class OwnerSummaryServer(HTTPServer):
    def __init__(self,provider,tls,*,profile):
        if profile!="test" or type(provider) is not OwnerSummaryProvider or type(tls) is not TlsServerPolicy:raise ValueError("Explicit test TLS required")
        self.provider=provider;self.context=tls.context()
        super().__init__(("127.0.0.1",0),Handler)
    def get_request(self):
        conn,addr=super().get_request()
        try:conn.settimeout(2);return self.context.wrap_socket(conn,server_side=True),addr
        except BaseException:conn.close();raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,status,value):
        data=json.dumps(value,sort_keys=True,separators=(",",":")).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(data)));self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(data)
        self.close_connection=True
    def do_GET(self):
        route=ROUTE.fullmatch(self.path);auth=self.headers.get("Authorization","")
        if not route:return self.respond(404,{"code":"NOT_FOUND"})
        if len(self.headers.get_all("Authorization",[]))!=1 or not auth.startswith("Bearer ") or any(self.headers.get(h) is not None for h in ("Cookie","Transfer-Encoding","Content-Length")):return self.respond(403,{"code":"DENIED"})
        try:status,value=self.server.provider.summary(auth[7:],*route.groups())
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)
    def denied(self):self.respond(405,{"code":"DENIED"})
    do_POST=do_PUT=do_PATCH=do_DELETE=do_HEAD=do_OPTIONS=denied
