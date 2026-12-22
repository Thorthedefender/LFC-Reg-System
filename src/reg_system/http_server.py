"""Local read-only diagnostic service, explicitly not a production HTTP listener."""
from http.server import HTTPServer, BaseHTTPRequestHandler
import json


class LocalServer(HTTPServer):
    def __init__(self, port, runtime):
        self.runtime = runtime
        super().__init__(("127.0.0.1", port), Handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(2)
        return sock, address


class Handler(BaseHTTPRequestHandler):
    server_version = "LFC-Registration-Local"
    sys_version = ""

    def log_message(self, *args):
        # No raw request path or credential contents in developer log.
        return

    def _json(self, code, data):
        payload = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        self.close_connection = True

    def do_GET(self):
        if self.headers.get("Authorization") is not None or self.headers.get("Cookie") is not None:
            self._json(400, {"code": "CREDENTIALS_NOT_ACCEPTED"})
        elif self.path in ("/healthz", "/readyz"):
            try:
                code, report = self.server.runtime.report(self.path == "/readyz")
                self._json(code, report)
            except Exception:
                self._json(503, {"code": "NOT_READY"})
        else:
            self._json(404, {"code": "NOT_FOUND"})

    def do_POST(self):
        self._json(405, {"code": "METHOD_DENIED"})

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST
    do_HEAD = do_POST

    def send_error(self, code, message=None, explain=None):
        self._json(code, {"code": "REQUEST_DENIED"})
