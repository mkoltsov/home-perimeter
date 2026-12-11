from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._respond()

    def do_HEAD(self):
        self._respond(head_only=True)

    def _respond(self, *, head_only=False):
        if self.path in ("/healthz", "/readyz"):
            status, body = HTTPStatus.OK, b"ok\n"
        else:
            status, body = HTTPStatus.NOT_FOUND, b"not found\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def version_string(self):
        return "home-perimeter"

    def log_message(self, format, *args):
        pass


class HealthServer(HTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address

    def handle_error(self, request, client_address):
        # A failed probe carries no useful application or identity data.
        pass


def serve(bind, port):
    with HealthServer((bind, port), HealthHandler) as server:
        server.serve_forever()
