import threading
import unittest
from http.client import HTTPConnection

from home_perimeter.health import HealthHandler, HealthServer


class HealthTests(unittest.TestCase):
    def test_probe_routes_return_only_fixed_responses(self):
        with HealthServer(("127.0.0.1", 0), HealthHandler) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                for method, path, status, body in (
                    ("GET", "/healthz", 200, b"ok\n"),
                    ("GET", "/readyz", 200, b"ok\n"),
                    ("HEAD", "/readyz", 200, b""),
                    ("GET", "/raw?private=example", 404, b"not found\n"),
                ):
                    with self.subTest(method=method, path=path):
                        connection = HTTPConnection(*server.server_address, timeout=2)
                        try:
                            connection.request(method, path)
                            response = connection.getresponse()
                            self.assertEqual((response.status, response.read()), (status, body))
                            self.assertEqual(response.getheader("Cache-Control"), "no-store")
                        finally:
                            connection.close()
            finally:
                server.shutdown()
                thread.join(timeout=2)
