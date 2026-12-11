import contextlib
import hashlib
import hmac
import io
import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from home_perimeter import inventory
from home_perimeter.model import SOURCES, Policy
from home_perimeter.storage import WriterBusy, host_database


KEY = b"synthetic-test-key-not-for-use!!"
KNOWN_MAC = "02:11:22:33:44:55"
UNREVIEWED_MAC = "02:aa:bb:cc:dd:ee"
ROUTER_HOST = ipaddress.IPv4Address("10.246.0.1")
TRUSTED = ipaddress.IPv4Network("10.246.0.0/24")
KNOWN_ID = "device-" + hmac.new(KEY, KNOWN_MAC.encode("ascii"), hashlib.sha256).hexdigest()[:20]
NOW = 1_800_000_000


class NormalizeInventory(unittest.TestCase):
    def test_known_live_and_passive_observations_are_distinct(self):
        policy = Policy({}, {"test-station": (KNOWN_ID, "trusted")}, set(), {})
        router = [
            {"mac": KNOWN_MAC.upper(), "online": True, "ip": "10.246.0.20", "name": "never-copy-me"},
            {"mac": UNREVIEWED_MAC, "online": True, "ip": "10.246.0.23"},
            {"mac": "not-a-mac", "online": True, "ip": "10.246.0.50"},
        ]
        neighbors = [{"lladdr": KNOWN_MAC}, {"lladdr": "02:51:62:73:84:95"}, {"lladdr": "ff:ff:ff:ff:ff:ff"}]
        items = inventory.inventory_records(router, neighbors, KEY, policy, TRUSTED)
        self.assertEqual(items[0], {"check": "device", "scope": "router-inventory", "subject": KNOWN_ID,
                                    "observed": "present", "zone": "trusted"})
        self.assertEqual([(row["scope"], row["observed"]) for row in items[1:]],
                         [("router-inventory", "unassessed"), ("t640-passive-neighbors", "unassessed")])
        self.assertNotIn("never-copy-me", json.dumps(items))
        self.assertNotIn(KNOWN_MAC, json.dumps(items))
        self.assertNotIn("10.246.0.20", json.dumps(items))

    def test_offline_nonboolean_and_conflicting_records_cannot_assert_presence(self):
        policy = Policy({}, {"test-station": (KNOWN_ID, "trusted")}, set(), {})
        live = {"mac": KNOWN_MAC, "online": True, "ip": "10.246.0.20"}
        for invalid in (False, 1, "true"):
            doubtful = {**live, "online": invalid}
            rows = inventory.inventory_records([live, doubtful], [], KEY, policy, TRUSTED)
            self.assertEqual(rows[0]["observed"], "unassessed")
            self.assertEqual(rows[0]["zone"], "unknown")

    def test_authenticated_view_cannot_silently_drop_unusable_device_rows(self):
        policy = Policy({}, {"test-station": (KNOWN_ID, "trusted")}, set(), {})
        rows = [{"mac": KNOWN_MAC, "online": True, "ip": "10.246.0.20"}, {"mac": None}]
        with self.assertRaisesRegex(inventory.InventoryFailure, "router_device_identity_incomplete"):
            inventory.inventory_records(rows, [], KEY, policy, TRUSTED)


class RouterBoundary(unittest.TestCase):
    def test_endpoint_rejects_alternate_targets_paths_and_credentials(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(inventory._router_url(ROUTER_HOST), "http://10.246.0.1")
        with patch.dict(os.environ, {"GLINET_ROUTER_BASE_URL": "https://10.246.0.1/"}):
            self.assertEqual(inventory._router_url(ROUTER_HOST), "https://10.246.0.1")
        for value in ("http://10.246.0.2", "http://user@10.246.0.1", "file:///10.246.0.1", "http://10.246.0.1/else"):
            with patch.dict(os.environ, {"GLINET_ROUTER_BASE_URL": value}):
                with self.assertRaisesRegex(inventory.InvalidInput, "router_endpoint_outside_approved_scope"):
                    inventory._router_url(ROUTER_HOST)

    def test_all_logical_rpc_calls_are_instrumented_with_bounded_failures(self):
        class RouterError(RuntimeError):
            code = -32000

        class StubRouter:
            def _rpc(self, method, params):
                if method == "challenge":
                    return {"alg": "1", "nonce": "fixture", "salt": "fixture"}
                if method == "login":
                    raise RouterError("sensitive fixture that must not reach telemetry")
                if method == "call":
                    return {"clients": []}
                return None

        traced = []

        def instrument(**kwargs):
            traced.append(kwargs["details"])
            self.assertEqual(kwargs["method"], "POST")
            return kwargs["func"](*kwargs["args"], **kwargs["kwargs"])

        client = inventory._metered_client(StubRouter, RouterError, instrument)()
        client._rpc("challenge", {})
        with self.assertRaisesRegex(inventory.InventoryFailure, "^router_auth_rejected$") as failure:
            client._rpc("login", {})
        self.assertEqual(failure.exception.status, "auth_error")
        self.assertEqual(client._rpc("call", ["fixture-session", "clients", "get_list", {}]), {"clients": []})
        client._rpc("logout", {})
        self.assertEqual(traced, [{"host": "flint-router", "scheme": "local", "path": "/rpc"}] * 4)
        with self.assertRaises(inventory.InvalidInput):
            client._rpc("call", ["fixture-session", "firewall", "get_status", {}])
        self.assertEqual(len(traced), 4)


class HostInventory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.pilot = base / "pilot"
        self.textfiles = base / "textfile"
        self.pilot.mkdir(mode=0o700)
        self.textfiles.mkdir(mode=0o700)
        self.settings = inventory.Settings(self.pilot, base / "glinet_rpc.py", "test0", ROUTER_HOST, TRUSTED, self.textfiles)
        self.write("identity-key", KEY)
        self.write("policy.json", json.dumps({"version": 1, "freshness_seconds": dict.fromkeys(SOURCES, 900),
                                               "assets": [{"asset": "test-station", "subject": KNOWN_ID, "zone": "trusted"}],
                                               "allow": [], "settings": []}).encode())
        self.manual = {
            "version": 1,
            "sources": {
                "router": {"status": "inconclusive", "attempted_at": inventory._utc(NOW - 20)},
                "inventory": {"status": "complete", "attempted_at": inventory._utc(NOW - 20),
                              "observed_at": inventory._utc(NOW - 20), "records": [
                                  {"check": "device", "scope": "matter-bridge-view", "subject": "synthetic-matter-1",
                                   "observed": "unassessed", "zone": "matter"},
                              ]},
            },
        }
        self.manual_bytes = json.dumps(self.manual).encode()
        self.write("observation.json", self.manual_bytes)

    def write(self, name, data):
        path = self.pilot / name
        path.write_bytes(data)
        path.chmod(0o600)

    def report(self):
        return json.loads((self.pilot / "state/report.json").read_bytes())

    def run_quietly(self):
        with patch.object(inventory.time, "time", return_value=NOW), contextlib.redirect_stdout(io.StringIO()) as log:
            code = inventory.run_inventory(self.settings)
        self.assertNotIn(KNOWN_ID, log.getvalue())
        return code

    def test_manual_evidence_is_untouched_and_aggregate_has_no_private_identifiers(self):
        router = [{"mac": KNOWN_MAC, "online": True, "ip": "10.246.0.20"},
                  {"mac": UNREVIEWED_MAC, "online": True, "ip": "10.246.0.23"}]
        with patch.object(inventory, "_collect_router", return_value=router), patch.object(inventory, "_collect_neighbors", return_value=[]) as passive:
            self.assertEqual(self.run_quietly(), 0)
        self.assertEqual([call.args for call in passive.call_args_list], [("test0", 4), ("test0", 6)])
        self.assertEqual((self.pilot / "observation.json").read_bytes(), self.manual_bytes)
        report = self.report()
        self.assertEqual(report["sources"]["router"]["source_attempt"], inventory._utc(NOW - 20))
        self.assertEqual(report["sources"]["inventory"]["status"], "partial")
        self.assertEqual(len(report["sources"]["inventory"]["assessments"]), 2)
        exported = (self.textfiles / "home_perimeter.prom").read_text()
        self.assertNotIn(KNOWN_ID, exported)
        self.assertNotIn("10.246", exported)
        self.assertIn('home_perimeter_source_coverage{source="inventory"} 0\n', exported)

    def test_failed_inventory_is_published_as_an_unassessed_attempt(self):
        failure = inventory.InventoryFailure("auth_error", "synthetic_router_auth_rejected")
        with patch.object(inventory, "_collect_router", side_effect=failure), patch.object(inventory, "_collect_neighbors") as neighbor:
            self.assertEqual(self.run_quietly(), 3)
        neighbor.assert_not_called()
        self.assertEqual(self.report()["sources"]["inventory"]["status"], "auth_error")
        self.assertTrue((self.textfiles / "home_perimeter.prom").is_file())
        self.assertEqual((self.pilot / "observation.json").read_bytes(), self.manual_bytes)

    def test_other_scanner_writer_prevents_even_router_authentication(self):
        with host_database(self.pilot / "state"), patch.object(inventory, "_collect_router") as router:
            with self.assertRaises(WriterBusy):
                inventory.run_inventory(self.settings)
        router.assert_not_called()
        self.assertFalse((self.textfiles / "home_perimeter.prom").exists())


if __name__ == "__main__":
    unittest.main()
