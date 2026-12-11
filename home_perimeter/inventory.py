"""Collect one supervised Flint inventory and two passive neighbor caches."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.cookiejar
import io
import ipaddress
import json
import os
import re
import runpy
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .__main__ import RunDeadline, _deadline
from .engine import _utc, analyze, publish_private_outputs
from .model import MAX_JSON_BYTES, MAX_RECORDS, InvalidInput, Policy, _timestamp, load_json, read_policy, read_snapshots
from .publisher import publish
from .storage import WriterBusy, host_database, read_file


PRIVATE_IPV4 = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
MAC = re.compile(r"[a-fA-F0-9]{2}(?::[a-fA-F0-9]{2}){5}", re.ASCII)
INTERFACE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", re.ASCII)
DEVICE_SUBJECT = re.compile(r"device-[a-f0-9]{20}", re.ASCII)


class InventoryFailure(RuntimeError):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status


@dataclass(frozen=True)
class Settings:
    pilot_dir: Path
    router_helper: Path
    interface: str
    router_host: ipaddress.IPv4Address
    trusted_cidr: ipaddress.IPv4Network
    textfile_dir: Path


class _DenyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class _BoundedOpener:
    def __init__(self):
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            _DenyRedirect(),
        )

    @contextmanager
    def open(self, request, timeout):
        with self.opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_JSON_BYTES + 1)
        if len(body) > MAX_JSON_BYTES:
            raise InventoryFailure("inconclusive", "router_response_too_large")
        with io.BytesIO(body) as bounded:
            yield bounded


def _router_url(host: ipaddress.IPv4Address) -> str:
    # The proved Flint management endpoint deliberately uses LAN HTTP. A configured
    # HTTPS endpoint uses urllib's verified TLS context without downgrade fallback.
    configured = os.environ.get("GLINET_ROUTER_BASE_URL", f"http://{host}")
    try:
        parsed = urlsplit(configured)
        default_port = {"http": 80, "https": 443}.get(parsed.scheme)
        valid = (default_port is not None and parsed.hostname == str(host)
                 and parsed.username is None and parsed.password is None
                 and parsed.port in (None, default_port) and parsed.path in ("", "/")
                 and not parsed.query and not parsed.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise InvalidInput("router_endpoint_outside_approved_scope")
    return f"{parsed.scheme}://{host}"


def _helper(path: Path) -> dict:
    metadata = path.lstat()
    if (path.name != "glinet_rpc.py" or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid() or metadata.st_mode & 0o022):
        raise InvalidInput("router_helper_not_owner_controlled")
    return runpy.run_path(str(path))


def _metered_client(base, router_error, instrument):
    class MeteredRouter(base):
        def _rpc(self, method, params):
            if method not in ("challenge", "login", "call", "logout"):
                raise InvalidInput("router_method_outside_inventory_scope")
            if method == "call" and (len(params) != 4 or params[1:] != ["clients", "get_list", {}]):
                raise InvalidInput("router_method_outside_inventory_scope")

            def request():
                try:
                    result = super(MeteredRouter, self)._rpc(method, params)
                except RunDeadline:
                    raise
                except router_error as error:
                    if method in ("challenge", "login") and error.code is not None:
                        raise InventoryFailure("auth_error", "router_auth_rejected") from None
                    raise InventoryFailure("unavailable", "router_rpc_failed") from None
                except (OSError, ValueError, RecursionError):
                    raise InventoryFailure("unavailable", "router_rpc_failed") from None
                if method == "challenge" and (not isinstance(result, dict) or not {"alg", "nonce", "salt"} <= result.keys()):
                    raise InventoryFailure("inconclusive", "router_challenge_invalid")
                if method == "login" and (not isinstance(result, dict) or not isinstance(result.get("sid"), str) or not result["sid"]):
                    raise InventoryFailure("auth_error", "router_login_session_missing")
                if method == "call":
                    _router_rows(result)
                return result

            # Outer logical tracing suppresses nested urllib instrumentation. Alloy
            # receives a fixed label and safe error, never the LAN IP or response.
            return instrument(kind="glinet-rpc", method="POST",
                              details={"host": "flint-router", "scheme": "local", "path": "/rpc"},
                              func=request, args=(), kwargs={})

    return MeteredRouter


def _collect_router(settings: Settings) -> list:
    import automation_api_otel

    helper = _helper(settings.router_helper)
    password = os.environ.get("GLINET_ROUTER_PASSWORD")
    if not password:
        raise InventoryFailure("auth_error", "router_credential_unavailable")
    router_error = helper["GlinetRpcError"]
    client_class = _metered_client(helper["GlinetRpcClient"], router_error, automation_api_otel.instrumented_call)
    client = client_class(_router_url(settings.router_host), os.environ.get("GLINET_ROUTER_USER", "root"),
                          password, timeout=4, opener=_BoundedOpener())
    expired = False
    try:
        return _router_rows(client.call("clients", "get_list", {}))
    except RunDeadline:
        expired = True
        raise
    except router_error:
        raise InventoryFailure("inconclusive", "router_authentication_protocol_invalid") from None
    finally:
        if not expired:
            try:
                client.logout()
            except InventoryFailure:
                # OTel already recorded logout's error independently of inventory.
                pass


def _router_rows(response: object) -> list:
    if not isinstance(response, dict) or not isinstance(response.get("clients"), list):
        raise InventoryFailure("inconclusive", "router_inventory_shape_invalid")
    if len(response["clients"]) > MAX_RECORDS:
        raise InventoryFailure("inconclusive", "router_inventory_capacity_exceeded")
    return response["clients"]


def _collect_neighbors(interface: str, family: int) -> list:
    command = ["/usr/sbin/ip", "-j", f"-{family}", "neigh", "show", "dev", interface]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=3, env={"LC_ALL": "C"})
        rows = load_json(result.stdout)
    except RunDeadline:
        raise
    except (OSError, subprocess.SubprocessError, InvalidInput):
        raise InventoryFailure("unavailable", "neighbor_cache_unavailable") from None
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
        raise InventoryFailure("inconclusive", "neighbor_cache_shape_invalid")
    return rows


def _subject(key: bytes, value: object) -> str | None:
    if not isinstance(value, str) or not MAC.fullmatch(value):
        return None
    canonical = value.lower()
    if canonical == "00:00:00:00:00:00" or int(canonical[:2], 16) & 1:
        return None
    return "device-" + hmac.new(key, canonical.encode("ascii"), hashlib.sha256).hexdigest()[:20]


def _client_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return address


def read_observed_baseline(raw: bytes, now: int) -> frozenset[str]:
    document = load_json(raw)
    if (not isinstance(document, dict) or document.keys() != {"version", "observed_at", "subjects"}
            or type(document["version"]) is not int or document["version"] != 1):
        raise InvalidInput("observed_inventory_baseline_invalid")
    _timestamp(document["observed_at"], now)
    subjects = document["subjects"]
    if (not isinstance(subjects, list) or len(subjects) > MAX_RECORDS
            or not all(isinstance(subject, str) and DEVICE_SUBJECT.fullmatch(subject) for subject in subjects)
            or len(set(subjects)) != len(subjects)):
        raise InvalidInput("observed_inventory_baseline_subjects_invalid")
    return frozenset(subjects)


def _record(scope: str, subject: str, observed: str, zone: str) -> dict:
    return {"check": "device", "scope": scope, "subject": subject, "observed": observed, "zone": zone}


def inventory_records(router: list, neighbors: list, key: bytes, policy: Policy,
                      trusted_cidr: ipaddress.IPv4Network, baseline: frozenset[str] | None = None) -> list[dict]:
    known = {subject for subject, _zone_name in policy.assets.values()}
    records = {}
    discarded_router_records = False
    for row in router:
        subject = _subject(key, row.get("mac") if isinstance(row, dict) else None)
        if subject is None:
            discarded_router_records = True
            continue
        online = row.get("online") is True
        address = _client_ip(row.get("ip")) if online else None
        zone = "trusted" if address is not None and address in trusted_cidr else "unknown"
        new_device = baseline is not None and subject not in baseline and address is not None
        observed = "present" if online and (subject in known or new_device) else "unassessed"
        if subject in records:
            observed, zone = "unassessed", "unknown"
        records[subject] = _record("router-inventory", subject, observed, zone)
    for row in neighbors:
        if not isinstance(row, dict):
            continue
        subject = _subject(key, row.get("lladdr"))
        if subject is None or subject in records:
            continue
        # Cached neighbors are evidence to review and do not prove presence or zone.
        records[subject] = _record("t640-passive-neighbors", subject, "unassessed", "unknown")
    if len(records) > MAX_RECORDS:
        raise InventoryFailure("inconclusive", "inventory_capacity_exceeded")
    if discarded_router_records and records and all(item["observed"] == "present" for item in records.values()):
        raise InventoryFailure("inconclusive", "router_device_identity_incomplete")
    return list(records.values())


def run_inventory(settings: Settings) -> int:
    old_umask = os.umask(0o077)
    state_dir = settings.pilot_dir / "state"
    try:
        with _deadline(45), host_database(state_dir) as connection:
            policy = read_policy(read_file(settings.pilot_dir / "policy.json"))
            if policy.freshness["inventory"] is None:
                raise InvalidInput("inventory_disabled_in_owner_policy")
            key = read_file(settings.pilot_dir / "identity-key")
            if len(key) != 32:
                raise InvalidInput("invalid_inventory_identity_key_size")
            raw = read_file(settings.pilot_dir / "observation.json")
            now = int(time.time())
            read_snapshots(raw, now)
            observations = load_json(raw)
            baseline_path = settings.pilot_dir / "inventory-observed-baseline.json"
            try:
                baseline_data = read_file(baseline_path)
            except FileNotFoundError:
                baseline = None
            else:
                baseline = read_observed_baseline(baseline_data, now)
            try:
                router = _collect_router(settings)
                neighbors = _collect_neighbors(settings.interface, 4) + _collect_neighbors(settings.interface, 6)
                records = inventory_records(router, neighbors, key, policy, settings.trusted_cidr, baseline)
                collected = int(time.time())
                snapshot = {"status": "complete", "attempted_at": _utc(collected), "observed_at": _utc(collected),
                            "records": records}
            except InventoryFailure as error:
                snapshot = {"status": error.status, "attempted_at": _utc(int(time.time()))}
            # The manual file and its Matter observations retain their own times.
            # This snapshot's inventory scope is limited to router and wired cache.
            observations["sources"]["inventory"] = snapshot
            now = int(time.time())
            report = analyze(connection, policy, json.dumps(observations, separators=(",", ":")).encode(), now)
            publish_private_outputs(state_dir, report)
            publish("aggregate", state_dir / "aggregate.prom", settings.textfile_dir, now)
    finally:
        os.umask(old_umask)
    coverage = report["sources"]["inventory"]["status"]
    print(json.dumps({"mode": "inventory", "collection": snapshot["status"], "coverage": coverage,
                      "devices_in_scope": len(snapshot.get("records", ()))}, sort_keys=True))
    return 0 if snapshot["status"] == "complete" and coverage in ("complete", "partial", "unassessed") else 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot-dir", type=Path, required=True)
    parser.add_argument("--router-helper", type=Path, required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--router-host", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--trusted-cidr", type=ipaddress.IPv4Network, required=True)
    parser.add_argument("--textfile-dir", type=Path, required=True)
    settings = Settings(**vars(parser.parse_args(argv)))
    if (not INTERFACE.fullmatch(settings.interface) or settings.router_host not in settings.trusted_cidr
            or not any(settings.trusted_cidr.subnet_of(private) for private in PRIVATE_IPV4)):
        parser.error("interface, router host or trusted subnet is outside the approved bounds")
    try:
        return run_inventory(settings)
    except WriterBusy:
        print("home_perimeter_inventory: writer_busy", file=sys.stderr)
        return 75
    except RunDeadline:
        print("home_perimeter_inventory: deadline_exceeded", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, KeyError, RuntimeError, ImportError):
        print("home_perimeter_inventory: operation_failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
