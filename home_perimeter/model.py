"""Validate supervised observations without contacting any household endpoint."""

from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass

SOURCES = ("inventory", "router", "wan_ipv4", "wan_ipv6", "segments", "endpoint")
FINDING_KINDS = (
    "new_device", "rotated_identifier", "zone_drift", "unexpected_forward",
    "ipv6_pinhole", "dns_drift", "config_drift", "wan_exposure", "segment_access",
    "endpoint_indicator",
)
CHECKS = {
    "inventory": ("device",),
    "router": ("unexpected_forward", "ipv6_pinhole", "dns_drift", "config_drift"),
    "wan_ipv4": ("wan_exposure",),
    "wan_ipv6": ("wan_exposure",),
    "segments": ("segment_access",),
    "endpoint": ("endpoint_indicator",),
}
ALLOW_CHECKS = ("unexpected_forward", "ipv6_pinhole", "wan_exposure", "segment_access")
SETTING_CHECKS = ("dns_drift", "config_drift")
VERIFIED_CHECKS = ("wan_exposure", "segment_access", "endpoint_indicator")
MAX_JSON_BYTES = 512 * 1024
MAX_RECORDS = 256
ZONES = ("trusted", "guest", "iot", "matter", "unknown")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,95}", re.ASCII)
UTC_TIME = re.compile(r"20[2-9][0-9]-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
ATTEMPT_STATES = ("complete", "auth_error", "unavailable", "inconclusive")


class InvalidInput(ValueError):
    """A bounded reason suitable for status reports without source contents."""


@dataclass(frozen=True)
class Policy:
    freshness: dict[str, int | None]
    assets: dict[str, tuple[str, str]]
    allowed: set[tuple[str, str, str, str]]
    settings: dict[tuple[str, str, str], str]


@dataclass(frozen=True)
class Snapshot:
    status: str
    attempted_at: int | None
    observed_at: int | None = None
    records: tuple[dict, ...] = ()


@dataclass(frozen=True)
class Assessment:
    scope: str
    check: str
    subject: str
    outcome: str
    kinds: tuple[str, ...] = ()
    reason: str | None = None


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise InvalidInput(reason)


def _unique_object(pairs: list[tuple]) -> dict:
    output = {}
    for key, value in pairs:
        _require(key not in output, "duplicate_json_key")
        output[key] = value
    return output


def _nonfinite(_: str) -> None:
    raise InvalidInput("nonfinite_json_number")


def load_json(raw: bytes) -> dict:
    _require(len(raw) <= MAX_JSON_BYTES, "input_too_large")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_nonfinite)
    except (UnicodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, InvalidInput):
            raise
        raise InvalidInput("malformed_json") from None


def _object(value: object, fields: tuple[str, ...], optional: tuple[str, ...] = ()) -> None:
    _require(isinstance(value, dict) and set(fields) <= value.keys() <= set(fields + optional), "invalid_fields")


def _sequence(value: object) -> None:
    _require(isinstance(value, list) and len(value) <= MAX_RECORDS, "invalid_record_count")


def _id(value: object) -> None:
    _require(isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None, "invalid_identifier")


def _timestamp(value: object, now: int) -> int:
    _require(isinstance(value, str) and UTC_TIME.fullmatch(value) is not None, "invalid_timestamp")
    try:
        epoch = int(dt.datetime.fromisoformat(value).timestamp())
    except ValueError:
        raise InvalidInput("invalid_timestamp") from None
    _require(epoch <= now, "future_timestamp")
    return epoch


def read_policy(raw: bytes) -> Policy:
    data = load_json(raw)
    _object(data, ("version", "freshness_seconds", "assets", "allow", "settings"))
    _require(type(data["version"]) is int and data["version"] == 1, "unsupported_policy_version")
    freshness = data["freshness_seconds"]
    _object(freshness, SOURCES)
    for seconds in freshness.values():
        _require(seconds is None or type(seconds) is int and 30 <= seconds <= 604800, "invalid_freshness")
    assets = {}
    identifiers = set()
    for key in ("assets", "allow", "settings"):
        _sequence(data[key])
    for item in data["assets"]:
        _object(item, ("asset", "subject", "zone"))
        _id(item["asset"])
        _id(item["subject"])
        _require(item["zone"] in ZONES, "invalid_zone")
        _require(item["asset"] not in assets and item["subject"] not in identifiers, "duplicate_asset")
        assets[item["asset"]] = (item["subject"], item["zone"])
        identifiers.add(item["subject"])
    allowed = set()
    for item in data["allow"]:
        _object(item, ("source", "check", "scope", "subject"))
        _require(item["source"] in SOURCES and item["check"] in CHECKS[item["source"]]
                 and item["check"] in ALLOW_CHECKS, "invalid_allow_check")
        _id(item["scope"])
        _id(item["subject"])
        key = (item["source"], item["check"], item["scope"], item["subject"])
        _require(key not in allowed, "duplicate_allow")
        allowed.add(key)
    settings = {}
    for item in data["settings"]:
        _object(item, ("check", "scope", "subject", "expected"))
        _require(item["check"] in SETTING_CHECKS, "invalid_setting_check")
        for key in ("scope", "subject", "expected"):
            _id(item[key])
        key = (item["check"], item["scope"], item["subject"])
        _require(key not in settings, "duplicate_setting")
        settings[key] = item["expected"]
    return Policy(freshness, assets, allowed, settings)


def _validate_record(record: dict, source: str) -> None:
    _object(record, ("check", "scope", "subject", "observed"), ("asset", "zone", "verified"))
    check = record["check"]
    _require(check in CHECKS[source], "wrong_source_check")
    _id(record["scope"])
    _id(record["subject"])
    observed = record["observed"]
    base = ("check", "scope", "subject", "observed")
    if check == "device":
        _object(record, base + ("zone",), ("asset",))
        _require(observed in ("present", "absent", "unassessed"), "invalid_inventory_outcome")
        _require(record["zone"] in ZONES, "invalid_zone")
        if "asset" in record:
            _id(record["asset"])
    elif check in VERIFIED_CHECKS:
        _object(record, base + ("verified",))
        outcomes = ("indicated", "clear", "unassessed") if check == "endpoint_indicator" else (
            "reachable", "unreachable", "inconclusive",
        )
        _require(observed in outcomes and type(record["verified"]) is bool, "invalid_witness")
    else:
        _object(record, base)
        if check in SETTING_CHECKS:
            _id(observed)
        else:
            _require(type(observed) is bool, "invalid_rule_outcome")


def _read_snapshot(data: dict, source: str, now: int) -> Snapshot:
    _object(data, ("status", "attempted_at"), ("observed_at", "records"))
    status = data["status"]
    _require(status in ATTEMPT_STATES, "invalid_attempt_status")
    attempted = _timestamp(data["attempted_at"], now)
    if status != "complete":
        _object(data, ("status", "attempted_at"))
        return Snapshot(status, attempted)
    _object(data, ("status", "attempted_at", "observed_at", "records"))
    observed = _timestamp(data["observed_at"], now)
    _require(observed <= attempted, "observation_after_attempt")
    records = data["records"]
    _sequence(records)
    seen = set()
    for record in records:
        _validate_record(record, source)
        key = (record["check"], record["scope"], record["subject"])
        _require(key not in seen, "duplicate_scope_subject")
        seen.add(key)
    return Snapshot(status, attempted, observed, tuple(records))


def read_snapshots(raw: bytes, now: int) -> tuple[dict[str, Snapshot], dict[str, str]]:
    """Keep a malformed single source from masking valid independent observations."""
    data = load_json(raw)
    _object(data, ("version", "sources"))
    _require(type(data["version"]) is int and data["version"] == 1, "unsupported_input_version")
    _object(data["sources"], (), SOURCES)
    snapshots = {}
    errors = {}
    for source, snapshot in data["sources"].items():
        try:
            snapshots[source] = _read_snapshot(snapshot, source, now)
        except InvalidInput as exc:
            errors[source] = str(exc)
    return snapshots, errors


def _inventory_kinds(record: dict, policy: Policy, subjects: dict[str, str]) -> tuple[str, ...] | None:
    if record["observed"] == "unassessed":
        return None
    if record["observed"] == "absent":
        return ()
    subject = record["subject"]
    known_owner = subjects.get(subject)
    claimed_owner = record.get("asset")
    if known_owner is not None:
        expected_zone = policy.assets[known_owner][1]
        if claimed_owner not in (None, known_owner):
            return None
        if "unknown" in (expected_zone, record["zone"]):
            return None
        return ("zone_drift",) if record["zone"] != expected_zone else ()
    if claimed_owner in policy.assets:
        return ("rotated_identifier",)
    return ("new_device",)


def assess(source: str, record: dict, policy: Policy, subjects: dict[str, str]) -> Assessment:
    check, scope, subject, observed = (record[k] for k in ("check", "scope", "subject", "observed"))
    reason = None
    if check == "device":
        kinds = _inventory_kinds(record, policy, subjects)
        reason = "identity_or_zone_unresolved" if kinds is None else None
    elif check in SETTING_CHECKS:
        expected = policy.settings.get((check, scope, subject))
        kinds = None if expected is None else (check,) if observed != expected else ()
        reason = "expected_setting_missing" if kinds is None else None
    elif check in VERIFIED_CHECKS and (record["verified"] is not True or observed in ("inconclusive", "unassessed")):
        kinds = None
        reason = "independent_evidence_missing" if source in ("wan_ipv4", "wan_ipv6") else "witness_unconfirmed"
    else:
        allowed = (source, check, scope, subject) in policy.allowed
        kinds = (check,) if (observed is True or observed in ("reachable", "indicated")) and not allowed else ()
    outcome = "unassessed" if kinds is None else "finding" if kinds else "clear"
    if check == "device" and record["observed"] == "absent":
        finding_kinds = ("new_device", "rotated_identifier")
        return Assessment(scope, check, subject, "absent", finding_kinds)
    return Assessment(scope, check, subject, outcome, kinds or (), reason)
