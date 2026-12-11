"""Deterministic synthetic observations for local and hosted smoke checks."""

from __future__ import annotations

import datetime as dt
import json
from collections import Counter

from .engine import analyze
from .model import SOURCES, read_policy
from .storage import database

REPLAY_TIME = int(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc).timestamp())


def timestamp(epoch: int) -> str:
    return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def policy_data() -> dict:
    return {
        "version": 1,
        "freshness_seconds": dict.fromkeys(SOURCES, 300),
        "assets": [{"asset": "synthetic-laptop", "subject": "synthetic-known", "zone": "trusted"}],
        "allow": [],
        "settings": [{"check": "dns_drift", "scope": "router", "subject": "resolver-policy",
                      "expected": "approved-resolver"}],
    }


def snapshot(records: list[dict], when: int = REPLAY_TIME) -> dict:
    date = timestamp(when)
    return {"status": "complete", "attempted_at": date, "observed_at": date, "records": records}


def synthetic_normal(when: int = REPLAY_TIME) -> dict:
    return {
        "version": 1,
        "sources": {
            "inventory": snapshot([
                {"check": "device", "scope": "trusted", "subject": "synthetic-known",
                 "observed": "present", "zone": "trusted"},
            ], when),
            "router": snapshot([
                {"check": "unexpected_forward", "scope": "router", "subject": "synthetic-forward", "observed": False},
                {"check": "ipv6_pinhole", "scope": "router", "subject": "synthetic-pinhole", "observed": False},
                {"check": "dns_drift", "scope": "router", "subject": "resolver-policy", "observed": "approved-resolver"},
            ], when),
            "wan_ipv4": snapshot([
                {"check": "wan_exposure", "scope": "approved-vantage-v4", "subject": "synthetic-wan-path",
                 "observed": "unreachable", "verified": True},
            ], when),
            "wan_ipv6": snapshot([
                {"check": "wan_exposure", "scope": "approved-vantage-v6", "subject": "synthetic-wan-path",
                 "observed": "unreachable", "verified": True},
            ], when),
            "segments": snapshot([
                {"check": "segment_access", "scope": "guest-to-trusted", "subject": "synthetic-service",
                 "observed": "unreachable", "verified": True},
            ], when),
            "endpoint": snapshot([
                {"check": "endpoint_indicator", "scope": "sensor-attestation", "subject": "synthetic-known",
                 "observed": "clear", "verified": True},
            ], when),
        },
    }


def encode(data: dict) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


def run_replay() -> dict:
    policy = read_policy(encode(policy_data()))
    with database() as connection:
        normal = analyze(connection, policy, encode(synthetic_normal()), REPLAY_TIME)
        if normal["findings"] or any(info["status"] != "complete" for info in normal["sources"].values()):
            raise RuntimeError("synthetic_baseline_failed")
        event_at = REPLAY_TIME + 30
        event = synthetic_normal(event_at)
        event["sources"]["router"]["records"][0]["observed"] = True
        event["sources"]["inventory"]["records"].append({
            "check": "device", "scope": "guest", "subject": "synthetic-unapproved",
            "observed": "present", "zone": "guest",
        })
        result = analyze(connection, policy, encode(event), event_at)
        actual = dict(Counter(item["kind"] for item in result["findings"]))
        if actual != {"new_device": 1, "unexpected_forward": 1}:
            raise RuntimeError("synthetic_findings_failed")
        for offset in (60, 90):
            clear = synthetic_normal(REPLAY_TIME + offset)
            clear["sources"]["inventory"]["records"].append({
                "check": "device", "scope": "guest", "subject": "synthetic-unapproved",
                "observed": "absent", "zone": "guest",
            })
            result = analyze(connection, policy, encode(clear), REPLAY_TIME + offset)
            expected = 2 if offset == 60 else 0
            if len(result["findings"]) != expected:
                raise RuntimeError("synthetic_confirmation_failed")
    return {"mode": "synthetic", "sources_assessed": len(SOURCES), "findings_exercised": actual, "active_findings": 0}
