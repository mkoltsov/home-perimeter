"""Transactional evidence evaluation and fixed-label aggregate reporting."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import zlib
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from .model import Assessment, FINDING_KINDS, SOURCES, InvalidInput, Policy, Snapshot, assess, read_snapshots
from .storage import atomic_write

MAX_FINDINGS = 8192
RETENTION_SECONDS = 30 * 86400
MAX_RUNS = 32
MAX_RETAINED_SNAPSHOT_BYTES = 8 * 1024 * 1024


def _utc(epoch: int | None) -> str | None:
    if epoch is None:
        return None
    return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _fingerprint(records: tuple[dict, ...]) -> str:
    sorted_records = sorted(records, key=lambda record: (record["check"], record["scope"], record["subject"]))
    return hashlib.sha256(json.dumps(sorted_records, sort_keys=True).encode()).hexdigest()


def _assessment_key(item: dict) -> tuple[str, str, str]:
    return item["check"], item["scope"], item["subject"]


def _apply_assessment(connection: sqlite3.Connection, source: str, item: Assessment, observed: int,
                      allow_clear: bool) -> None:
    key = (source, item.check, item.scope, item.subject)
    if item.outcome == "finding":
        for kind in item.kinds:
            connection.execute(
                """INSERT INTO findings (source, check_name, scope, subject, kind, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (source, check_name, scope, subject, kind)
                   DO UPDATE SET first_seen=CASE WHEN clear_at IS NULL THEN first_seen ELSE excluded.first_seen END,
                                 last_seen=excluded.last_seen, consecutive_clear=0, clear_at=NULL""",
                (*key, kind, observed, observed),
            )
    elif allow_clear and item.outcome in ("clear", "absent"):
        connection.execute(
            """UPDATE findings SET consecutive_clear=consecutive_clear + 1,
                   clear_at=CASE WHEN consecutive_clear >= 1 THEN ? ELSE NULL END
               WHERE source=? AND check_name=? AND scope=? AND subject=? AND clear_at IS NULL
               AND (? != 'absent' OR kind IN ('new_device', 'rotated_identifier'))""",
            (observed, *key, item.outcome),
        )


def _reset_clears(connection: sqlite3.Connection, source: str) -> None:
    connection.execute("UPDATE findings SET consecutive_clear=0 WHERE source=? AND clear_at IS NULL", (source,))


def _assess_source(connection: sqlite3.Connection, source: str, snapshot: Snapshot | None, error: str | None,
                   freshness: int | None, policy: Policy, subjects: dict[str, str], now: int) -> dict:
    previous = connection.execute("SELECT * FROM sources WHERE source=?", (source,)).fetchone()
    upstream = previous["upstream_attempt"] if previous else None
    last_observed = previous["highwater_observed"] if previous else None
    fingerprint = previous["fingerprint"] if previous else None
    last_complete = previous["last_complete"] if previous else None
    last_scope = json.loads(previous["last_complete_scope"]) if previous else []
    assessments = []
    attempted = snapshot.attempted_at if snapshot else None
    observed = snapshot.observed_at if snapshot else None
    preserve_clears = False
    reason = error

    if freshness is None:
        status = "disabled"
        reason = None
    elif error is not None:
        status = "unavailable" if error == "input_unavailable" else "malformed"
    elif snapshot is None:
        status = "missing"
    elif upstream is not None and attempted is not None and attempted < upstream:
        status = "out_of_order"
    elif snapshot.status != "complete":
        status = snapshot.status
    elif observed is not None and now - observed > freshness:
        status = "stale"
    elif last_observed is not None and observed < last_observed:
        status = "out_of_order"
    else:
        current_fingerprint = _fingerprint(snapshot.records)
        if observed == last_observed:
            if fingerprint != current_fingerprint:
                status = "conflicting_observation"
            elif previous["latest_status"] in ("complete", "partial", "unassessed"):
                status = previous["latest_status"]
                preserve_clears = True
                reason = "already_evaluated"
                if status == "complete":
                    current = [asdict(assess(source, record, policy, subjects)) for record in snapshot.records]
                    current_scope = json.loads(json.dumps(current))
                    if sorted(current_scope, key=_assessment_key) != sorted(last_scope, key=_assessment_key):
                        # A consumed observation cannot establish coverage under a changed policy.
                        status = "repeated_observation"
                        preserve_clears = False
                        reason = "outcomes_changed"
            else:
                status = "repeated_observation"
        else:
            assessments = [assess(source, record, policy, subjects) for record in snapshot.records]
            if not assessments:
                status = "unassessed"
            elif any(item.outcome == "unassessed" for item in assessments):
                status = "partial"
            else:
                status = "complete"
                last_complete = observed
                last_scope = [asdict(item) for item in assessments]
            last_observed = observed
            fingerprint = current_fingerprint
            if status == "complete":
                # A complete source can assess a subset of its former subjects. An
                # omitted or unassessed subject must break its confirmation streak.
                pending = connection.execute(
                    """SELECT DISTINCT check_name, scope, subject FROM findings
                       WHERE source=? AND clear_at IS NULL AND consecutive_clear > 0""", (source,),
                )
                confirmed = {(item.check, item.scope, item.subject) for item in assessments if item.outcome in ("clear", "absent")}
                for check, scope, subject in pending.fetchall():
                    if (check, scope, subject) not in confirmed:
                        connection.execute(
                            """UPDATE findings SET consecutive_clear=0
                               WHERE source=? AND check_name=? AND scope=? AND subject=? AND clear_at IS NULL""",
                            (source, check, scope, subject),
                        )
            for item in assessments:
                _apply_assessment(connection, source, item, observed, allow_clear=status == "complete")

    if status != "complete" and not preserve_clears:
        _reset_clears(connection, source)
    if attempted is not None and (upstream is None or attempted > upstream):
        upstream = attempted
    connection.execute(
        """INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (source) DO UPDATE SET latest_status=excluded.latest_status, last_attempt=excluded.last_attempt,
               upstream_attempt=excluded.upstream_attempt, highwater_observed=excluded.highwater_observed,
               fingerprint=excluded.fingerprint, last_complete=excluded.last_complete,
               last_complete_scope=excluded.last_complete_scope""",
        (source, status, now, upstream, last_observed, fingerprint, last_complete, json.dumps(last_scope)),
    )
    return {
        "status": status,
        "reason": reason,
        "last_attempt": _utc(now),
        "source_attempt": _utc(attempted),
        "source_observed": _utc(observed),
        "last_complete": _utc(last_complete),
        "last_complete_age_seconds": now - last_complete if last_complete is not None else None,
        "freshness_seconds": freshness,
        "assessments": [asdict(item) for item in assessments],
        "last_complete_scope": last_scope,
    }


def analyze(connection: sqlite3.Connection, policy: Policy, raw: bytes | None, now: int, *,
            input_error: str | None = None) -> dict:
    snapshots = {}
    errors = {}
    if raw is not None:
        try:
            snapshots, errors = read_snapshots(raw, now)
        except InvalidInput as exc:
            input_error = str(exc)
    subjects = {subject: asset for asset, (subject, _) in policy.assets.items()}
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        previous_run = connection.execute("SELECT MAX(run_at) AS run_at FROM runs").fetchone()["run_at"]
        if previous_run is not None and previous_run > now:
            raise InvalidInput("host_clock_reversed")
        source_reports = {
            source: _assess_source(connection, source, snapshots.get(source), errors.get(source, input_error),
                                   policy.freshness[source], policy, subjects, now)
            for source in SOURCES
        }
        connection.execute("DELETE FROM findings WHERE clear_at < ?", (now - RETENTION_SECONDS,))
        if connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] > MAX_FINDINGS:
            raise InvalidInput("finding_capacity_exceeded")
        active = connection.execute(
            """SELECT source, check_name, scope, subject, kind, first_seen, last_seen, consecutive_clear
               FROM findings WHERE clear_at IS NULL ORDER BY source, scope, subject, kind"""
        )
        findings = [dict(row) for row in active]
        for finding in findings:
            finding["first_seen"] = _utc(finding["first_seen"])
            finding["last_seen"] = _utc(finding["last_seen"])
        report = {"version": 1, "run_at": _utc(now), "sources": source_reports, "findings": findings}
        history = {
            source: {key: value for key, value in detail.items() if key != "last_complete_scope"}
            for source, detail in source_reports.items()
        }
        compressed = zlib.compress(json.dumps(history, separators=(",", ":")).encode())
        connection.execute("INSERT INTO runs (run_at, snapshot) VALUES (?, ?)", (now, compressed))
        connection.execute(
            """DELETE FROM runs WHERE run_at < ? OR id NOT IN
               (SELECT id FROM runs ORDER BY id DESC LIMIT ?)""", (now - RETENTION_SECONDS, MAX_RUNS),
        )
        cumulative = 0
        for row in connection.execute(
            "SELECT id, length(snapshot) AS size FROM runs ORDER BY id DESC"
        ).fetchall():
            cumulative += row["size"]
            if cumulative > MAX_RETAINED_SNAPSHOT_BYTES:
                connection.execute("DELETE FROM runs WHERE id <= ?", (row["id"],))
                break
    return report


def _unix_timestamp(utc_value: str | None) -> int:
    return int(dt.datetime.fromisoformat(utc_value).timestamp()) if utc_value else 0


def render_metrics(report: dict) -> bytes:
    counts = Counter(item["kind"] for item in report["findings"])
    lines = [f'home_perimeter_findings{{kind="{kind}"}} {counts[kind]}' for kind in FINDING_KINDS]
    for source in SOURCES:
        detail = report["sources"][source]
        coverage = int(detail["status"] == "complete")
        lines.append(f'home_perimeter_source_coverage{{source="{source}"}} {coverage}')
        complete_at = _unix_timestamp(detail["last_complete"])
        lines.append(f'home_perimeter_source_last_complete_timestamp_seconds{{source="{source}"}} {complete_at}')
    lines.append(f'home_perimeter_last_run_timestamp_seconds {_unix_timestamp(report["run_at"])}')
    return ("\n".join(lines) + "\n").encode("ascii")


def publish_private_outputs(state_dir: Path, report: dict) -> None:
    # The aggregate is the readiness marker for the separate publisher.
    atomic_write(state_dir / "report.json", (json.dumps(report, indent=2) + "\n").encode())
    atomic_write(state_dir / "aggregate.prom", render_metrics(report))
