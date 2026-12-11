"""Regression coverage for the manual host collector and replay policy."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from home_perimeter.__main__ import main
from home_perimeter.engine import analyze, publish_private_outputs, render_metrics
from home_perimeter.model import SOURCES, InvalidInput, read_policy, read_snapshots
from home_perimeter.replay import REPLAY_TIME, encode, policy_data, run_replay, snapshot, synthetic_normal, timestamp
from home_perimeter.storage import WriterBusy, atomic_write, database, host_database, read_file


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        context = database()
        self.connection = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.policy = read_policy(encode(policy_data()))

    def run_analysis(self, data, when=REPLAY_TIME):
        raw = data if isinstance(data, bytes) else encode(data)
        return analyze(self.connection, self.policy, raw, when)

    @staticmethod
    def router_event(when=REPLAY_TIME):
        event = synthetic_normal(when)
        event["sources"]["router"]["records"][0]["observed"] = True
        return event

    def test_baseline_reports_timestamp_and_exact_scope(self):
        report = self.run_analysis(synthetic_normal())
        self.assertFalse(report["findings"])
        self.assertEqual(set(report["sources"]), set(SOURCES))
        for source in report["sources"].values():
            self.assertEqual(source["status"], "complete")
            self.assertEqual(source["last_complete"], timestamp(REPLAY_TIME))
            self.assertEqual(source["last_attempt"], timestamp(REPLAY_TIME))
            self.assertTrue(all(item["outcome"] == "clear" for item in source["assessments"]))
        self.assertEqual(report["sources"]["wan_ipv6"]["assessments"][0]["scope"], "approved-vantage-v6")

    def test_replay_smoke(self):
        result = run_replay()
        self.assertEqual(result["mode"], "synthetic")
        self.assertEqual(result["active_findings"], 0)

    def test_finding_classes_from_supervised_observations(self):
        event = self.router_event()
        records = event["sources"]["router"]["records"]
        records[1]["observed"] = True
        records[2]["observed"] = "unapproved-resolver"
        records.append({"check": "config_drift", "scope": "router", "subject": "admin-mode", "observed": "enabled"})
        configured = policy_data()
        configured["settings"].append({"check": "config_drift", "scope": "router",
                                       "subject": "admin-mode", "expected": "disabled"})
        self.policy = read_policy(encode(configured))
        inventory = event["sources"]["inventory"]["records"]
        inventory[0]["zone"] = "guest"
        inventory.extend([
            {"check": "device", "scope": "guest", "subject": "fresh-identifier", "observed": "present", "zone": "guest"},
            {"check": "device", "scope": "iot", "subject": "rotating-id", "asset": "synthetic-laptop",
             "observed": "present", "zone": "iot"},
        ])
        for name in ("wan_ipv4", "wan_ipv6", "segments"):
            event["sources"][name]["records"][0]["observed"] = "reachable"
        event["sources"]["endpoint"]["records"][0]["observed"] = "indicated"
        report = self.run_analysis(event)
        kinds = {(item["source"], item["kind"]) for item in report["findings"]}
        self.assertEqual(kinds, {
            ("inventory", "new_device"), ("inventory", "rotated_identifier"), ("inventory", "zone_drift"),
            ("router", "unexpected_forward"), ("router", "ipv6_pinhole"), ("router", "dns_drift"),
            ("router", "config_drift"), ("wan_ipv4", "wan_exposure"), ("wan_ipv6", "wan_exposure"),
            ("segments", "segment_access"), ("endpoint", "endpoint_indicator"),
        })

    def test_allowed_wan_path_is_exact_and_families_are_separate(self):
        event = synthetic_normal()
        for name in ("wan_ipv4", "wan_ipv6"):
            event["sources"][name]["records"][0]["observed"] = "reachable"
        configured = policy_data()
        configured["allow"].append({"source": "wan_ipv4", "check": "wan_exposure",
                                    "scope": "approved-vantage-v4", "subject": "synthetic-wan-path"})
        self.policy = read_policy(encode(configured))
        report = self.run_analysis(event)
        self.assertEqual([item["source"] for item in report["findings"]], ["wan_ipv6"])

    def test_unverified_paths_and_endpoint_are_unassessed(self):
        event = synthetic_normal()
        for name in ("wan_ipv4", "wan_ipv6", "segments", "endpoint"):
            item = event["sources"][name]["records"][0]
            item["verified"] = False
            item["observed"] = "indicated" if name == "endpoint" else "reachable"
        report = self.run_analysis(event)
        self.assertFalse(report["findings"])
        for name in ("wan_ipv4", "wan_ipv6", "segments", "endpoint"):
            self.assertEqual(report["sources"][name]["status"], "partial")
            self.assertEqual(report["sources"][name]["assessments"][0]["outcome"], "unassessed")
            self.assertIsNone(report["sources"][name]["last_complete"])

    def test_opaque_device_and_unapproved_baseline_remain_unassessed(self):
        event = synthetic_normal()
        event["sources"]["inventory"]["records"][0]["observed"] = "unassessed"
        event["sources"]["router"]["records"][2]["subject"] = "unknown-resolver-role"
        report = self.run_analysis(event)
        self.assertFalse(report["findings"])
        self.assertEqual(report["sources"]["inventory"]["status"], "partial")
        self.assertEqual(report["sources"]["router"]["status"], "partial")

    def test_two_distinct_fresh_confirmations_are_required(self):
        self.run_analysis(self.router_event())
        first = synthetic_normal(REPLAY_TIME + 30)
        report = self.run_analysis(first, REPLAY_TIME + 30)
        self.assertEqual(report["findings"][0]["consecutive_clear"], 1)
        report = self.run_analysis(first, REPLAY_TIME + 31)
        self.assertEqual(report["findings"][0]["consecutive_clear"], 1)
        self.assertEqual(report["sources"]["router"]["reason"], "already_evaluated")
        report = self.run_analysis(synthetic_normal(REPLAY_TIME + 60), REPLAY_TIME + 60)
        self.assertFalse(report["findings"])

    def test_omitting_the_scope_breaks_the_confirmation_streak(self):
        self.run_analysis(self.router_event())
        self.run_analysis(synthetic_normal(REPLAY_TIME + 30), REPLAY_TIME + 30)
        sparse = synthetic_normal(REPLAY_TIME + 60)
        del sparse["sources"]["router"]["records"][0]
        report = self.run_analysis(sparse, REPLAY_TIME + 60)
        self.assertEqual(report["findings"][0]["consecutive_clear"], 0)
        report = self.run_analysis(synthetic_normal(REPLAY_TIME + 90), REPLAY_TIME + 90)
        self.assertEqual(report["findings"][0]["consecutive_clear"], 1)

    def test_failed_collection_preserves_findings_and_last_complete(self):
        self.run_analysis(self.router_event())
        when = REPLAY_TIME + 30
        event = synthetic_normal(when)
        event["sources"]["router"] = {"status": "auth_error", "attempted_at": timestamp(when)}
        report = self.run_analysis(event, when)
        self.assertEqual(report["sources"]["router"]["status"], "auth_error")
        self.assertEqual(report["sources"]["router"]["last_attempt"], timestamp(when))
        self.assertEqual(report["sources"]["router"]["last_complete"], timestamp(REPLAY_TIME))
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn(b'home_perimeter_source_coverage{source="router"} 0', render_metrics(report))

    def test_wrong_source_and_malformed_json_cannot_clear(self):
        self.run_analysis(self.router_event())
        when = REPLAY_TIME + 30
        event = synthetic_normal(when)
        event["sources"]["router"]["records"][0]["check"] = "wan_exposure"
        report = self.run_analysis(event, when)
        self.assertEqual(report["sources"]["router"]["status"], "malformed")
        self.assertEqual(report["sources"]["inventory"]["status"], "complete")
        report = self.run_analysis(b'{"version":1,"version":1}', when + 1)
        self.assertTrue(all(source["status"] == "malformed" for source in report["sources"].values()))
        self.assertEqual(len(report["findings"]), 1)

    def test_stale_disabled_and_missing_remain_distinct(self):
        when = REPLAY_TIME + 301
        event = synthetic_normal()
        del event["sources"]["inventory"]
        configuration = policy_data()
        configuration["freshness_seconds"]["wan_ipv6"] = None
        self.policy = read_policy(encode(configuration))
        report = self.run_analysis(event, when)
        self.assertEqual(report["sources"]["router"]["status"], "stale")
        self.assertEqual(report["sources"]["wan_ipv6"]["status"], "disabled")
        self.assertEqual(report["sources"]["inventory"]["status"], "missing")

    def test_same_timestamp_conflict_and_out_of_order_cannot_clear(self):
        when = REPLAY_TIME + 30
        self.run_analysis(self.router_event(when), when)
        report = self.run_analysis(synthetic_normal(when), when + 1)
        self.assertEqual(report["sources"]["router"]["status"], "conflicting_observation")
        report = self.run_analysis(synthetic_normal(REPLAY_TIME), when + 2)
        self.assertEqual(report["sources"]["router"]["status"], "out_of_order")
        self.assertEqual(len(report["findings"]), 1)

    def test_input_size_timestamp_and_schema_checks(self):
        self.assertRaises(InvalidInput, read_snapshots, b" " * (512 * 1024 + 1), REPLAY_TIME)
        self.assertRaises(InvalidInput, read_snapshots, b'{"version":1,"sources":{},"private":"bad"}', REPLAY_TIME)
        event = synthetic_normal(REPLAY_TIME + 30)
        report = self.run_analysis(event)
        self.assertTrue(all(item["reason"] == "future_timestamp" for item in report["sources"].values()))
        event = synthetic_normal()
        event["sources"]["router"]["records"][0]["subject"] = 'injected"\nvalue'
        report = self.run_analysis(event)
        self.assertEqual(report["sources"]["router"]["reason"], "invalid_identifier")

    def test_aggregate_contains_only_fixed_labels(self):
        event = self.router_event()
        private_identifier = "a0:0b:01:02:03:04"
        event["sources"]["router"]["records"][0]["subject"] = private_identifier
        report = self.run_analysis(event)
        metrics = render_metrics(report).decode("ascii")
        self.assertIn(private_identifier, json.dumps(report))
        self.assertNotIn(private_identifier, metrics)
        self.assertNotIn("synthetic", metrics)
        self.assertIn('home_perimeter_findings{kind="unexpected_forward"} 1', metrics)
        self.assertEqual(len(metrics.splitlines()), 23)

    def test_sql_transaction_rolls_back_on_partial_processing_error(self):
        self.run_analysis(self.router_event())
        when = REPLAY_TIME + 30
        row_count = self.connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        with patch("home_perimeter.engine.MAX_FINDINGS", 0), self.assertRaises(InvalidInput):
            self.run_analysis(synthetic_normal(when), when)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0], row_count)
        stored = self.connection.execute("SELECT consecutive_clear FROM findings").fetchone()[0]
        self.assertEqual(stored, 0)


class HostTests(unittest.TestCase):
    def test_writer_lock_excludes_overlapping_run(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            with host_database(state):
                with self.assertRaises(WriterBusy), host_database(state):
                    self.fail("second writer entered")
            with host_database(state):
                pass

    def test_reject_group_access_symlinks_and_fifos(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "example.json"
            raw.write_bytes(b"{}")
            raw.chmod(0o640)
            with self.assertRaises(InvalidInput):
                read_file(raw)
            raw.chmod(0o600)
            link = root / "link"
            link.symlink_to(raw)
            with self.assertRaises(OSError):
                read_file(link)
            pipe = root / "pipe"
            os.mkfifo(pipe, 0o600)
            with self.assertRaises(InvalidInput):
                read_file(pipe)
            self.assertEqual(read_file(raw), b"{}")

    def test_atomic_interruption_preserves_prior_aggregate(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            output = state / "aggregate.prom"
            atomic_write(output, b"old\n")
            with patch("home_perimeter.storage.os.replace", side_effect=OSError), self.assertRaises(OSError):
                atomic_write(output, b"new\n")
            self.assertEqual(output.read_bytes(), b"old\n")
            self.assertEqual(list(state.glob(".write-*")), [])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_real_cli_creates_private_outputs_and_reports_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "policy.json"
            atomic_write(policy, encode(policy_data()))
            input_path = root / "observation.json"
            state = root / "state"
            with patch("home_perimeter.__main__.time.time", return_value=REPLAY_TIME), contextlib.redirect_stdout(io.StringIO()):
                result = main(["analyze", "--state-dir", str(state), "--input", str(input_path), "--policy", str(policy)])
            self.assertEqual(result, 3)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            for name in ("state.sqlite3", "report.json", "aggregate.prom", "writer.lock"):
                self.assertEqual((state / name).stat().st_mode & 0o777, 0o600)
            report = json.loads((state / "report.json").read_bytes())
            self.assertEqual(report["sources"]["wan_ipv6"]["status"], "missing")


if __name__ == "__main__":
    unittest.main()
