import fcntl
import os
import tempfile
import unittest
from pathlib import Path

from home_perimeter.model import FINDING_KINDS, SOURCES
from home_perimeter.publisher import AGGREGATE_FILE, EXPECTATIONS_FILE, publish


NOW = 1_800_000_000


def aggregate():
    rows = [f"home_perimeter_last_run_timestamp_seconds {NOW}"]
    rows += [f'home_perimeter_findings{{kind="{kind}"}} 0' for kind in FINDING_KINDS]
    for source in SOURCES:
        rows += [
            f'home_perimeter_source_last_complete_timestamp_seconds{{source="{source}"}} {NOW - 10}',
            f'home_perimeter_source_coverage{{source="{source}"}} 1',
        ]
    return ("\n".join(rows) + "\n").encode()


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.private = Path(self.root.name) / "private"
        self.private.mkdir(mode=0o700)
        self.textfile = Path(self.root.name) / "textfile"
        self.textfile.mkdir()
        self.incoming = self.private / "aggregate.prom"
        self.incoming.touch(mode=0o600)

    def test_fail_closed_for_identifiers_missing_series_and_invalid_coverage(self):
        original = aggregate()
        self.incoming.write_bytes(original)
        publish("aggregate", self.incoming, self.textfile, now=NOW)
        output = self.textfile / AGGREGATE_FILE
        valid = output.read_bytes()
        self.assertEqual(set(original.splitlines()), set(valid.splitlines()))

        replacements = (
            original + b'home_perimeter_findings{kind="DNS private host"} 1\n',
            original[:-1],
            original.replace(b'coverage{source="inventory"} 1', b'coverage{source="inventory"} 3'),
            original.replace(str(NOW - 10).encode(), str(NOW + 1).encode()),
        )
        for replacement in replacements:
            with self.subTest(replacement=replacement[-80:]):
                self.incoming.write_bytes(replacement)
                with self.assertRaises(ValueError):
                    publish("aggregate", self.incoming, self.textfile, now=NOW)
                self.assertEqual(output.read_bytes(), valid)
                self.assertEqual(list(self.textfile.iterdir()), [output])

    def test_expectations_publish_independently_with_disabled_defaults(self):
        self.incoming.write_text('{"sources":{"inventory":300}}')
        publish("expectations", self.incoming, self.textfile)
        expectations = self.textfile / EXPECTATIONS_FILE
        self.assertIn('home_perimeter_source_expected{source="inventory"} 1\n', expectations.read_text())
        self.assertIn('home_perimeter_source_max_age_seconds{source="inventory"} 300\n', expectations.read_text())
        self.assertIn('home_perimeter_source_expected{source="router"} 0\n', expectations.read_text())
        self.assertFalse((self.textfile / AGGREGATE_FILE).exists())
        for invalid in ('{"sources":{"inventory":true}}', '{"sources":{"inventory":0}}', '{"sources":{"inventory":1,"inventory":2}}'):
            with self.subTest(invalid=invalid):
                self.incoming.write_text(invalid)
                with self.assertRaises(ValueError):
                    publish("expectations", self.incoming, self.textfile)

    def test_rejects_symlink_shared_input_and_overlapping_publication(self):
        self.incoming.write_bytes(aggregate())
        alias = self.private / "alias.prom"
        alias.symlink_to(self.incoming)
        with self.assertRaises(OSError):
            publish("aggregate", alias, self.textfile, now=NOW)
        self.incoming.chmod(0o644)
        with self.assertRaises(ValueError):
            publish("aggregate", self.incoming, self.textfile, now=NOW)
        self.incoming.chmod(0o600)
        directory = os.open(self.textfile, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                publish("aggregate", self.incoming, self.textfile, now=NOW)
        finally:
            os.close(directory)
        self.assertEqual(list(self.textfile.iterdir()), [])
