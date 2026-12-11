"""Validate private aggregate input and atomically publish fixed-label metrics."""

import argparse
import fcntl
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path

from .model import FINDING_KINDS, SOURCES


MAX_BYTES = 16_384
MAX_SOURCE_AGE = 31 * 86_400
AGGREGATE_FILE = "home_perimeter.prom"
EXPECTATIONS_FILE = "home_perimeter_expectations.prom"
LAST_RUN = "home_perimeter_last_run_timestamp_seconds"


def _label(metric, name, value):
    return f'{metric}{{{name}="{value}"}}'


def _aggregate_metrics(now):
    allowed = {LAST_RUN: (1, now + 60)}
    allowed.update({_label("home_perimeter_findings", "kind", kind): (0, 1_000_000) for kind in FINDING_KINDS})
    allowed.update({_label("home_perimeter_source_last_complete_timestamp_seconds", "source", source): (0, now + 60) for source in SOURCES})
    allowed.update({_label("home_perimeter_source_coverage", "source", source): (0, 1) for source in SOURCES})
    return allowed


def _validate_aggregate(data, now):
    allowed = _aggregate_metrics(now)
    values = {}
    if not data.endswith(b"\n"):
        raise ValueError("aggregate_incomplete")
    for line in data.decode("ascii").split("\n")[:-1]:
        key, separator, value = line.partition(" ")
        if key not in allowed or key in values or not separator or not re.fullmatch(r"0|[1-9][0-9]{0,10}", value):
            raise ValueError("aggregate_series_invalid")
        minimum, maximum = allowed[key]
        number = int(value)
        if not minimum <= number <= maximum:
            raise ValueError("aggregate_value_invalid")
        values[key] = number
    if values.keys() != allowed.keys():
        raise ValueError("aggregate_series_missing")
    for source in SOURCES:
        complete = values[_label("home_perimeter_source_last_complete_timestamp_seconds", "source", source)]
        coverage = values[_label("home_perimeter_source_coverage", "source", source)]
        if complete > values[LAST_RUN] or (coverage and not complete):
            raise ValueError("aggregate_coverage_invalid")
    return _render(values)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("expectations_duplicate_key")
        result[key] = value
    return result


def _validate_expectations(data):
    contents = json.loads(data, object_pairs_hook=_unique_object)
    if not isinstance(contents, dict) or contents.keys() != {"sources"} or not isinstance(contents["sources"], dict):
        raise ValueError("expectations_schema_invalid")
    ages = contents["sources"]
    for source, maximum_age in ages.items():
        if source not in SOURCES or type(maximum_age) is not int or not 1 <= maximum_age <= MAX_SOURCE_AGE:
            raise ValueError("expectations_source_invalid")
    values = {}
    for source in SOURCES:
        values[_label("home_perimeter_source_expected", "source", source)] = int(source in ages)
        values[_label("home_perimeter_source_max_age_seconds", "source", source)] = ages.get(source, 0)
    return _render(values)


def _render(values):
    return "".join(f"{key} {value}\n" for key, value in sorted(values.items())).encode("ascii")


def _check_directory(fd, *, private):
    metadata = os.fstat(fd)
    forbidden = 0o077 if private else 0o002
    if metadata.st_uid != os.geteuid() or metadata.st_mode & forbidden:
        raise ValueError("directory_permissions_invalid")


def _read_private(path):
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _check_directory(directory, private=True)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                    or metadata.st_mode & 0o077 or metadata.st_nlink != 1):
                raise ValueError("input_permissions_invalid")
            data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("input_oversized")
            return data
    finally:
        os.close(directory)


def _write_metrics(directory, name, data):
    temporary = f".home-perimeter-{secrets.token_hex(8)}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def publish(mode, input_path, textfile_dir, now=None):
    directory = os.open(textfile_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _check_directory(directory, private=False)
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        data = _read_private(input_path)
        if mode == "aggregate":
            metric_data = _validate_aggregate(data, int(time.time()) if now is None else now)
            name = AGGREGATE_FILE
        elif mode == "expectations":
            metric_data = _validate_expectations(data)
            name = EXPECTATIONS_FILE
        else:
            raise ValueError("publish_mode_invalid")
        _write_metrics(directory, name, metric_data)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode, input_flag in (("aggregate", "--input"), ("expectations", "--config")):
        command = modes.add_parser(mode)
        command.add_argument(input_flag, dest="input_path", type=Path, required=True)
        command.add_argument("--textfile-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        publish(args.mode, args.input_path, args.textfile_dir)
    except (OSError, ValueError, RecursionError):
        print(f"home-perimeter: {args.mode} metrics publication failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
