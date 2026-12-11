"""Private files, one host writer, and bounded SQLite history."""

from __future__ import annotations

import contextlib
import fcntl
import os
import sqlite3
import stat
import tempfile
from pathlib import Path

from .model import MAX_JSON_BYTES, InvalidInput

FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    source TEXT PRIMARY KEY,
    latest_status TEXT NOT NULL,
    last_attempt INTEGER NOT NULL,
    upstream_attempt INTEGER,
    highwater_observed INTEGER,
    fingerprint TEXT,
    last_complete INTEGER,
    last_complete_scope TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS findings (
    source TEXT NOT NULL,
    check_name TEXT NOT NULL,
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    kind TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    consecutive_clear INTEGER NOT NULL DEFAULT 0,
    clear_at INTEGER,
    PRIMARY KEY (source, check_name, scope, subject, kind)
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    run_at INTEGER NOT NULL,
    snapshot BLOB NOT NULL
);
"""


class WriterBusy(RuntimeError):
    """Another manual or scheduled writer holds this state directory."""


def _private_metadata(metadata: os.stat_result, *, directory: bool) -> None:
    is_kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not is_kind(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077
            or not directory and metadata.st_nlink != 1):
        raise InvalidInput("private_file_permissions_required")


@contextlib.contextmanager
def _open_directory(path: Path):
    descriptor = os.open(path, DIRECTORY_FLAGS)
    try:
        _private_metadata(os.fstat(descriptor), directory=True)
        yield descriptor
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def _open_file(directory: int, name: str, flags: int):
    descriptor = os.open(name, FILE_FLAGS | flags, 0o600, dir_fd=directory)
    try:
        _private_metadata(os.fstat(descriptor), directory=False)
        yield descriptor
    finally:
        os.close(descriptor)


def read_file(path: Path) -> bytes:
    with _open_directory(path.parent) as directory, _open_file(directory, path.name, os.O_RDONLY) as descriptor:
        if os.fstat(descriptor).st_size > MAX_JSON_BYTES:
            raise InvalidInput("input_too_large")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(MAX_JSON_BYTES + 1)
        if len(content) > MAX_JSON_BYTES:
            raise InvalidInput("input_too_large")
        return content


@contextlib.contextmanager
def host_database(state_dir: Path):
    state_dir.mkdir(mode=0o700, exist_ok=True)
    with _open_directory(state_dir) as directory, _open_file(
        directory, "writer.lock", os.O_RDWR | os.O_CREAT,
    ) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WriterBusy from None
        with _open_file(directory, "state.sqlite3", os.O_RDWR | os.O_CREAT):
            for suffix in ("-journal", "-wal", "-shm"):
                try:
                    metadata = os.stat("state.sqlite3" + suffix, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                _private_metadata(metadata, directory=False)
            with database(state_dir / "state.sqlite3") as connection:
                yield connection


@contextlib.contextmanager
def database(path: Path | str = ":memory:"):
    with contextlib.closing(sqlite3.connect(path, timeout=1.0)) as connection:
        connection.row_factory = sqlite3.Row
        # 32 MiB for default 4 KiB pages. DELETE journaling leaves no live WAL.
        connection.execute("PRAGMA page_size=4096")
        connection.execute("PRAGMA max_page_count=8192")
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.executescript(SCHEMA)
        yield connection


def atomic_write(path: Path, payload: bytes) -> None:
    with _open_directory(path.parent) as directory:
        descriptor, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(Path(temporary).name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(Path(temporary).name, dir_fd=directory)
