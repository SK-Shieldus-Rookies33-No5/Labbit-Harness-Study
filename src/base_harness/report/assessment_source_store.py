"""Private byte-preserving storage for a caller-bound public assessment source."""

import hashlib
import os
import stat
import time
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from base_harness.errors import RevisionReadError
from base_harness.settlement import canonical, digest
from base_harness.sqlite_snapshot import lock_private_directory

from .assessment_source import (
    AssessmentSource,
    AssessmentSourceError,
    _fingerprint,
    _require,
    _sha256_text,
    _text,
    read_assessment_source,
)
from .retrospective_accounting import _offline_fingerprint
from .revision_view import open_directory

_ARCHIVE = "source.sqlite3"
_BINDING = "binding.json"
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FREEZE_LOCK_WAIT_SECONDS = 5.0


class AssessmentSourceUnavailable(RuntimeError):
    code = "plan_unavailable"

    def __init__(self):
        super().__init__(self.code)


@dataclass(frozen=True, slots=True)
class FixedAssessmentSource:
    path: Path
    source: AssessmentSource


def _same_directory(path, folder):
    with open_directory(path) as observed:
        _require(os.path.samestat(os.fstat(observed), os.fstat(folder)))


def _private_directory(folder):
    info = os.fstat(folder)
    _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)


def _private_file(folder, name):
    info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    _require(
        stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
        and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o400
    )
    return _fingerprint(info)


def _seal(stream):
    stream.flush()
    os.fchmod(stream.fileno(), 0o400)
    os.fsync(stream.fileno())


def _copy_source(origin, folder, expected_sha256):
    baseline = _offline_fingerprint(origin)
    remaining = baseline[2]
    state = hashlib.sha256()
    with (
        os.fdopen(os.open(origin, _READ), "rb") as source,
        os.fdopen(os.open(_ARCHIVE, _CREATE, 0o600, dir_fd=folder), "wb") as target,
    ):
        _require(_fingerprint(os.fstat(source.fileno())) == baseline)
        while remaining:
            chunk = source.read(min(remaining, 1 << 20))
            _require(bool(chunk))
            target.write(chunk)
            state.update(chunk)
            remaining -= len(chunk)
        _require(not source.read(1) and state.hexdigest() == expected_sha256)
        _require(
            _fingerprint(os.fstat(source.fileno())) == _offline_fingerprint(origin) == baseline
        )
        _seal(target)
    return baseline


def _verify_copy(path, folder, binding, source_args):
    _same_directory(path, folder)
    _private_directory(folder)
    _require(set(os.listdir(folder)) == {_ARCHIVE, _BINDING})
    binding_info = _private_file(folder, _BINDING)
    archive_info = _private_file(folder, _ARCHIVE)
    with os.fdopen(os.open(_BINDING, _READ, dir_fd=folder), "rb") as stream:
        _require(_fingerprint(os.fstat(stream.fileno())) == binding_info)
        _require(stream.read(len(binding) + 1) == binding)
    archive_path = path / _ARCHIVE
    _require(_offline_fingerprint(archive_path) == archive_info)
    result = read_assessment_source(archive_path, **source_args)
    _same_directory(path, folder)
    _require(_private_file(folder, _BINDING) == binding_info)
    _require(_private_file(folder, _ARCHIVE) == archive_info)
    _require(set(os.listdir(folder)) == {_ARCHIVE, _BINDING})
    return FixedAssessmentSource(archive_path, result)


def _remove_staging(root, name, folder):
    try:
        observed = os.stat(name, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not os.path.samestat(observed, os.fstat(folder)):
        return
    for member in (_ARCHIVE, _BINDING):
        with suppress(FileNotFoundError):
            os.unlink(member, dir_fd=folder)
    os.rmdir(name, dir_fd=root)


def _replay_copy(private, root, name, binding, source_args):
    target = os.stat(name, dir_fd=root, follow_symlinks=False)
    fd = os.open(name, _DIRECTORY, dir_fd=root)
    try:
        _require(os.path.samestat(os.fstat(fd), target))
        return _verify_copy(private / name, fd, binding, source_args)
    finally:
        os.close(fd)


def _store_copy(origin, private, root, name, binding, source_args):
    _same_directory(private, root)
    try:
        os.stat(name, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        stored = _replay_copy(private, root, name, binding, source_args)
        os.fsync(root)
        return stored

    staging = f".assessment-{uuid4().hex}"
    os.mkdir(staging, 0o700, dir_fd=root)
    folder = os.open(staging, _DIRECTORY, dir_fd=root)
    try:
        baseline = _copy_source(origin, folder, source_args["expected_sha256"])
        with os.fdopen(os.open(_BINDING, _CREATE, 0o600, dir_fd=folder), "wb") as stream:
            stream.write(binding)
            _seal(stream)
        _verify_copy(private / staging, folder, binding, source_args)
        os.fsync(folder)
        _require(_offline_fingerprint(origin) == baseline)
        _same_directory(private, root)
        _private_directory(root)
        # The owner-only directory lock serializes cooperating writers.
        # Refuse any slot observed before installing the verified directory.
        try:
            os.stat(name, dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AssessmentSourceError()
        os.rename(staging, name, src_dir_fd=root, dst_dir_fd=root)
        os.fsync(root)
        return _verify_copy(private / name, folder, binding, source_args)
    finally:
        try:
            _remove_staging(root, staging, folder)
        finally:
            os.close(folder)


def _source_binding(key, run_id, revision, expected_sha256):
    _require(_text(key) and _text(run_id) and type(revision) is int and 0 <= revision <= 9999)
    _require(_sha256_text(expected_sha256))
    name = f"assessment-source-{digest(key.encode())}"
    args = {"run_id": run_id, "revision": revision, "expected_sha256": expected_sha256}
    return name, canonical(args).encode(), args


@contextmanager
def _locked_private_directory(private, *, deadline):
    with open_directory(private) as root:
        _private_directory(root)
        lock_private_directory(root, deadline)
        yield root


def freeze_assessment_source(origin, private_directory, *, key, run_id, revision, expected_sha256):
    """Install or replay a checked copy in an existing owner-only private directory.

    The key binds the archive hash, run and revision. The caller supplies the
    binding and authenticates any approval separately. Directory lock
    contention can raise AssessmentSourceUnavailable for a same-input retry.
    """
    try:
        origin = Path(origin).absolute()
        private = Path(private_directory).absolute()
        name, binding, source_args = _source_binding(key, run_id, revision, expected_sha256)
        with ExitStack() as stack:
            deadline = time.monotonic() + _FREEZE_LOCK_WAIT_SECONDS
            try:
                root = stack.enter_context(_locked_private_directory(private, deadline=deadline))
            except BlockingIOError as exc:
                raise AssessmentSourceUnavailable() from exc
            stored = _store_copy(origin, private, root, name, binding, source_args)
            _same_directory(private, root)
            _private_directory(root)
            return stored
    except (OSError, RevisionReadError, ValueError, TypeError):
        raise AssessmentSourceError() from None
