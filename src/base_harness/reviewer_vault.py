"""Local reviewer process for explicitly supplied original bytes. No server/agent entry point."""

from __future__ import annotations

import argparse
import fcntl
import hmac
import json
import os
import stat
import sys
from contextlib import contextmanager, suppress
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from base_harness.original_receipts import encode_receipt, receipt_message, verify_receipt

MAGIC = b"BHORIG1\x00"
MAX_BYTES = 16 * 1024 * 1024
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class VaultError(Exception):
    """Path-free status safe for the reviewer's error channel."""


@contextmanager
def directory(path):
    path = Path(path).absolute()
    if ".." in path.parts:
        raise VaultError("unsafe_storage")
    fd = os.open("/", DIR)
    try:
        for part in path.parts[1:]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_private(folder, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=folder)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size > limit
        ):
            raise VaultError("unsafe_storage")
        data = source.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise VaultError("integrity_failure")
        return data


def publish(folder, name, data):
    temp = f".{uuid4().hex}.pending"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
        os.link(temp, name, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temp, dir_fd=folder)
    os.fsync(folder)


def keys(master, salt, runs_root):
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=b"base-harness/local-reviewer/v1\x00" + os.fsencode(runs_root),
    ).derive(master)
    return Ed25519PrivateKey.from_private_bytes(material[:32]), AESGCM(material[32:])


def regular_fd_path(fd: int, error_code: str) -> Path:
    """Resolve a regular file descriptor without trusting a caller-supplied path."""
    try:
        if sys.platform == "darwin":
            raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0", 1)[0]
            if not raw:
                raise OSError("empty descriptor path")
            path = Path(os.fsdecode(raw))
        else:
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if not path.is_absolute():
            raise OSError("descriptor path is not absolute")
        path = path.resolve(strict=True)
        descriptor, target = os.fstat(fd), path.stat()
        if (descriptor.st_dev, descriptor.st_ino) != (target.st_dev, target.st_ino):
            raise OSError("descriptor path changed")
        return path
    except (OSError, ValueError, UnicodeError):
        raise VaultError(error_code) from None


def reviewer_key(fd, roots):
    if fd < 3:
        raise VaultError("reviewer_key_required")
    info = os.fstat(fd)
    if stat.S_ISREG(info.st_mode):
        path = regular_fd_path(fd, "unsafe_key")
        if (
            info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not path.is_absolute()
            or any(path.is_relative_to(r) for r in roots)
        ):
            raise VaultError("unsafe_key")
    elif not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise VaultError("unsafe_key")
    with os.fdopen(os.dup(fd), "rb") as stream:
        master = stream.read(33)
    if len(master) != 32:
        raise VaultError("reviewer_key_required")
    return master


def execute(args):
    vault = args.vault.absolute()
    runs = args.runs_root.absolute()
    if (
        vault.is_relative_to(runs)
        or runs.is_relative_to(vault)
        or ".." in runs.parts
        or runs.resolve() != runs
        or vault.resolve() != vault
    ):
        raise VaultError("unsafe_storage")
    master = reviewer_key(args.key_fd, (vault, runs))
    if args.command == "init":
        with directory(vault.parent) as parent:
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise VaultError("unsafe_storage")
            os.mkdir(vault.name, mode=0o700, dir_fd=parent)
            child = os.open(vault.name, DIR, dir_fd=parent)
            try:
                salt = os.urandom(32)
                public = keys(master, salt, runs)[0].public_key().public_bytes_raw()
                settings = {"salt": salt.hex(), "public_key": public.hex(), "runs_root": str(runs)}
                publish(child, "settings.json", json.dumps(settings).encode())
            finally:
                os.close(child)
            os.fsync(parent)
        return {"public_verification_key": public.hex()}
    with directory(vault) as folder:
        info = os.fstat(folder)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise VaultError("unsafe_storage")
        settings = json.loads(read_private(folder, "settings.json", 16384))
        signer, cipher = keys(master, bytes.fromhex(settings["salt"]), runs)
        public = signer.public_key().public_bytes_raw()
        if settings["runs_root"] != str(runs) or not hmac.compare_digest(
            settings["public_key"], public.hex()
        ):
            raise VaultError("access_denied")
        if args.command == "submit":
            receipt_message(args.run, b"")
            if args.kind != "original":
                return {"status": "original_unavailable", "reason": args.kind}
            if sys.stdin.isatty():
                raise VaultError("original_stream_required")
            if stat.S_ISREG(os.fstat(0).st_mode):
                supplied_path = regular_fd_path(0, "unsafe_storage")
                if supplied_path.is_relative_to(runs) or supplied_path.is_relative_to(vault):
                    return {"status": "original_unavailable", "reason": "stored_copy"}
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            if not data:
                return {"status": "original_unavailable", "reason": "empty_submission"}
            if len(data) > MAX_BYTES:
                raise VaultError("submission_too_large")
            token = os.urandom(16)
            aad = receipt_message(args.run, token)
            nonce = os.urandom(12)
            blob = MAGIC + nonce + cipher.encrypt(nonce, data, MAGIC + aad)
            try:
                publish(folder, token.hex() + ".sealed", blob)
            except OSError:
                raise VaultError("storage_failed") from None
            return {"status": "preserved", "evidence_id": encode_receipt(token, signer.sign(aad))}
        try:
            token = verify_receipt(public, args.run, args.evidence_id)
        except ValueError:
            raise VaultError("access_denied") from None
        try:
            blob = read_private(folder, token.hex() + ".sealed", MAX_BYTES + len(MAGIC) + 28)
        except FileNotFoundError:
            raise VaultError("original_missing") from None
        if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
            raise VaultError("integrity_failure")
        nonce = blob[len(MAGIC) : len(MAGIC) + 12]
        try:
            data = cipher.decrypt(
                nonce, blob[len(MAGIC) + 12 :], MAGIC + receipt_message(args.run, token)
            )
        except InvalidTag:
            raise VaultError("integrity_failure") from None
        output = args.output.absolute()
        if (
            output.resolve() != output
            or output.is_relative_to(vault)
            or output.is_relative_to(runs)
        ):
            raise VaultError("private_output_required")
        with directory(output.parent) as target:
            info = os.fstat(target)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise VaultError("private_output_required")
            publish(target, output.name, data)
        return {"status": "retrieved"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", type=Path, required=True)
    parser.add_argument("--runs-root", type=Path, required=True)
    parser.add_argument("--key-fd", type=int, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    submit = commands.add_parser("submit")
    submit.add_argument("--run", required=True)
    submit.add_argument(
        "--kind", choices=("original", "already_masked", "not_collected"), required=True
    )
    read = commands.add_parser("read")
    read.add_argument("--run", required=True)
    read.add_argument("--evidence-id", required=True)
    read.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = execute(args)
        if result is not None:
            print(json.dumps(result))
    except (OSError, ValueError, TypeError, KeyError, VaultError) as exc:
        code = str(exc) if isinstance(exc, VaultError) else "storage_or_input_failure"
        print(json.dumps({"status": "failed", "code": code}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
