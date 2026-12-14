"""Isolated, resource-bounded Python/JavaScript execution with proxy-forced network egress.

Run untrusted analysis code (parse a captured JS bundle, a JSON or HTML response, or send a
small batch of HTTP requests through the harness recording proxy) in a child process that:

* receives no parent environment: only an explicit minimal set of variables is passed;
* runs in a fresh `0700` temporary directory that is always removed, with caller inputs
  mounted read-only under `inputs/` (`0400` files in a `0500` directory);
* is bounded by a wall-clock timeout, `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_FSIZE` /
  `RLIMIT_NOFILE`, and per-stream output caps, and is killed as a whole process group;
* has no network unless `allow_network=True`, and then only to the configured loopback
  proxy (`allow_network=True` without a proxy fails closed before anything is spawned).

Enforcement layers (strongest first):

1. Offline mode runs the child in a fresh network namespace (`unshare --user --net`) when the
   kernel allows unprivileged user namespaces (`network_isolation="auto"`).
2. Python: a `sitecustomize` audit hook (`sys.addaudithook`, not removable from Python code)
   rejects every socket connection, datagram and name lookup except to the proxy, process
   creation (`subprocess`, `os.system`, `fork`, `exec`, `posix_spawn`), `ctypes` loading, file
   opens outside the interpreter and work directory, and writes outside the work directory.
3. Node: the built-in permission model (`--permission`) confines the file system to the work
   directory and denies child processes, workers, addons and WASI; network is denied unless
   proxy mode adds `--allow-net`, where a preload guard limits `net`/`dns` to the proxy.

Layers 2 and 3 run inside the child, so they are defense in depth rather than a kernel
boundary (proxy mode has no network namespace). Output is redacted with
`base_harness.redaction`, optionally checked against a run secret index, and inspected for
prompt-injection signals before it is returned.

`SandboxStatus`, `SandboxErrorCode` and `NetworkMode` string values are a log contract.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import ipaddress
import json
import os
import re
import resource
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol
from urllib.parse import quote, urlsplit

from base_harness.redaction import (
    MASK,
    expand_literal_secrets,
    sanitize_output_text,
)
from base_harness.safety.injection import PatternOutputGuard

MAX_CODE_BYTES = 32 * 1024
DEFAULT_TIMEOUT_S = 15.0
MAX_TIMEOUT_S = 60.0
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024
MAX_INPUT_FILES = 32
MAX_INPUT_TOTAL_BYTES = 32 * 1024 * 1024
SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin"
_INPUT_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_PROXY_ENV_NAMES = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
)
_WITHHELD = "[withheld: output contained a run secret]"
_READ_CHUNK = 8192
_KILL_GRACE_S = 2.0

Language = Literal["python", "javascript"]
NetworkIsolation = Literal["auto", "netns", "guard"]


class SandboxStatus(StrEnum):
    """Outcome of one sandbox call. Values are a log contract."""

    OK = "ok"
    NONZERO_EXIT = "nonzero_exit"
    TIMEOUT = "timeout"
    REJECTED = "rejected"
    ERROR = "error"


class SandboxErrorCode(StrEnum):
    """Why a call was rejected before spawning, or failed to run. Values are a log contract."""

    PROXY_REQUIRED = "proxy_required"
    INVALID_PROXY_URL = "invalid_proxy_url"
    INVALID_LANGUAGE = "invalid_language"
    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    CODE_TOO_LARGE = "code_too_large"
    INVALID_TIMEOUT = "invalid_timeout"
    INVALID_INPUT = "invalid_input"
    NETNS_UNAVAILABLE = "netns_unavailable"
    SPAWN_FAILED = "spawn_failed"


class NetworkMode(StrEnum):
    """How the child's network was confined. Values are a log contract."""

    NONE = "none"  # offline; the call was rejected or never spawned
    OFFLINE_NETNS = "offline_netns"  # empty network namespace + in-process guard
    OFFLINE_GUARD = "offline_guard"  # in-process guard only
    PROXY = "proxy"  # only the configured proxy is reachable (in-process guard)


class SecretIndex(Protocol):
    """The part of the run secret index the sandbox uses (`secret_index._RunSecretIndex`)."""

    def contains(self, decoded_path: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    """Per-child resource ceilings. `None` leaves that limit at the inherited value."""

    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    address_space_bytes: int | None = 1024 * 1024 * 1024
    file_size_bytes: int | None = 16 * 1024 * 1024
    open_files: int | None = 256
    node_heap_mb: int = 256


@dataclass(frozen=True, slots=True)
class SandboxResult:
    """What one sandbox call did. Stream text is already redacted."""

    status: SandboxStatus
    language: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    error_code: SandboxErrorCode | None = None
    error: str = ""
    network_mode: NetworkMode = NetworkMode.NONE
    injection_signals: tuple[str, ...] = ()
    secret_withheld: tuple[str, ...] = ()  # stream names replaced because a run secret matched
    duration_ms: int = 0
    # Host path of the (now removed) work directory; for tests and host logs, never the model.
    workdir: str = field(default="", repr=False, compare=False)

    def public_dict(self) -> dict[str, object]:
        """The model-facing projection (no host paths)."""
        return {
            "status": self.status.value,
            "language": self.language,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "error_code": self.error_code.value if self.error_code else None,
            "error": self.error,
            "network_mode": self.network_mode.value,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "injection_signals": list(self.injection_signals),
            "secret_withheld": list(self.secret_withheld),
            "duration_ms": self.duration_ms,
        }


DEFAULT_LIMITS = SandboxLimits()


class _Rejected(Exception):
    def __init__(self, code: SandboxErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------- validation


def validate_input_name(name: object) -> str:
    """Accept one flat file name; reject separators, `..`, dot files and control bytes."""
    if not isinstance(name, str) or not _INPUT_NAME_RE.fullmatch(name) or ".." in name:
        raise _Rejected(SandboxErrorCode.INVALID_INPUT, f"invalid input file name: {name!r}")
    return name


@dataclass(frozen=True, slots=True)
class _Proxy:
    url: str
    hosts: frozenset[str]
    endpoints: frozenset[tuple[str, int]]


def _parse_proxy(proxy_url: str, *, require_loopback: bool) -> _Proxy:
    def bad(reason: str) -> _Rejected:
        return _Rejected(SandboxErrorCode.INVALID_PROXY_URL, f"invalid proxy_url: {reason}")

    try:
        parts = urlsplit(proxy_url)
        port = parts.port
    except ValueError as exc:
        raise bad("unparsable") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname or port is None:
        raise bad("expected http(s)://host:port")
    if parts.username is not None or parts.password is not None:
        raise bad("credentials in the proxy URL would reach the child")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise bad("unexpected path, query or fragment")
    host = parts.hostname
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise bad("host does not resolve") from exc
    addresses = {str(info[4][0]) for info in infos}
    if require_loopback and not all(ipaddress.ip_address(a).is_loopback for a in addresses):
        raise bad("proxy must be a loopback address")
    return _Proxy(
        url=f"{parts.scheme}://{parts.netloc}",
        hosts=frozenset({host, *addresses}),
        endpoints=frozenset((a, port) for a in addresses),
    )


# Preferred first: mapping the caller to itself keeps the child an ordinary user inside the
# namespace, so file modes (the `0400` inputs) still bind it. `--map-root-user` (older
# util-linux) makes it namespace root, which bypasses those modes; the Python guard's
# read-only `inputs/` rule then remains the enforcing layer.
_NETNS_USER_MAPS = ("--map-current-user", "--map-root-user")


@functools.cache
def _netns_prefix() -> tuple[str, ...] | None:
    """`unshare` argv prefix for an unprivileged empty network namespace, or None."""
    unshare = shutil.which("unshare")
    if unshare is None or not sys.platform.startswith("linux"):
        return None
    for user_map in _NETNS_USER_MAPS:
        prefix = (unshare, "--user", user_map, "--net", "--")
        try:
            probe = subprocess.run(
                [*prefix, "/bin/true"],
                env={"PATH": SANDBOX_PATH}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=5, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            return prefix
    return None


def netns_available() -> str | None:
    """Absolute `unshare` path when an unprivileged empty network namespace works, else None."""
    prefix = _netns_prefix()
    return prefix[0] if prefix is not None else None


# ----------------------------------------------------------------------- child guards

_PYTHON_GUARD = r'''
"""Sandbox guard installed by base_harness.tools.code_sandbox. Generated; do not edit.

Every value the hook uses is bound into a read-only `functools.partial`, so rebinding this
module's globals or builtins does not change it, and replacing the hook's code is denied (that
write raises the `object.__setattr__` audit event). Audit hooks cannot be removed.
"""
import functools as _functools
import os as _os
import sys as _sys


def _install():
    realpath = _os.path.realpath
    sep = _os.sep
    roots = set(__EXTRA_READ_ROOTS__)
    for entry in (_sys.prefix, _sys.base_prefix, _sys.exec_prefix, _sys.base_exec_prefix,
                  *_sys.path):
        if isinstance(entry, str) and _os.path.isabs(entry):
            roots.add(realpath(entry))
    # A root that is "/" or contains the parent's home or working directory exposes too much.
    deny = __DENY_ANCESTORS_OF__
    read_roots = tuple(sorted(
        r for r in roots
        if r != "/" and not any(d == r or d.startswith(r + sep) for d in deny)
    ))
    workdir = __WORKDIR__
    write_flags = _os.O_WRONLY | _os.O_RDWR | _os.O_CREAT | _os.O_TRUNC | _os.O_APPEND
    config = (
        frozenset(__ALLOW_HOSTS__),
        frozenset(tuple(e) for e in __ALLOW_ENDPOINTS__),
        __ALLOW_PROCESSES__,
        workdir,
        read_roots,
        (workdir, *read_roots),
        frozenset(("/dev/null", "/dev/urandom", "/dev/random", "/dev/zero")),
        frozenset((
            "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
            "os.fork", "os.forkpty", "pty.spawn", "os.startfile",
        )),
        frozenset(("os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.symlink",
                   "os.link", "os.truncate", "os.chown", "os.utime")),
        frozenset(("ctypes", "_ctypes")),
        write_flags,
        _install.__code__.co_filename,
        workdir + sep + "inputs",
    )

    deps = (realpath, _os.fspath, sep, _os.PathLike, isinstance, tuple, str, int, bytes, len,
            any, repr, getattr, PermissionError)

    def hook(config, deps, event, args):
        (realpath, fspath, sep, pathlike, isinstance, tuple_, str_, int_, bytes_, len, any,
         repr, getattr, PermissionError) = deps
        (hosts, endpoints, allow_processes, workdir, read_roots, any_roots, devices,
         process_events, mutate_events, blocked_modules, write_flags, guard_file,
         inputs) = config

        def deny(what):
            raise PermissionError("sandbox: " + what + " is not permitted")

        def under(path, roots):
            return any(path == root or path.startswith(root + sep) for root in roots)

        def resolve(target):
            if isinstance(target, int_):
                return None
            target = fspath(target)
            if isinstance(target, bytes_):
                target = target.decode("utf-8", "surrogateescape")
            return realpath(target)

        if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            address = args[1]
            if not (isinstance(address, tuple_) and len(address) >= 2
                    and (str_(address[0]), address[1]) in endpoints):
                deny("network access to " + repr(address))
        elif event in ("socket.getaddrinfo", "socket.gethostbyname",
                       "socket.gethostbyname_ex"):
            host = args[0]
            if isinstance(host, bytes_):
                host = host.decode("ascii", "replace")
            if host is not None and host not in hosts:
                deny("name resolution of " + repr(host))
        elif event in ("socket.gethostbyaddr", "socket.getnameinfo"):
            deny("reverse name resolution")
        elif event in process_events:
            if not allow_processes:
                deny("process creation")
        elif event == "import":
            if args[0] in blocked_modules:
                deny("importing " + str_(args[0]))
        elif event.startswith("ctypes."):
            deny("ctypes")
        elif event == "object.__setattr__":
            code = getattr(args[0], "__code__", None)
            if getattr(code, "co_filename", None) == guard_file:
                deny("modifying the sandbox guard")
        elif event == "open":
            path = resolve(args[0])
            if path is None or path in devices:
                return
            mode = args[1] if isinstance(args[1], str_) else ""
            flags = args[2] if isinstance(args[2], int_) and args[2] > 0 else 0
            writing = any(c in mode for c in "wax+") or flags & write_flags
            if writing and under(path, (inputs,)):
                deny("writing a read-only input")
            if under(path, (workdir,)):
                return
            if writing:
                deny("writing outside the sandbox")
            if not under(path, read_roots):
                deny("file access outside the sandbox")
        elif event in ("os.listdir", "os.scandir"):
            path = resolve(args[0] if args[0] is not None else ".")
            if path is not None and not under(path, any_roots):
                deny("directory listing outside the sandbox")
        elif event in mutate_events:
            for item in args:
                if isinstance(item, (str_, bytes_, pathlike)):
                    path = resolve(item)
                    if path is not None and not under(path, (workdir,)):
                        deny(event + " outside the sandbox")
                    if path is not None and under(path, (inputs,)):
                        deny(event + " on a read-only input")

    # partial's func and args are read-only, and replacing hook.__code__ is denied below.
    _sys.addaudithook(_functools.partial(hook, config, deps))


_install()
del _install
'''

_NODE_GUARD = r"""'use strict';
// Sandbox network guard installed by base_harness.tools.code_sandbox. Generated; do not edit.
const ALLOW_HOSTS = new Set(__ALLOW_HOSTS__);
const ALLOW_ENDPOINTS = new Set(__ALLOW_ENDPOINTS__);
const net = require('net');
const dns = require('dns');
function deny(what) {
  const error = new Error('sandbox: network access to ' + what + ' is not permitted');
  error.code = 'ERR_ACCESS_DENIED';
  return error;
}
const dgram = require('dgram');
const originalLookup = dns.lookup;
// The proxy speaks TCP only: no datagram may leave (DNS or UDP exfiltration).
for (const name of ['send', 'connect']) {
  dgram.Socket.prototype[name] = function () {
    throw deny('a datagram destination');
  };
}
// Check resolved addresses, not host names: undici's proxy agent connects with the target's
// host name and a custom `lookup` that returns the proxy address.
function checkedLookup(port, base) {
  return function (hostname, options, callback) {
    if (typeof options === 'function') { callback = options; options = {}; }
    base(hostname, options, (error, address, family) => {
      if (error) return callback(error);
      const list = Array.isArray(address) ? address : [{ address, family }];
      for (const item of list) {
        if (!ALLOW_ENDPOINTS.has(item.address + '|' + port)) {
          return callback(deny(item.address + ':' + port));
        }
      }
      return callback(null, address, family);
    });
  };
}
const originalConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  let options;
  let callback;
  if (Array.isArray(args[0])) {
    [options, callback] = args[0];
  } else if (args[0] && typeof args[0] === 'object') {
    [options, callback] = args;
  } else if (typeof args[0] === 'string' && !/^[0-9]+$/.test(args[0])) {
    options = { path: args[0] };
  } else {
    options = { port: args[0], host: typeof args[1] === 'string' ? args[1] : 'localhost' };
    callback = args.find((item) => typeof item === 'function');
  }
  const port = Number(options.port);
  const host = String(options.host === undefined ? 'localhost' : options.host)
    .replace(/^\[|\]$/g, '');
  let error = null;
  if (options.path !== undefined) {
    error = deny('a local socket');
  } else if (net.isIP(host)) {
    if (!ALLOW_ENDPOINTS.has(host + '|' + port)) error = deny(host + ':' + port);
  } else if (!options.lookup && !ALLOW_HOSTS.has(host)) {
    error = deny(host + ':' + port);
  }
  if (error) {
    process.nextTick(() => this.destroy(error));
    return this;
  }
  if (!net.isIP(host)) {
    options = { ...options, lookup: checkedLookup(port, options.lookup || originalLookup) };
  }
  return originalConnect.call(this, options, callback);
};
for (const name of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'reverse']) {
  const original = dns[name];
  if (typeof original !== 'function') continue;
  dns[name] = function (host, ...rest) {
    if (name !== 'reverse' && ALLOW_HOSTS.has(String(host))) {
      return original.call(this, host, ...rest);
    }
    throw deny(String(host));
  };
}
for (const name of Object.keys(dns.promises || {})) {
  if (typeof dns.promises[name] !== 'function' || name === 'Resolver') continue;
  const original = dns.promises[name];
  dns.promises[name] = async function (host, ...rest) {
    if (name.startsWith('lookup') && ALLOW_HOSTS.has(String(host))) {
      return original.call(this, host, ...rest);
    }
    throw deny(String(host));
  };
}
"""


def _python_guard(*, workdir: str, proxy: _Proxy | None, allow_processes: bool) -> str:
    extra = ["/usr/lib", "/usr/lib64", "/usr/share", "/etc/ssl", "/etc/ca-certificates",
             "/etc/pki", "/etc/localtime", "/etc/mime.types"]
    deny = sorted({os.path.realpath(os.path.expanduser("~")), os.path.realpath(os.getcwd())})
    endpoints = sorted(proxy.endpoints) if proxy else []
    hosts = sorted(proxy.hosts) if proxy else []
    return (
        _PYTHON_GUARD.replace("__ALLOW_HOSTS__", repr(hosts))
        .replace("__ALLOW_ENDPOINTS__", repr(endpoints))
        .replace("__ALLOW_PROCESSES__", repr(allow_processes))
        .replace("__WORKDIR__", repr(os.path.realpath(workdir)))
        .replace("__EXTRA_READ_ROOTS__", repr(extra))
        .replace("__DENY_ANCESTORS_OF__", repr(deny))
    )


def _node_guard(proxy: _Proxy) -> str:
    endpoints = sorted(f"{address}|{port}" for address, port in proxy.endpoints)
    return _NODE_GUARD.replace("__ALLOW_HOSTS__", json.dumps(sorted(proxy.hosts))).replace(
        "__ALLOW_ENDPOINTS__", json.dumps(endpoints)
    )


# ------------------------------------------------------------------------ child setup


def _limit(kind: int, value: int | None) -> None:
    if value is None:
        return
    with contextlib.suppress(ValueError, OSError):
        _soft, hard = resource.getrlimit(kind)
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(kind, (value, value))


def _preexec(limits: SandboxLimits, cpu_s: int, address_space: bool) -> Callable[[], None]:
    def apply() -> None:
        # Runs in the child between fork and exec. A limit the kernel refuses is skipped so
        # the remaining ones still apply; the wall-clock timeout and killpg do not depend on it.
        os.umask(0o077)
        _limit(resource.RLIMIT_CPU, cpu_s)
        if address_space:
            _limit(resource.RLIMIT_AS, limits.address_space_bytes)
        _limit(resource.RLIMIT_FSIZE, limits.file_size_bytes)
        _limit(resource.RLIMIT_NOFILE, limits.open_files)
        _limit(resource.RLIMIT_CORE, 0)

    return apply


def _write_private(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _mount_inputs(inputs_dir: Path, input_files: Mapping[str, str | bytes]) -> None:
    if len(input_files) > MAX_INPUT_FILES:
        raise _Rejected(SandboxErrorCode.INVALID_INPUT, f"at most {MAX_INPUT_FILES} input files")
    total = 0
    prepared: list[tuple[str, bytes]] = []
    for name, content in input_files.items():
        validate_input_name(name)
        if isinstance(content, str):
            data = content.encode("utf-8")
        elif isinstance(content, bytes | bytearray | memoryview):
            data = bytes(content)
        else:
            raise _Rejected(SandboxErrorCode.INVALID_INPUT, f"input {name!r} is not str or bytes")
        total += len(data)
        if total > MAX_INPUT_TOTAL_BYTES:
            raise _Rejected(SandboxErrorCode.INVALID_INPUT, "input files exceed the size limit")
        prepared.append((name, data))
    for name, data in prepared:
        _write_private(inputs_dir / name, data, 0o400)
    os.chmod(inputs_dir, 0o500)


def _proxy_env_url(proxy: _Proxy, credentials: tuple[str, str] | None) -> str:
    """The proxy URL the child sees; host-issued session credentials ride in its userinfo."""
    if credentials is None:
        return proxy.url
    scheme, _, netloc = proxy.url.partition("://")
    user, password = (quote(part, safe="") for part in credentials)
    return f"{scheme}://{user}:{password}@{netloc}"


def _environment(
    *, tmpdir: Path, language: str, proxy: _Proxy | None,
    ca_file: Path | None, guard_dir: Path | None,
    proxy_credentials: tuple[str, str] | None = None,
) -> dict[str, str]:
    env = {
        "PATH": SANDBOX_PATH,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "TMPDIR": str(tmpdir),
        "NO_PROXY": "",
        "no_proxy": "",
    }
    if language == "python" and guard_dir is not None:
        env["PYTHONPATH"] = str(guard_dir)
    for name in _PROXY_ENV_NAMES:
        env[name] = _proxy_env_url(proxy, proxy_credentials) if proxy else ""
    if proxy is not None and language == "javascript":
        env["NODE_USE_ENV_PROXY"] = "1"
    if proxy is not None and ca_file is not None:
        env["SSL_CERT_FILE"] = env["REQUESTS_CA_BUNDLE"] = str(ca_file)
        env["NODE_EXTRA_CA_CERTS"] = str(ca_file)
    return env


# --------------------------------------------------------------------------- execution


def _collect(
    process: subprocess.Popen[bytes], deadline: float, cap: int
) -> tuple[bytes, bytes, bool, bool, bool]:
    """Drain both pipes until EOF or the deadline, keeping at most `cap` bytes of each."""
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = {"stdout": False, "stderr": False}
    selector = selectors.DefaultSelector()
    assert process.stdout is not None and process.stderr is not None
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    timed_out = False
    exited_at: float | None = None
    try:
        while selector.get_map():
            now = time.monotonic()
            if now >= deadline:
                timed_out = not _has_exited(process)
                break
            if _has_exited(process):
                # The child exited but a descendant may still hold a pipe open; give it a
                # moment, then stop reading (the group is killed afterwards either way).
                exited_at = exited_at or now
                if now - exited_at > 0.5:
                    break
            for key, _ in selector.select(timeout=min(0.1, deadline - now)):
                name = key.data
                chunk = os.read(key.fd, _READ_CHUNK)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                room = cap - len(buffers[name])
                if room > 0:
                    buffers[name] += chunk[:room]
                if len(chunk) > room:
                    truncated[name] = True
    finally:
        selector.close()
    return (bytes(buffers["stdout"]), bytes(buffers["stderr"]), truncated["stdout"],
            truncated["stderr"], timed_out)


def _has_exited(process: subprocess.Popen[bytes]) -> bool:
    """True once the child exited, without reaping it.

    An unreaped leader keeps its process group ID reserved, so the later `killpg` cannot hit
    an unrelated group that reused the PID.
    """
    if process.returncode is not None:
        return True
    try:
        return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=_KILL_GRACE_S)


def _decode(data: bytes, cap: int) -> str:
    # A cut inside a multi-byte sequence decodes as U+FFFD instead of failing.
    return data[:cap].decode("utf-8", errors="replace")


def _redact(
    text: str, *, secrets: Sequence[str], workdir: str, secret_index: SecretIndex | None
) -> tuple[str, bool]:
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, MASK)
    text = sanitize_output_text(text, redact_paths=False)
    real = os.path.realpath(workdir)
    for path in {real, workdir}:
        text = text.replace(path, "<sandbox>")
    if secret_index is not None and text:
        try:
            if secret_index.contains(text):
                return _WITHHELD, True
        except Exception:  # an unreadable index cannot certify absence: fail closed
            return _WITHHELD, True
    return text, False


def run_code(
    language: str,
    code: str,
    *,
    allow_network: bool = False,
    proxy_url: str | None = None,
    proxy_ca_file: str | os.PathLike[str] | None = None,
    input_files: Mapping[str, str | bytes] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    limits: SandboxLimits = DEFAULT_LIMITS,
    known_secrets: Sequence[str] = (),
    secret_index: SecretIndex | None = None,
    python_executable: str | None = None,
    node_executable: str | None = None,
    network_isolation: NetworkIsolation = "auto",
    require_loopback_proxy: bool = True,
    allow_subprocess: bool = False,
    proxy_credentials: tuple[str, str] | None = None,
) -> SandboxResult:
    """Run `code` once in an isolated child and return its redacted, bounded result.

    Never raises for caller mistakes: validation failures return `status=rejected` with an
    `error_code`, and nothing is spawned. `allow_subprocess` is a host-only switch (tests,
    trusted tooling); the model-facing tool never sets it.

    `proxy_credentials` is a host-issued, per-call (user, password) proxy session (Iter67:
    it attributes the child's captures to one worker). `proxy_url` itself must still carry
    no userinfo; the pair is added only to the child's proxy variables, and both values are
    masked in every returned stream and message.
    """
    started = time.monotonic()
    language = "javascript" if language in {"js", "node"} else language

    def rejected(code_: SandboxErrorCode, message: str, workdir: str = "") -> SandboxResult:
        return SandboxResult(
            status=SandboxStatus.REJECTED, language=language, error_code=code_, error=message,
            duration_ms=int((time.monotonic() - started) * 1000), workdir=workdir,
        )

    if language not in {"python", "javascript"}:
        return rejected(SandboxErrorCode.INVALID_LANGUAGE, f"unsupported language: {language!r}")
    if not isinstance(code, str) or len(code.encode("utf-8", "surrogatepass")) > MAX_CODE_BYTES:
        return rejected(SandboxErrorCode.CODE_TOO_LARGE, f"code exceeds {MAX_CODE_BYTES} bytes")
    if (
        isinstance(timeout_s, bool) or not isinstance(timeout_s, int | float)
        or not 0 < timeout_s <= MAX_TIMEOUT_S
    ):
        return rejected(
            SandboxErrorCode.INVALID_TIMEOUT, f"timeout_s must be in (0, {MAX_TIMEOUT_S:g}]"
        )
    proxy: _Proxy | None = None
    if allow_network:
        if not proxy_url:
            return rejected(
                SandboxErrorCode.PROXY_REQUIRED,
                "allow_network requires the recording proxy; refusing direct egress",
            )
        try:
            proxy = _parse_proxy(proxy_url, require_loopback=require_loopback_proxy)
        except _Rejected as exc:
            return rejected(exc.code, str(exc))
    if language == "python":
        runtime = python_executable or sys.executable
        if not runtime or not os.path.isfile(runtime):
            return rejected(SandboxErrorCode.RUNTIME_UNAVAILABLE, "python runtime not found")
    else:
        runtime = node_executable or shutil.which("node") or ""
        if not runtime:
            return rejected(SandboxErrorCode.RUNTIME_UNAVAILABLE, "node is not installed")
    unshare: tuple[str, ...] | None = None
    if proxy is None and network_isolation != "guard":
        unshare = _netns_prefix()
        if unshare is None and network_isolation == "netns":
            return rejected(SandboxErrorCode.NETNS_UNAVAILABLE, "network namespace unavailable")
    if proxy is not None:
        network_mode = NetworkMode.PROXY
    else:
        network_mode = NetworkMode.OFFLINE_NETNS if unshare else NetworkMode.OFFLINE_GUARD

    if proxy_credentials is not None and (
        len(proxy_credentials) != 2
        or not all(isinstance(part, str) and part for part in proxy_credentials)
    ):
        return rejected(SandboxErrorCode.INVALID_PROXY_URL, "invalid proxy session credentials")
    session_secrets: tuple[str, ...] = ()
    if proxy is not None and proxy_credentials is not None:
        user, password = proxy_credentials
        # Raw, percent-encoded and the Basic header token: any form the child could print.
        basic = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        session_secrets = (password, quote(password, safe=""), user, basic)
    secrets = expand_literal_secrets((*known_secrets, *session_secrets))
    cap = max(1, int(limits.max_output_bytes))
    tempdir = tempfile.TemporaryDirectory(prefix="bh-sandbox-", ignore_cleanup_errors=True)
    workdir = tempdir.name
    process: subprocess.Popen[bytes] | None = None
    try:
        root = Path(workdir)
        os.chmod(root, 0o700)
        inputs_dir, tmpdir, guard_dir = root / "inputs", root / "tmp", root / ".sandbox"
        for directory in (inputs_dir, tmpdir, guard_dir):
            directory.mkdir(mode=0o700)
        try:
            _mount_inputs(inputs_dir, input_files or {})
        except _Rejected as exc:
            return rejected(exc.code, str(exc), workdir)
        except OSError as exc:  # e.g. a planted symlink: O_EXCL | O_NOFOLLOW refuses it
            return rejected(
                SandboxErrorCode.INVALID_INPUT, f"input mount failed: {type(exc).__name__}", workdir
            )
        ca_path: Path | None = None
        if proxy is not None and proxy_ca_file is not None:
            try:
                ca_bytes = Path(proxy_ca_file).read_bytes()
            except OSError as exc:
                return rejected(SandboxErrorCode.INVALID_PROXY_URL, f"proxy CA unreadable: {exc}",
                                workdir)
            ca_path = guard_dir / "proxy-ca.pem"
            _write_private(ca_path, ca_bytes, 0o400)

        if language == "python":
            script = root / "main.py"
            _write_private(script, code.encode("utf-8", "surrogatepass"), 0o400)
            _write_private(guard_dir / "sitecustomize.py", _python_guard(
                workdir=workdir, proxy=proxy, allow_processes=allow_subprocess,
            ).encode(), 0o400)
            argv = [runtime, "-B", "-s", str(script)]
            address_space = True
        else:
            script = root / "main.js"
            _write_private(script, code.encode("utf-8", "surrogatepass"), 0o400)
            argv = [
                runtime, "--permission", f"--allow-fs-read={workdir}",
                f"--allow-fs-write={tmpdir}", f"--max-old-space-size={limits.node_heap_mb}",
            ]
            if allow_subprocess:
                argv.append("--allow-child-process")
            if proxy is not None:
                guard = guard_dir / "net-guard.cjs"
                _write_private(guard, _node_guard(proxy).encode(), 0o400)
                argv += [
                    "--allow-net", "--disable-warning=ExperimentalWarning", "--require", str(guard),
                ]
            argv.append(str(script))
            # V8 reserves far more virtual memory than it uses; the heap flag bounds it instead.
            address_space = False
        os.chmod(guard_dir, 0o500)
        if unshare:
            argv = [*unshare, *argv]

        env = _environment(
            tmpdir=tmpdir, language=language, proxy=proxy, ca_file=ca_path,
            guard_dir=guard_dir,
            proxy_credentials=proxy_credentials if proxy is not None else None,
        )
        cpu_s = int(timeout_s) + 1
        try:
            process = subprocess.Popen(  # noqa: S603 - argv is built from fixed parts
                argv, cwd=workdir, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True, close_fds=True,
                preexec_fn=_preexec(limits, cpu_s, address_space),  # noqa: PLW1509
            )
        except OSError as exc:
            return SandboxResult(
                status=SandboxStatus.ERROR, language=language,
                error_code=SandboxErrorCode.SPAWN_FAILED, error=f"{type(exc).__name__}: {exc}",
                network_mode=network_mode, workdir=workdir,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        raw_out, raw_err, out_cut, err_cut, timed_out = _collect(
            process, started + float(timeout_s), cap
        )
        _kill_group(process)
        exit_code = process.returncode
        stdout, out_hit = _redact(
            _decode(raw_out, cap), secrets=secrets, workdir=workdir, secret_index=secret_index
        )
        stderr, err_hit = _redact(
            _decode(raw_err, cap), secrets=secrets, workdir=workdir, secret_index=secret_index
        )
        signals = PatternOutputGuard().inspect("code_sandbox", f"{stdout}\n{stderr}")
        if timed_out:
            status = SandboxStatus.TIMEOUT
        elif exit_code == 0:
            status = SandboxStatus.OK
        else:
            status = SandboxStatus.NONZERO_EXIT
        return SandboxResult(
            status=status, language=language, exit_code=None if timed_out else exit_code,
            stdout=stdout, stderr=stderr, stdout_truncated=out_cut, stderr_truncated=err_cut,
            timed_out=timed_out, network_mode=network_mode, injection_signals=signals,
            secret_withheld=tuple(
                name for name, hit in (("stdout", out_hit), ("stderr", err_hit)) if hit
            ),
            duration_ms=int((time.monotonic() - started) * 1000), workdir=workdir,
        )
    finally:
        if process is not None:
            if process.returncode is None:
                _kill_group(process)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
        tempdir.cleanup()
        if os.path.exists(workdir):  # read-only trees left by the child: force and retry
            for path, dirs, _files in os.walk(workdir):
                for name in (path, *(os.path.join(path, d) for d in dirs)):
                    with contextlib.suppress(OSError):
                        os.chmod(name, 0o700)
            shutil.rmtree(workdir, ignore_errors=True)
