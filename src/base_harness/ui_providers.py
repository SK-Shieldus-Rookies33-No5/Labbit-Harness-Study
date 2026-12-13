"""UI provider catalog, validation and model probes."""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import select
import stat
import termios
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from dotenv import dotenv_values

from base_harness import worker_profiles
from base_harness.config import ModelConfig, load_model_config, read_experiment_env
from base_harness.errors import ConfigError
from base_harness.redaction import sanitize_output, sanitize_output_text
from base_harness.types import REVIEW_PROFILE_ID, WORKER_PROFILE_ID_RE
from base_harness.ui_config_files import (
    _ID_RE,
    UiJobApiError,
    _validate_id,
    config_lock,
    config_storage_errors,
    staged_json,
)

_ReadEnv = Callable[[str], str | None]
_LoadConfig = Callable[[Path, Mapping[str, str]], ModelConfig]
_MAX_PROVIDER_APPROVAL_BYTES = 65_536
_PRIVATE_PROVIDER_NETWORKS = tuple(
    ipaddress.ip_network(network)
    # Tailscale IPv4 uses shared address space; an exact URL/key approval still applies.
    for network in ("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_DEFAULT_PROVIDER_PROBES = {
    "https://api.openai.com/v1": "OPENAI_API_KEY",
    "https://basalt.ctype.cloud/v1": "BASALT_API_KEY",
}


def _atomic_write_json(target: Path, document: Mapping[str, Any], *, max_bytes: int) -> None:
    content = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(content) > max_bytes:
        raise UiJobApiError(
            HTTPStatus.CONFLICT, "provider_approval_limit", "The provider approval file is full."
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    with staged_json(target, content, fsync=True):
        pass


def _provider_summary(
    provider_id: str,
    raw: Mapping[str, Any],
    api_key_env: str,
    max_output_tokens: int | None,
    *,
    content: bytes,
    read_env: _ReadEnv = read_experiment_env,
) -> dict[str, Any]:
    reasoning = raw.get("reasoning")
    summary: dict[str, Any] = {
        "provider_id": provider_id,
        "schema_version": "provider-1",
        "base_url": str(raw.get("base_url", "")),
        "model": str(raw["model"]),
        "api_key_env": api_key_env,
        "env_configured": bool(read_env(api_key_env)),
        "timeout_s": raw.get("timeout_s"),
        "temperature": raw.get("temperature"),
        "max_output_tokens": max_output_tokens,
        "context_window_tokens": raw.get("context_window_tokens"),
        "context_output_reserve_tokens": raw.get("context_output_reserve_tokens"),
        "prompt_cache_key": raw.get("prompt_cache_key"),
        "supports_tool_choice_none": bool(raw.get("supports_tool_choice_none", False)),
        "api_format": raw.get("api_format", "openai_responses"),
        "anthropic_version": raw.get("anthropic_version"),
        "prompt_cache_ttl": raw.get("prompt_cache_ttl"),
        "reasoning_effort": (reasoning.get("effort") if isinstance(reasoning, Mapping) else None),
        "max_retries": raw.get("max_retries"),
        "retry_backoff_base_s": raw.get("retry_backoff_base_s"),
        "retry_backoff_max_s": raw.get("retry_backoff_max_s"),
    }
    public = sanitize_output(summary)
    public["revision"] = hashlib.sha256(content).hexdigest()
    public["api_key_env"] = api_key_env
    return public


def _catalog_key_env(raw: Mapping[str, Any]) -> str | None:
    """The key variable a provider-1 document names, or None when it names none.

    A `claude_cli` document has no key (the CLI holds its own sign-in), so it yields "".
    """
    if raw.get("api_format") == "claude_cli":
        return ""
    api_key_env = raw.get("api_key_env")
    return api_key_env if isinstance(api_key_env, str) and api_key_env.strip() else None


def list_providers(
    providers_dir: Path,
    *,
    read_env: _ReadEnv = read_experiment_env,
    load_config: _LoadConfig = load_model_config,
) -> list[dict[str, Any]]:
    """Return secret-free summaries of all valid provider-1 files in `providers_dir`."""
    root = providers_dir.resolve()
    if not root.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
            continue
        provider_id = path.stem
        if ".." in provider_id or _ID_RE.fullmatch(provider_id) is None:
            continue
        try:
            content = path.read_bytes()
            raw = json.loads(content.decode("utf-8"))
            if not isinstance(raw, dict) or raw.get("schema_version") != "provider-1":
                continue
            api_key_env = _catalog_key_env(raw)
            if api_key_env is None:
                continue
            validated = load_config(
                path, {api_key_env: "validation-placeholder"} if api_key_env else {}
            )
            if validated.api_key_env != api_key_env:
                continue
        except (ConfigError, OSError, ValueError):
            continue
        items.append(
            _provider_summary(
                provider_id,
                raw,
                validated.api_key_env,
                validated.max_output_tokens,
                content=content, read_env=read_env,
            )
        )
    return items


def get_provider(
    providers_dir: Path,
    provider_id: str,
    *,
    read_env: _ReadEnv = read_experiment_env,
    load_config: _LoadConfig = load_model_config,
) -> dict[str, Any]:
    """Read and validate a single provider-1 JSON file without exposing secrets."""
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    path = root / f"{safe_id}.json"
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != root:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "provider_not_found", "provider not found")
    try:
        content = path.read_bytes()
        raw = json.loads(content.decode("utf-8"))
        if not isinstance(raw, dict):
            raise ConfigError("invalid provider-1 document")
        keyless = raw.get("api_format") == "claude_cli"
        if not keyless and not isinstance(raw.get("api_key_env"), str):
            raise ConfigError("invalid provider-1 document")
        api_key_env = "" if keyless else raw["api_key_env"]
        validated = load_config(path, {} if keyless else {api_key_env: "validation-placeholder"})
        if validated.api_key_env != api_key_env:
            raise ConfigError("provider environment variable name changed during validation")
    except (ConfigError, OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_provider_config", "provider is invalid"
        ) from exc
    return _provider_summary(
        safe_id, raw, validated.api_key_env, validated.max_output_tokens,
        content=content, read_env=read_env,
    )


def _provider_probe_pair(payload: Mapping[str, Any]) -> tuple[str, str]:
    base_url = payload.get("base_url")
    api_key_env = payload.get("api_key_env")
    if (
        set(payload) != {"base_url", "api_key_env"}
        or not isinstance(base_url, str)
        or not isinstance(api_key_env, str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env) is None
    ):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_provider_probe", "Invalid provider settings."
        )
    base_url = base_url.rstrip("/")
    try:
        url = urlsplit(base_url)
        host = url.hostname
        private_http = host == "localhost"
        if url.scheme == "http" and host and not private_http:
            with suppress(ValueError):
                address = ipaddress.ip_address(host)
                private_http = address.is_loopback or any(
                    address in network for network in _PRIVATE_PROVIDER_NETWORKS
                )
        if (
            not host
            or url.username is not None
            or "?" in base_url
            or "#" in base_url
            or "\\" in base_url
            or any(char.isspace() or not char.isprintable() for char in base_url)
            or (url.scheme != "https" and not (url.scheme == "http" and private_http))
        ):
            raise ValueError("invalid URL")
    except ValueError as exc:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_probe_url", "Invalid provider URL."
        ) from exc
    return base_url, api_key_env


def _check_private_file(fd: int) -> None:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("not an operator-owned regular file")


def _provider_probe_approvals(path: Path) -> dict[str, str]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            _check_private_file(stream.fileno())
            raw = stream.read(_MAX_PROVIDER_APPROVAL_BYTES + 1)
        if len(raw) > _MAX_PROVIDER_APPROVAL_BYTES:
            raise ValueError("approval file too large")
        data = json.loads(raw)
        if not isinstance(data, dict) or not all(isinstance(value, str) for value in data.values()):
            raise ValueError("expected URL-to-key-name mapping")
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.SERVICE_UNAVAILABLE,
            "invalid_probe_configuration",
            "Invalid server probe allowlist.",
        ) from exc


def _confirm_provider_probe(base_url: str, api_key_env: str) -> bool:
    challenge = uuid4().hex[:8]
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK)
        try:
            if not os.isatty(fd) or os.tcgetpgrp(fd) != os.getpgrp():
                return False
            original_mode = termios.tcgetattr(fd)
            line_mode = original_mode.copy()
            line_mode[0] = (line_mode[0] & ~(termios.IGNCR | termios.INLCR)) | termios.ICRNL
            line_mode[3] |= termios.ICANON
            prompt = (
                f"\nLLM key destination approval (expires in 25 seconds)\n"
                f"  Destination: {ascii(base_url + '/models')}\n"
                f"  Key variable: {api_key_env}\n"
                "This saves or replaces approval for this URL. "
                f"Type {challenge} to approve, or press Enter to deny: "
            )
            termios.tcsetattr(fd, termios.TCSAFLUSH, line_mode)
            try:
                os.write(fd, prompt.encode("ascii"))
                ready, _, _ = select.select([fd], [], [], 25)
                return (
                    bool(ready)
                    and os.read(fd, 256).decode("ascii", errors="replace").strip() == challenge
                )
            finally:
                termios.tcsetattr(fd, termios.TCSANOW, original_mode)
        finally:
            os.close(fd)
    except (OSError, termios.error):
        return False


def _approve_provider_probe(
    payload: Mapping[str, Any],
    path: Path,
    *,
    confirm: Callable[[str, str], bool] = _confirm_provider_probe,
) -> dict[str, bool]:
    base_url, api_key_env = _provider_probe_pair(payload)
    if _DEFAULT_PROVIDER_PROBES.get(base_url) == api_key_env:
        return {"approved": True}
    try:
        fd = os.open(
            path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
        )
        try:
            _check_private_file(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise UiJobApiError(
                    HTTPStatus.CONFLICT,
                    "provider_approval_pending",
                    "An operator approval is already pending.",
                ) from exc
            allowed = _provider_probe_approvals(path)
            if allowed.get(base_url) == api_key_env:
                return {"approved": True}
            if not confirm(base_url, api_key_env):
                raise UiJobApiError(
                    HTTPStatus.FORBIDDEN,
                    "provider_approval_denied",
                    "No local operator confirmation was received.",
                )
            _atomic_write_json(
                path, {**allowed, base_url: api_key_env}, max_bytes=_MAX_PROVIDER_APPROVAL_BYTES
            )
            return {"approved": True}
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.SERVICE_UNAVAILABLE,
            "invalid_probe_configuration",
            "Could not save server probe approval.",
        ) from exc


def _provider_models(
    payload: Mapping[str, Any],
    approvals_file: Path,
    *,
    key_override: str | None = None,
    read_env: _ReadEnv = read_experiment_env,
) -> dict[str, list[str]]:
    base_url, api_key_env = _provider_probe_pair(payload)
    if (
        _DEFAULT_PROVIDER_PROBES.get(base_url) != api_key_env
        and _provider_probe_approvals(approvals_file).get(base_url) != api_key_env
    ):
        raise UiJobApiError(
            HTTPStatus.FORBIDDEN,
            "provider_probe_not_allowed",
            "Base URL and key name are not enabled for probing.",
        )
    key = (
        key_override
        or read_env(api_key_env)
        or dotenv_values(
            approvals_file.parent / ".env",
            interpolate=False,
        ).get(api_key_env)
    )
    if not key:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "provider_probe_key_missing",
            "The server key is not configured.",
        )
    # Reuse the OpenAI-compatible list endpoint; do not send a generation request.
    deadline = time.monotonic() + 10
    try:
        with httpx.stream(
            "GET",
            f"{base_url}/models",
            headers={"Authorization": f"Bearer {key}"},
            timeout=5,
            follow_redirects=False,
            trust_env=False,
        ) as response:
            if response.status_code in (401, 403):
                raise UiJobApiError(
                    HTTPStatus.BAD_GATEWAY,
                    "provider_probe_auth_failed",
                    "The provider rejected the key.",
                )
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 1_048_576 or time.monotonic() > deadline:
                    raise ValueError("model list exceeded the response size or time limit")
        rows = json.loads(body)["data"]
        if not isinstance(rows, list):
            raise ValueError("invalid model list")
        models = {
            model
            for row in rows
            if isinstance(row, dict)
            and isinstance(model := row.get("id"), str)
            and 0 < len(model) <= 256
            and model.isprintable()
            and key not in model
        }
        if rows and not models:
            raise ValueError("no valid model IDs")
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError) as exc:
        raise UiJobApiError(
            HTTPStatus.BAD_GATEWAY,
            "provider_probe_failed",
            "The provider model list could not be retrieved.",
        ) from exc
    return {"models": sorted(models)}


# Planner transcript replay (ModelConfig.cross_round_delta): set by editing the provider file
# only; the editor form neither shows nor sends it, and an unrelated edit keeps it.
_FILE_ONLY_REPLAY = ("cross_round_delta", "cross_round_delta_rounds")
# Model failover chain (ModelConfig.fallbacks): file-only as well, kept by an unrelated edit.
_FILE_ONLY_FAILOVER = ("fallback_provider_files", "failover_cooldown_s")


class _ValidationEnv(dict[str, str]):
    """Validation environment in which every key variable reads as set.

    A provider's fallback files name their own `api_key_env`; their keys are not needed to
    validate the document, only to run it.
    """

    def get(self, key: str, default: str | None = None) -> str:  # type: ignore[override]
        return "validation-placeholder"


def _check_revision(expected: Any, content: bytes) -> None:
    if expected is None:
        return
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise UiJobApiError(400, "invalid_provider_config", "invalid expected_revision")
    if hashlib.sha256(content).hexdigest() != expected:
        raise UiJobApiError(409, "provider_conflict", "provider changed since it was loaded")


def save_provider(
    providers_dir: Path,
    provider_id: str,
    payload: Mapping[str, Any],
    *,
    create_only: bool,
    read_env: _ReadEnv = read_experiment_env,
    load_config: _LoadConfig = load_model_config,
    runtime_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Validate and atomically write a strict provider-1 JSON file (no secret values)."""
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    with config_storage_errors():
        root.mkdir(parents=True, exist_ok=True)
        with config_lock(root, safe_id, "provider"):
            return _save_provider_locked(
                root / f"{safe_id}.json", safe_id, payload, create_only, read_env,
                load_config, runtime_keys,
            )


def _save_provider_locked(
    target: Path, safe_id: str, payload: Mapping[str, Any], create_only: bool,
    read_env: _ReadEnv, load_config: _LoadConfig, runtime_keys: dict[str, str] | None,
) -> dict[str, Any]:
    if target.is_symlink():
        raise UiJobApiError(HTTPStatus.FORBIDDEN, "unsafe_path", "symlink target is not allowed")
    exists = target.is_file()
    if create_only and exists:
        raise UiJobApiError(HTTPStatus.CONFLICT, "provider_exists", "provider already exists")
    if not create_only and not exists:
        raise UiJobApiError(HTTPStatus.NOT_FOUND, "provider_not_found", "provider not found")

    if "api_key" in payload:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_provider_config",
            "field 'api_key' is forbidden; use 'api_key_env' instead",
        )
    expected = payload.get("expected_revision")
    if create_only and expected is not None:
        raise UiJobApiError(400, "invalid_provider_config", "unexpected revision for create")
    # Editable optional fields an update keeps when the payload omits them.
    preserved_keys = (
        "context_window_tokens",
        "context_output_reserve_tokens",
        "retry_backoff_base_s",
        "retry_backoff_max_s",
        # The form sends "reasoning" only when the operator changes the effort: the summary
        # carries a sanitized `reasoning_effort`, never the stored object, so a form that
        # echoed it back would overwrite the raw value. Explicit null (or "") clears it.
        "reasoning",
        "prompt_cache_key",
        "supports_tool_choice_none",
        "api_format",
        "anthropic_version",
        "prompt_cache_ttl",
    )
    # Valid only with api_format "anthropic" (config.py rejects them otherwise).
    anthropic_only_keys = ("anthropic_version", "prompt_cache_ttl")
    allowed_keys = {
        "expected_revision",
        "schema_version",
        "base_url",
        "model",
        "api_key_env",
        "timeout_s",
        "temperature",
        "max_output_tokens",
        *preserved_keys,
        "max_retries",
    }
    unknown = sorted(set(payload) - allowed_keys)
    if unknown:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_provider_config",
            f"unknown field(s): {unknown}",
        )
    doc: dict[str, Any] = {
        "schema_version": "provider-1",
        "base_url": payload.get("base_url"),
        "model": payload.get("model"),
        "api_key_env": payload.get("api_key_env"),
    }
    if payload.get("schema_version") not in (None, "provider-1"):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_provider_config", "schema_version must be 'provider-1'"
        )
    for opt in ("timeout_s", "temperature", "max_retries"):
        if opt in payload and payload[opt] is not None:
            doc[opt] = payload[opt]
    max_output_tokens = payload.get("max_output_tokens")
    if (
        max_output_tokens is not None
        and max_output_tokens != ""
        and not (type(max_output_tokens) is int and max_output_tokens == 0)
    ):
        doc["max_output_tokens"] = max_output_tokens

    # Clients omit keys they did not change. Explicit null or an empty string clears a field.
    omitted_preserved_keys = [key for key in preserved_keys if key not in payload]
    existing = {}
    if not create_only:
        previous = target.read_bytes()
        _check_revision(expected, previous)
        try:
            existing = json.loads(previous.decode("utf-8"))
            if not isinstance(existing, dict):
                raise ValueError("provider must be a JSON object")
        except ValueError as exc:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_provider_config",
                "existing provider could not be read",
            ) from exc
        # Auth mode, access programs and the planner replay opt-in can only come from the
        # existing provider file.
        for key in (
            *omitted_preserved_keys,
            "auth_mode",
            "access_programs",
            *_FILE_ONLY_REPLAY,
            *_FILE_ONLY_FAILOVER,
        ):
            if key in existing:
                doc[key] = existing[key]
    for key in preserved_keys:
        value = payload.get(key)
        if value is not None and value != "":
            doc[key] = value
    if doc.get("api_format", "openai_responses") != "anthropic":
        # Switching away from Anthropic drops carried-over Anthropic-only settings; an
        # explicit value in the payload is kept so the strict validation below rejects it.
        for key in anthropic_only_keys:
            if key in omitted_preserved_keys:
                doc.pop(key, None)
    if doc.get("api_format", "openai_responses") != "openai_responses":
        # The planner replay opt-in is valid only for the Responses client (config.py).
        for key in _FILE_ONLY_REPLAY:
            doc.pop(key, None)

    try:
        content = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    except (OverflowError, ValueError) as exc:
        raise UiJobApiError(
            400, "invalid_provider_config", "provider contains a value that cannot be stored"
        ) from exc
    with staged_json(target, content) as tmp_path:
        try:
            validated = load_config(tmp_path, _ValidationEnv())
            if validated.api_key_env != doc.get("api_key_env"):
                raise ConfigError("provider environment variable name changed during validation")
        except (ConfigError, OverflowError, ValueError) as exc:
            if isinstance(exc.__cause__, OSError) and not isinstance(
                exc.__cause__, FileNotFoundError
            ):
                raise OSError("cannot read staged configuration") from exc
            message = (
                sanitize_output_text(str(exc))
                if isinstance(exc, ConfigError)
                else "provider contains a value that is out of range"
            )
            raise UiJobApiError(400, "invalid_provider_config", message) from exc
        summary = _provider_summary(
            safe_id, doc, validated.api_key_env, validated.max_output_tokens,
            content=content, read_env=read_env,
        )
    if runtime_keys is not None and any(
        existing.get(key) != doc.get(key) for key in ("base_url", "api_key_env")
    ):
        runtime_keys.pop(safe_id, None)
    return summary


def _resolve_ui_provider_relpath(
    providers_dir: Path, exp_root: Path, raw_id: Any, field_name: str
) -> str | None:
    """Validate a UI provider id and return its path relative to the experiments root."""
    if raw_id is not None and not isinstance(raw_id, str):
        raise UiJobApiError(400, "invalid_job_config", f"{field_name} must be a string or null")
    if raw_id is None or not raw_id.strip():
        return None
    safe_pid = _validate_id(raw_id.strip(), _ID_RE, field_name)
    prov_root = providers_dir.resolve()
    prov_path = prov_root / f"{safe_pid}.json"
    if prov_path.is_symlink() or not prov_path.is_file() or prov_path.parent.resolve() != prov_root:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST, "invalid_job_config", f"unknown {field_name}: {safe_pid}"
        )
    return os.path.relpath(prov_path, exp_root)


def _resolve_worker_profile_provider_files(
    providers_dir: Path, exp_root: Path, raw: Any
) -> dict[str, str]:
    """`worker_profile_provider_ids` 입력을 검증해 `{profile_id: 상대경로}`로 바꾼다."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_job_config",
            "worker_profile_provider_ids must be an object",
        )
    # 빈 값은 키 검증 전에 제거한다(삭제된 프로필 정리 허용).
    active = {
        key: value
        for key, value in raw.items()
        if not (value is None or (isinstance(value, str) and not value.strip()))
    }
    if len(active) > 32:
        raise UiJobApiError(
            HTTPStatus.BAD_REQUEST,
            "invalid_job_config",
            "worker_profile_provider_ids must contain at most 32 entries",
        )
    if not active:
        return {}
    try:
        snapshot = worker_profiles.load_snapshot()
    except (OSError, ValueError) as exc:
        raise UiJobApiError(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            "invalid_worker_profiles",
            "Worker profile configuration could not be loaded.",
        ) from exc
    known = snapshot.profiles
    out: dict[str, str] = {}
    for pid, raw_prov_id in active.items():
        shown = sanitize_output_text(str(pid)[:64])
        # `group:<id>` routes every selected leaf of a task-nature group (leaf keys win).
        group_id = (
            pid.removeprefix(worker_profiles.GROUP_PROVIDER_PREFIX)
            if isinstance(pid, str) and pid.startswith(worker_profiles.GROUP_PROVIDER_PREFIX)
            else None
        )
        if group_id is not None:
            if group_id not in snapshot.groups:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST,
                    "invalid_job_config",
                    f"unknown worker group in worker_profile_provider_ids: {shown}",
                )
        elif not (
            isinstance(pid, str)
            and WORKER_PROFILE_ID_RE.fullmatch(pid)
            and pid != REVIEW_PROFILE_ID
            and pid in known
        ):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_job_config",
                f"invalid worker profile id in worker_profile_provider_ids: {shown}",
            )
        relpath = _resolve_ui_provider_relpath(
            providers_dir, exp_root, raw_prov_id, f"worker_profile_provider_ids[{pid}]"
        )
        if relpath is not None:
            out[pid] = relpath
    return dict(sorted(out.items()))


def delete_provider(
    providers_dir: Path, provider_id: str, *, expected_revision: str | None = None,
    runtime_keys: dict[str, str] | None = None,
) -> None:
    safe_id = _validate_id(provider_id, _ID_RE, "provider_id")
    root = providers_dir.resolve()
    target = root / f"{safe_id}.json"
    if not root.is_dir():
        raise UiJobApiError(404, "provider_not_found", "provider not found")
    with config_storage_errors(), config_lock(root, safe_id, "provider"):
        if target.is_symlink():
            raise UiJobApiError(403, "unsafe_path", "symlink target is not allowed")
        if not target.is_file() or target.parent.resolve() != root:
            raise UiJobApiError(404, "provider_not_found", "provider not found")
        if expected_revision is not None:
            _check_revision(expected_revision, target.read_bytes())
        target.unlink()
        if runtime_keys is not None:
            runtime_keys.pop(safe_id, None)
