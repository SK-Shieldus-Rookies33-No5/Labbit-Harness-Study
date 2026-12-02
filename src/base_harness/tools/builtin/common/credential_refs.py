"""Shared credential reference resolution, schema helpers, and request leak checks."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import CredentialReference

from .e2e_verdict import _value_encoding_variants

CREDENTIAL_GUIDANCE_SUFFIX = (
    " Use credential_id for operator-provided accounts; use password only for values "
    "created or observed during this run; never pass both."
)
PASSWORD_INPUT_ONLY_ERROR = "참조 경로는 input[type=password] 만 허용"


class CredentialResolutionError(ValueError):
    """Fixed-message validation error that never exposes secret values or IDs."""


@dataclass(frozen=True, slots=True)
class ResolvedLoginCredentials:
    """Resolved login user_id and password kept strictly in local handler variables."""

    user_id: str
    password: str = field(repr=False)
    used_reference: bool
    bound_origin: str | None = None


def snapshot_login_credentials(
    login_credentials: Mapping[str, CredentialReference] | None,
) -> tuple[Mapping[str, CredentialReference], tuple[str, ...]]:
    """Freeze configured credential references and sorted enum IDs at tool creation."""
    if not login_credentials:
        return MappingProxyType({}), ()
    frozen = MappingProxyType(dict(login_credentials))
    return frozen, tuple(sorted(frozen))


def build_credential_schema(
    credential_ids: tuple[str, ...],
    base_properties: dict[str, Any],
    base_required: list[str],
    base_description: str,
) -> tuple[dict[str, Any], list[str], str]:
    """Return tool properties, required list, and description with optional credential_id."""
    if not credential_ids:
        return base_properties, base_required, base_description
    properties = dict(base_properties)
    properties["credential_id"] = {
        "type": "string",
        "enum": list(credential_ids),
        "description": (
            "Operator-configured credential reference ID; provide either credential_id or "
            "password, never both."
        ),
    }
    required = [name for name in base_required if name not in {"password", "user_id"}]
    return properties, required, base_description + CREDENTIAL_GUIDANCE_SUFFIX


def _origin_for_check(url: str) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def resolve_login_credentials(
    args: Mapping[str, Any],
    credentials: Mapping[str, CredentialReference],
    *,
    login_url: str = "",
    page_url: str = "",
) -> ResolvedLoginCredentials:
    """Resolve user_id and password from plaintext args or a bound credential reference."""
    has_password = "password" in args and args.get("password") is not None
    has_cred = "credential_id" in args and args.get("credential_id") is not None
    if has_password and has_cred:
        raise CredentialResolutionError("provide either password or credential_id, not both")
    if not has_password and not has_cred:
        raise CredentialResolutionError("provide either password or credential_id")
    if has_password:
        password = args.get("password")
        user_id = args.get("user_id")
        if not isinstance(password, str) or not password:
            raise CredentialResolutionError("password must be a nonempty string")
        if not isinstance(user_id, str) or not user_id:
            raise CredentialResolutionError("user_id is required with password")
        return ResolvedLoginCredentials(
            user_id=user_id,
            password=password,
            used_reference=False,
        )

    cred_id = args.get("credential_id")
    if not isinstance(cred_id, str) or not cred_id:
        raise CredentialResolutionError("invalid credential reference")
    ref = credentials.get(cred_id)
    if ref is None:
        raise CredentialResolutionError("unknown credential reference")

    raw_user_id = args.get("user_id")
    if raw_user_id is None:
        effective_user_id = ref.user_id
    elif not isinstance(raw_user_id, str) or raw_user_id != ref.user_id:
        raise CredentialResolutionError("user_id does not match the bound credential reference")
    else:
        effective_user_id = ref.user_id

    if ref.origin is not None:
        login_origin = _origin_for_check(login_url)
        page_origin = _origin_for_check(page_url)
        if login_origin != ref.origin or page_origin != ref.origin:
            raise CredentialResolutionError(
                "login URL or page URL origin does not match the bound credential reference"
            )

    return ResolvedLoginCredentials(
        user_id=effective_user_id,
        password=ref.password,
        used_reference=True,
        bound_origin=ref.origin,
    )


def secret_request_variants(secret: str) -> tuple[str, ...]:
    """Return plaintext and non-cryptographic encoding variants via e2e_verdict."""
    return _value_encoding_variants(secret)


def request_contains_secret_variant(
    url: str,
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
    body_bytes: bytes | None,
    variants: tuple[str, ...],
) -> bool:
    """Check whether URL, headers, or request body contain any encoded secret variant."""
    if not variants:
        return False
    if isinstance(url, str) and url and any(variant in url for variant in variants):
        return True
    items = headers.items() if isinstance(headers, Mapping) else headers
    for name, value in items:
        if isinstance(name, str) and any(variant in name for variant in variants):
            return True
        if isinstance(value, str) and any(variant in value for variant in variants):
            return True
    if body_bytes:
        for variant in variants:
            if variant.encode("utf-8") in body_bytes:
                return True
        for encoding in ("utf-8", "latin-1"):
            try:
                body_text = body_bytes.decode(encoding)
            except UnicodeDecodeError:
                continue
            if any(variant in body_text for variant in variants):
                return True
    return False


def is_password_input_handle(handle: Any) -> bool:
    """Verify on the live element handle that it is an input[type=password] element."""
    return bool(
        handle.evaluate(
            "el => el.tagName === 'INPUT' && (el.type || '').toLowerCase() === 'password'"
        )
    )
