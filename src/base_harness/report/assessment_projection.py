"""Build public evidence bytes from the private, scope-filtered assessment selection."""

import base64
import json
import re
from dataclasses import asdict, dataclass
from urllib.parse import unquote, unquote_plus, urlsplit, urlunsplit

from base_harness.errors import RevisionReadError
from base_harness.redaction import (
    _INLINE_URL_RE,
    _PATH_SESSION_RE,
    harvest_record_secrets,
    is_sensitive_name,
    mask_known_secrets,
    mask_record,
)
from base_harness.settlement import canonical, digest

from .assessment_scope import ScopedAssessmentSource
from .assessment_source import _KINDS, AssessmentSourceError, _require
from .revision_view import _decode_json, _unique_keys

_COPY_BYTES = 16 * 1024
_COPY_COUNT = 256
_MIN_HARVEST_LENGTH = 4
_MASKS = {"[masked]", "[redacted]", "[path]"}
_URL_AUTHORITY = re.compile(r"(?i)^(https?://)([^/?#]*)")
_JSON_ESCAPE = re.compile(
    r'\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}'
    r'|\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])'
)


class AssessmentSecretRegistryError(ValueError):
    code = "assessment_secret_registry_invalid"

    def __init__(self):
        super().__init__(self.code)


@dataclass(frozen=True, slots=True)
class AssessmentTrafficColumns:
    url: str
    method: str
    status_code: int | None
    created_at: str


@dataclass(frozen=True, slots=True)
class AssessmentPublicCopy:
    kind: str
    id: str
    worker_run_id: str | None
    sha256: str
    data: bytes
    traffic: AssessmentTrafficColumns | None


@dataclass(frozen=True, slots=True)
class AssessmentEvidenceProjection:
    items: tuple[AssessmentPublicCopy, ...]
    omitted_kinds: tuple[str, ...]


def _sensitive(name):
    return is_sensitive_name(name) or name.lower() == "set-cookie"


def _safe_parameters(text):
    return "&".join(
        field for field in text.split("&") if not _sensitive(unquote_plus(field.split("=", 1)[0]))
    )


def _clean_url(match):
    clean = _URL_AUTHORITY.sub(
        lambda authority: authority[1] + authority[2].rsplit("@", 1)[-1], match.group(),
    )
    parts = urlsplit(clean)
    return urlunsplit((
        parts.scheme, parts.netloc, _PATH_SESSION_RE.sub("", parts.path),
        _safe_parameters(parts.query), parts.fragment,
    ))


def _strip_credentials(value):
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if _sensitive(key):
                continue
            if key in ("headers", "query") and isinstance(item, list):
                item = [
                    entry for entry in item
                    if not (isinstance(entry, dict) and isinstance(entry.get("name"), str)
                            and _sensitive(unquote_plus(entry["name"])))
                ]
            clean[key] = _strip_credentials(item)
        return clean
    if isinstance(value, list):
        return [_strip_credentials(item) for item in value]
    if isinstance(value, str):
        return _INLINE_URL_RE.sub(_clean_url, value)
    return value


def _named_fields(section, name):
    fields = section.get(name, [])
    if fields is None:
        return []
    if not isinstance(fields, list) or any(
        not isinstance(field, dict) or not isinstance(field.get("name"), str) for field in fields
    ):
        raise ValueError
    return fields


def _contains_variant(text, needles):
    if not needles:
        return False
    decoded = _decode_escapes(text)
    return any(
        needle in view
        for view in (text, decoded, unquote(text), unquote(decoded))
        for needle in needles
    )


def _decode_escapes(text):
    return _JSON_ESCAPE.sub(lambda token: json.loads(f'"{token.group()}"'), text)


def _body(section, headers, variants):
    body = section.get("body")
    if not isinstance(body, dict) or not isinstance(body.get("text"), str):
        return
    text = body["text"]
    stripped = text.lstrip()
    content_type = next((
        item.get("value") for item in headers if item["name"].lower() == "content-type"
    ), "")
    if stripped.startswith(("{", "[")):
        parsed = json.loads(text, object_pairs_hook=_unique_keys)
        filtered = _strip_credentials(parsed)
        if filtered != parsed:
            body["text"] = canonical(filtered)
    elif (
        isinstance(content_type, str)
        and "application/x-www-form-urlencoded" in content_type.lower()
    ) or (not content_type and "=" in text and not any(c in text for c in "\n <")):
        filtered = _safe_parameters(text)
        if _contains_variant(unquote_plus(filtered), variants):
            raise ValueError
        body["text"] = filtered


def _clean_transaction(record, variants):
    for name in ("request", "response"):
        section = record.get(name)
        if section is None:
            continue
        if not isinstance(section, dict):
            raise ValueError
        _body(section, _named_fields(section, "headers"), variants)
    return mask_record(record)


def _transactions(kind, data):
    if kind == "traffic":
        yield data
    elif kind == "snapshot" and isinstance(data.get("masked_transaction"), dict):
        yield data["masked_transaction"]


def _secrets(transactions, declared):
    for tx in transactions:
        for name in ("request", "response"):
            if name in tx and tx[name] is not None:
                if not isinstance(tx[name], dict):
                    raise ValueError
                _named_fields(tx[name], "headers")
                _named_fields(tx[name], "query")
    harvested = harvest_record_secrets(transactions, min_length=_MIN_HARVEST_LENGTH)
    values = {value for value in (*declared, *harvested) if value.lower() not in _MASKS}
    for tx in transactions:
        for section in (tx.get("request") or {}, tx.get("response") or {}):
            for item in _named_fields(section, "headers"):
                value = item.get("value")
                if (item["name"].lower() in {"authorization", "proxy-authorization"}
                        and isinstance(value, str) and value.lower().startswith("basic ")):
                    try:
                        token = value[6:].strip()
                        combined = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
                        decoded = combined.decode("utf-8")
                    except (ValueError, UnicodeError):
                        continue
                    # Like URL userinfo, either component can recur on its own.
                    username, separator, password = decoded.partition(":")
                    if separator:
                        values.update(
                            candidate for candidate in (decoded, username, password)
                            if len(candidate) >= _MIN_HARVEST_LENGTH
                            and candidate.lower() not in _MASKS
                        )
    return tuple(sorted(values, key=lambda value: (-len(value), value)))


def _variants(secrets):
    variants = set(secrets)
    for value in secrets:
        raw = value.encode("utf-8")
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encode(raw).decode("ascii")
            variants.update((encoded, encoded.rstrip("=")))
    return variants


def _public_text(text, variants):
    if _contains_variant(text, variants):
        raise ValueError
    decoded = _decode_escapes(text)
    for view in (text, decoded) if text != decoded else (text,):
        for match in _INLINE_URL_RE.finditer(view):
            if _contains_variant(unquote_plus(urlsplit(match.group()).query), variants):
                raise ValueError


def _public_fields(value, variants):
    if isinstance(value, dict):
        for key, item in value.items():
            _public_text(key, variants)
            _public_fields(item, variants)
    elif isinstance(value, list):
        for item in value:
            _public_fields(item, variants)
    elif isinstance(value, str):
        _public_text(value, variants)


def _traffic_columns(data):
    request, response = data.get("request") or {}, data.get("response") or {}
    execution = data.get("execution") or {}
    if not isinstance(execution, dict):
        raise ValueError
    url, method, sent_at = (
        request.get("url", ""), request.get("method", ""), execution.get("sent_at", ""),
    )
    if not all(isinstance(value, str) for value in (url, method, sent_at)):
        raise ValueError
    status = response.get("status")
    if type(status) is int and not -(1 << 63) <= status < (1 << 63):
        raise ValueError
    status_code = status if type(status) is int else None
    return AssessmentTrafficColumns(url, method.upper(), status_code, sent_at)


def _project(row, data, secrets, variants, source_run):
    public = _strip_credentials(data)
    if row.kind == "traffic":
        identity = {
            "run_id": source_run, "transaction_id": row.id, "worker_run_id": row.worker_run_id,
        }
        if not data or any(data.get(key, value) != value for key, value in identity.items()):
            raise ValueError
        # Older public rows can prove identity in the selected row without
        # repeating it in record_json. Bind those fields before public hashing.
        public.update(identity)
        public = _clean_transaction(public, variants)
    elif row.kind == "snapshot" and isinstance(public.get("masked_transaction"), dict):
        public["masked_transaction"] = _clean_transaction(public["masked_transaction"], variants)
    public = mask_known_secrets(public, secrets)
    encoded = canonical(public).encode("ascii")
    if len(encoded) > _COPY_BYTES:
        raise ValueError
    _check_public_projection(public, encoded, variants)
    sha256 = digest(encoded)
    traffic = _traffic_columns(public) if row.kind == "traffic" else None
    metadata = (asdict(traffic) if traffic else {}) | {
        "kind": row.kind, "id": row.id, "worker_run_id": row.worker_run_id, "sha256": sha256,
    }
    _check_public_projection(metadata, canonical(metadata).encode(), variants)
    return AssessmentPublicCopy(row.kind, row.id, row.worker_run_id, sha256, encoded, traffic)


def project_assessment_evidence(
    scoped: ScopedAssessmentSource, *, declared_secrets: tuple[str, ...],
) -> AssessmentEvidenceProjection:
    """Project only selected evidence. The caller confirms declared values and their authority."""
    projection, _ = _project_with_registry(scoped, declared_secrets)
    return projection


def _check_public_projection(document, encoded, variants):
    if variants is None:
        raise ValueError
    _public_fields(document, variants)
    if _contains_variant(encoded.decode("ascii"), variants):
        raise ValueError


def _validate_declared_secrets(declared_secrets):
    if not isinstance(declared_secrets, tuple) or any(
        type(value) is not str or len(value) < 8 or value.lower() in _MASKS
        for value in declared_secrets
    ):
        raise AssessmentSecretRegistryError()
    try:
        for value in declared_secrets:
            value.encode("utf-8")
    except UnicodeError:
        raise AssessmentSecretRegistryError() from None


def _project_with_registry(scoped, declared_secrets):
    _require(isinstance(scoped, ScopedAssessmentSource))
    return project_selected_evidence(scoped.source, declared_secrets=declared_secrets)


def harvest_selected_secrets(source, *, declared_secrets):
    """Return every secret a selection declares or exposes, or None when it cannot be read safely.

    A caller that projects a selection in smaller slices passes the result as
    `observed_secrets` so each slice is still masked with the whole selection's secrets.
    """
    _validate_declared_secrets(declared_secrets)
    try:
        transactions = tuple(
            tx for row in source.evidence for tx in _transactions(row.kind, _decode_json(row.data))
        )
    except RevisionReadError:
        raise AssessmentSourceError() from None
    try:
        return _secrets(transactions, declared_secrets)
    except (ValueError, RecursionError):
        return None


def project_selected_evidence(source, *, declared_secrets, observed_secrets=()):
    """Mask a caller-selected revision slice and return its private output-redaction registry.

    Callers establish their own evidence selection. The result is private until
    their corresponding publication or disclosure gate admits individual copies.
    `observed_secrets` are values `harvest_selected_secrets` found in a wider selection.
    """
    _validate_declared_secrets(declared_secrets)
    if not isinstance(observed_secrets, tuple) or any(
        type(value) is not str for value in observed_secrets
    ):
        raise AssessmentSecretRegistryError()
    omitted = set(source.omitted_kinds)
    try:
        candidates = tuple((row, _decode_json(row.data)) for row in source.evidence)
    except RevisionReadError:
        raise AssessmentSourceError() from None
    transactions = tuple(tx for row, data in candidates for tx in _transactions(row.kind, data))
    items = []
    try:
        secrets = _secrets(transactions, (*declared_secrets, *observed_secrets))
        variants = _variants(secrets)
    except (ValueError, RecursionError):
        omitted.update(row.kind for row, _ in candidates)
        omitted_kinds = tuple(kind for kind in _KINDS if kind in omitted)
        return AssessmentEvidenceProjection((), omitted_kinds), None
    for row, data in candidates:
        try:
            items.append(_project(row, data, secrets, variants, source.run_id))
        except (ValueError, RevisionReadError, RecursionError):
            omitted.add(row.kind)
    if len(items) > _COPY_COUNT:
        omitted.update(item.kind for item in items)
        items.clear()
    omitted_kinds = tuple(kind for kind in _KINDS if kind in omitted)
    return AssessmentEvidenceProjection(tuple(items), omitted_kinds), variants
