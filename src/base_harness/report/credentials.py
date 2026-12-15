"""Mask offered credentials on a rendering copy, before escaping or binding the report."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass, replace
from typing import Any

from base_harness.redaction import MASK, run_credential_pattern

# Host decisions, references and private records are not narrative. In particular a PIN
# of "1" must not rewrite job-1, a timestamp, a JSON pointer or a settlement identifier.
_STRUCTURAL = {
    "id", "created_at", "started_at", "ended_at", "field", "reason_code", "reason_codes",
    "proposed_outcome", "status", "action", "kind", "check", "finding_check", "tools",
    "depends_on", "prior_intent_refs", "retry_of", "permission_intents", "worker_artifacts",
    "events_path", "reports", "assurance_policy", "assessment", "supersession",
    "criteria", "required_work", "constraints", "document_hashes",
    "token_usage", "token_usage_by_round",
    "sqli_chain_records", "sqli_review_records", "reason", "settlement",
}
_STRUCTURAL_KEYS = {
    "id", "check", "finding_check", "reason_code", "reason_codes", "schema_version",
    "catalog_digest", "pdf_sha256", "target_kind",
}
_ROW_KEYS = _STRUCTURAL_KEYS | {"section", "number", "scope"}


def _is_identifier(name: object) -> bool:
    return isinstance(name, str) and name.endswith(("_id", "_ids"))


class ReportRedactor:
    def __init__(
        self, credentials: Sequence[str], *, objective_secrets: Sequence[str] = (),
    ) -> None:
        # ENV placeholders can appear inside words. Use the same matches for citation offsets.
        self._pattern = run_credential_pattern(credentials, literals=objective_secrets)

    def public_offset(self, text: str, start: int) -> int:
        """Translate a position in the source text without searching for another occurrence."""
        if self._pattern is None:
            return start
        offset = start
        for match in self._pattern.finditer(text):
            if match.end() > start:
                break
            offset += len(MASK) - len(match[0])
        return offset

    def mask(self, value: Any) -> Any:
        """Keep enum instances, mapping keys and non-string scalars intact."""
        if self._pattern is None:
            return value
        if type(value) is str:
            return self._pattern.sub(MASK, value)
        if is_dataclass(value):
            changes = {}
            for field in fields(value):
                if not field.init or field.name in _STRUCTURAL or _is_identifier(field.name):
                    continue
                original = getattr(value, field.name)
                masked = self.mask(original)
                if masked != original:
                    changes[field.name] = masked
            return replace(value, **changes) if changes else value
        if isinstance(value, Mapping):
            structural = _ROW_KEYS if "item_id" in value else _STRUCTURAL_KEYS
            return {
                key: item if key in structural or _is_identifier(key) else self.mask(item)
                for key, item in value.items()
            }
        if isinstance(value, (tuple, list)):
            return type(value)(self.mask(item) for item in value)
        return value
