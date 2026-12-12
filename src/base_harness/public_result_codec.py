"""Decode value objects from a published run report."""

from __future__ import annotations


def _validate_json_assurance(doc, *, check_binding=True, revision=None):
    """Reject impossible verdict/tier pairs, state or summary copies that contradict the
    finding rows, an inconsistent tier summary, a broken assurance binding and (when the
    caller names the stored revision) a document that is another revision.

    A historical publication carries no assurance data and passes unchanged."""
    from base_harness.verdict_tiers import validate_public_assurance

    validate_public_assurance(doc, check_binding=check_binding, revision=revision)


def _decode_public_run_result(doc, run, path):
    """Rehydrate the public value objects from a selected report document."""
    from dataclasses import fields, is_dataclass
    from enum import Enum
    from functools import cache
    from types import UnionType
    from typing import Any, get_args, get_origin, get_type_hints

    from base_harness.types import EngineRunResult

    @cache
    def hints(cls):
        return get_type_hints(cls)

    def decode(cls, raw):
        if cls is Any or raw is None:
            return raw
        if get_origin(cls) is UnionType:
            return decode(get_args(cls)[0], raw)
        if get_origin(cls) is tuple:
            return tuple(decode(get_args(cls)[0], item) for item in raw)
        if is_dataclass(cls):
            return cls(
                **{
                    f.name: decode(hints(cls)[f.name], raw[f.name])
                    for f in fields(cls)
                    if f.name in raw
                }
            )
        return cls(raw) if isinstance(cls, type) and issubclass(cls, Enum) else raw

    if doc["run_id"] != run:
        raise ValueError("wrong report run")
    # The decoder never rebuilds a finding and its assessment independently of each other.
    # The binding itself is checked by the callers, against the settlement the bytes embed.
    _validate_json_assurance(doc, check_binding=False)
    # The selected revision is canonical. Public links live on their source rows, whereas
    # EngineRunResult stores the ordered relation as one omit-default tuple.
    if isinstance(doc.get("summary"), dict) and "supersession" in doc["summary"]:
        doc = {**doc, "supersession": [
            {"superseded_id": row["vulnerability_id"], "by_id": link["by"],
             "relation": link["relation"], "match": link["match"]}
            for row in doc["vulnerabilities"] if (link := row.get("supersession"))
        ]}
    for row in doc["state"].get("summaries", []):
        row.setdefault("final_text", "")
    doc.update(
        reports={"run_db": str(path)},
        exports=[],
        worker_artifacts={},
        events_path=str(path),
    )
    result = decode(EngineRunResult, doc)
    if result.supersession:
        import logging

        from base_harness.supersession import links_for_records, reproducible_from_public_rows

        tasks = {t.id: t for d in result.state.decisions for t in d.intents}
        # Verifier subjects are host-private, so only a run without stamping-verifier rows can
        # be recomputed from its public rows; the published revision stays canonical either way.
        if reproducible_from_public_rows(result.vulnerabilities) and (
            links_for_records(result.vulnerabilities, tasks) != result.supersession
        ):
            logging.getLogger("base_harness.run_db").warning(
                "Public rows recompute different supersession links; using the published revision"
            )
    return result
