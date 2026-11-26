"""Validate the public work claims carried by an approval revision."""

from base_harness.settlement import canonical, identity

_REFERENCE_KINDS = {
    "scope_ref": "scope",
    "completion_ref": "completion",
    "assessment_ref": "assessment",
    "review_ref": "review",
}
_RECORD_FIELDS = {"run_id", "revision", "approval_request_id", "evidence", *_REFERENCE_KINDS}
_ITEM_FIELDS = {
    "id", "request_status", "approval_request_id", "evidence", "assessment", "review",
    "citations", "reasons", *_REFERENCE_KINDS,
}
_PUBLIC_REASONS = {
    "approval_denied", "unauthorized_actor", "scope_mismatch", "invalid_transition",
    "decision_conflict", "missing_summary", "foreign_reference", "row_count_mismatch",
    "hash_mismatch", "missing_citation", "review_disagreement", "insufficient_evidence",
    "deadline_expired", "run_failed", "run_cancelled", "required_work_incomplete",
}


def _require(condition):
    if not condition:
        raise ValueError("invalid approval work projection")


def _text(value):
    return isinstance(value, str) and bool(value)


def _ordered_strings(values):
    _require(isinstance(values, list) and all(map(_text, values)))
    _require(values == sorted(set(values)))
    return set(values)


def _operation(operation):
    _require(isinstance(operation, dict) and operation.keys() == {"resource", "action"})
    _require(all(map(_text, operation.values())))
    return operation["resource"], operation["action"]


def _operations(data):
    operations = data.get("operations")
    _require(isinstance(operations, list))
    pairs = list(map(_operation, operations))
    _require(pairs == sorted(set(pairs)))
    return set(pairs)


def _reference(refs, used, kind, key, owner):
    _require(_text(key))
    envelope = refs.get(key)
    _require(isinstance(envelope, dict) and envelope.keys() == {"kind", "data", *owner})
    _require(envelope["kind"] == kind and all(envelope[k] == v for k, v in owner.items()))
    data = envelope["data"]
    _require(isinstance(data, dict) and identity(envelope) == key)
    used.add(key)
    return data


def _evidence(projected, recorded, owner, scope_ref, completion_ref, scope, completed):
    _require(isinstance(projected, list) and isinstance(recorded, list))
    _require(len(projected) == len(recorded))
    keys = []
    for reference, copy in zip(projected, recorded, strict=True):
        _require(isinstance(reference, dict) and reference.keys() == {"key", "sha256"})
        _require(isinstance(copy, dict) and copy.keys() == {"key", "sha256", "data"})
        _require(_text(reference["key"]) and scope_ref is not None and completion_ref is not None)
        data = copy["data"]
        attribution = owner | {"scope_ref": scope_ref, "completion_ref": completion_ref}
        _require(isinstance(data, dict) and data.keys() == {"operation", "payload", *attribution})
        _require(all(data[key] == value for key, value in attribution.items()))
        operation = _operation(data["operation"])
        _require(operation in scope and operation in completed)
        _require(copy["key"] == reference["key"] and copy["sha256"] == reference["sha256"])
        _require(identity(data) == copy["sha256"])
        keys.append(reference["key"])
    return _ordered_strings(keys)


def _validate_item(item, record, refs, used, run, revision):
    _require(isinstance(record, dict) and record.keys() == _RECORD_FIELDS)
    _require(record["run_id"] == run and type(record["revision"]) is int)
    _require(record["revision"] == revision)
    _require(all(
        record[field] == item[field] for field in ("approval_request_id", *_REFERENCE_KINDS)
    ))

    request = item["request_status"]
    approval_id = item["approval_request_id"]
    assessment, review = item["assessment"], item["review"]
    _require(request in ("none", "approved", "denied", "cancelled", "expired"))
    _require(assessment in ("met", "unmet", "indeterminate", "missing"))
    _require(review in ("agreed", "disagreed", "missing"))
    _require(assessment != "missing" or review == "missing")
    if request == "approved":
        _require(_text(approval_id) and _text(item["scope_ref"]))
    else:
        # Preserve the existing approved-request projection. A terminal request
        # status is public, but the assessment/review envelopes still have no
        # approved request to attribute their records to.
        _require(approval_id is item["scope_ref"] is item["completion_ref"] is None)

    owner = {"run_id": run, "item_id": item["id"], "approval_request_id": approval_id}
    data = {
        kind: _reference(refs, used, kind, item[field], owner)
        for field, kind in _REFERENCE_KINDS.items() if item[field] is not None
    }
    scope, completed = set(), set()
    if "scope" in data:
        _require(data["scope"].keys() == {"operations"})
        scope = _operations(data["scope"])
    if "completion" in data:
        _require(data["completion"].keys() == {"scope_ref", "operations"})
        _require(data["completion"]["scope_ref"] == item["scope_ref"])
        completed = _operations(data["completion"])
        _require(completed <= scope)

    keys = _evidence(
        item["evidence"], record["evidence"], owner, item["scope_ref"], item["completion_ref"],
        scope, completed,
    )
    citations = _ordered_strings(item["citations"])
    _require(citations <= keys and (assessment != "met" or citations))
    if assessment == "missing":
        _require("assessment" not in data and not citations)
    else:
        _require(data.get("assessment") == {
            "assessment": assessment, "citations": item["citations"],
        })
    if review == "missing":
        _require("review" not in data)
    else:
        _require(data.get("review") == {"assessment_ref": item["assessment_ref"], "review": review})

    mechanical = request == "approved" and item["completion_ref"] is not None and bool(keys)
    satisfied = mechanical and assessment == "met" and review == "agreed"
    reasons = _ordered_strings(item["reasons"])
    _require(reasons <= _PUBLIC_REASONS)
    publicly_decidable = {
        "required_work_incomplete": not mechanical,
        "approval_denied": request == "denied",
        "deadline_expired": request == "expired",
        "review_disagreement": review == "disagreed",
    }
    _require(all((reason in reasons) == applies for reason, applies in publicly_decidable.items()))
    if assessment != "met" or review == "missing":
        _require("insufficient_evidence" in reasons)
    elif satisfied:
        _require("insufficient_evidence" not in reasons)
    return mechanical, satisfied, reasons


def _validate_initial_result(decision, all_satisfied, unresolved_reasons):
    stop = decision["stop_reason"]
    if stop == "planner_completed":
        outcome = "achieved" if all_satisfied else "incomplete"
        terminal_reason = None
    else:
        outcome = {"cancelled": "cancelled", "failed": "failed"}.get(
            decision["status"], "incomplete",
        )
        terminal_reason = {
            "deadline_exceeded": "deadline_expired", "cancelled": "run_cancelled",
        }.get(stop, "run_failed" if outcome == "failed" else stop)
    if terminal_reason is not None:
        unresolved_reasons.add(terminal_reason)
    if outcome == "achieved":
        reason = "verified"
    else:
        reason = terminal_reason or next((code for code in (
            "required_work_incomplete", "review_disagreement", "insufficient_evidence",
        ) if code in unresolved_reasons), None)
    _require(decision["objective_outcome"] == outcome and decision.get("reason") == reason)
    _require(decision.get("reasons") == sorted(unresolved_reasons))


def validate_approval_work_projection(document, criteria, run, revision):
    """Compare only facts available in the public revision and registered criteria."""
    objective, records, refs = (document.get(key) for key in (
        "objective", "work_records", "work_record_refs",
    ))
    _require(isinstance(objective, dict) and canonical(objective).encode() == criteria)
    declared = objective.get("required_work")
    _require(isinstance(declared, dict) and all(map(_text, declared)))
    _require(isinstance(records, dict) and records.keys() == declared.keys())
    _require(isinstance(refs, dict))
    decision = document["settlement"]
    items = decision.get("work_items")
    _require(isinstance(items, list) and len(items) == len(declared))

    used, unfinished, unresolved_reasons = set(), [], set()
    all_satisfied = True
    for item_id, item in zip(sorted(declared), items, strict=True):
        _require(isinstance(item, dict) and item.keys() >= _ITEM_FIELDS and item["id"] == item_id)
        mechanical, satisfied, reasons = _validate_item(
            item, records[item_id], refs, used, run, revision,
        )
        if not mechanical:
            unfinished.append(item_id)
        if not satisfied:
            all_satisfied = False
            unresolved_reasons.update(reasons)
    _require(refs.keys() == used and decision.get("unfinished") == unfinished)
    if revision == 0:
        _validate_initial_result(decision, all_satisfied, unresolved_reasons)
