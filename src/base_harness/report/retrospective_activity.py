"""Aggregate activity recorded in published report JSON. No runtime inputs."""

from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
import re
from urllib.parse import unquote, urlsplit

from base_harness.types import StopReason


_ACTIVITY = "state.summaries.tool_activities"
_ACTIVITY_PREVIEW = _ACTIVITY + ".preview"
_INVENTORY = "state.summaries.transaction_ids"
_BOUND = "vulnerabilities.finding.evidence_and_bound_public_snapshots"
_PATHS = "archived_observed_urls_and_objective_scope"
_STOPS = "state.summaries.stop_reason"
_CONTEXT = re.compile(r"cr1-[0-9a-f]{32}")
_MASKS = ("[masked]", "[redacted]", "[path]")
_VERIFIERS = frozenset({
    "report_finding", "report_review", "sqli_verify", "blind_sqli_verify", "benchmark_verify",
    "sqlmap_sqli_scan", "xss_verify_reflected", "xss_verify_dom", "xss_verify_stored",
    "xss_verify_stored_generic", "file_download_verify", "file_download_verify_flow",
    "bola_verify_case",
    "xss_verify_admin_stored",
})
_TX_FIELDS = ("captured_http_transactions_total", "cited_http_transactions_unique",
              "cited_reference_copy_transactions_unique", "uncited_http_transactions_total",
              "uncited_no_response_transactions_total")
_PATH_FIELDS = ("observed_in_scope_endpoint_paths_count", "endpoint_paths_with_finding_records_count",
                "with_pass_or_fail_records_count", "with_review_only_records_count",
                "observed_endpoint_paths_without_finding_records_count")
_LOGIN_FIELDS = ("browser_login_attempts", "browser_login_ok_count", "browser_login_failure_count",
                 "duplicate_context_rejections_count", "unclassified_non_ok_count",
                 "browser_login_error_count")
# Only fixed text from the tool executor or agent loop may be repeated here.
_AUTH_PREVIEW_EXACT = {
    "invalid_args": ("arguments could not be parsed",),
    "skipped": (
        "Response hit the output limit; re-issue the call with complete arguments.",
        "time budget exhausted; no more tool calls",
        "finding limit reached; no more tool calls are allowed for this run",
        "tool call budget exhausted",
        "You are repeating the same call; change approach or finish.",
    ),
}
_AUTH_PREVIEW_PREFIXES = {
    "error": (("invalid handler return type: ", "invalid handler return type"),),
    "invalid_args": (("invalid arguments: ", "invalid arguments"),),
    "blocked": (("blocked by policy [", "blocked by policy"),),
    "timeout": (("tool timed out after ", "tool timed out"), ("not started: ", "not started")),
}
_CONTEXT_FIELDS = ("cited_snapshots_with_context_ref_count", "cited_snapshots_without_context_ref_count",
                   "distinct_context_ref_count")
_ATTEMPT_FIELDS = ("total_tool_attempts_count", "failed_or_blocked_attempts_count",
                   "finding_producing_calls_count", "guard_skipped_tool_calls_count",
                   "workers_stopped_by_max_tool_calls", "stop_reason_counts")
_UNKNOWN_AUTH = "not_recorded_in_summary_receipt_or_ambiguous_archive"
_PATH_DESCRIPTION = {
    "unit": "normalized_endpoint_path_method_agnostic",
    "description": "Counts observed URL paths. HTTP method and parameter coverage are unestablished.",
}


_SQLI_VERIFY_ERRORS = (
    ("Include ALL endpoint samples in collection order", "subset_or_order_guard_rejected"),
    ("Use HTTP attempts from this run; completed responses need evidence",
     "missing_or_cross_run_evidence_rejected"),
    ("Call sqli_plan in this run before sqli_verify.", "plan_missing_rejected"),
    ("A finding was already recorded for this plan", "duplicate_finding_rejected"),
    ("parameter must match this run's SQLi plan.", "plan_parameter_mismatch_rejected"),
    ("Transaction history changed since sqli_plan", "plan_scope_broken_rejected"),
    ("No HTTP attempts to the planned endpoint after sqli_plan", "no_planned_attempts_rejected"),
)


def _observed(value, source):
    return {"value": value, "status": "observed", "source": source}


def _unknown(source, reason, status="not_derivable"):
    return {"value": None, "status": status, "source": source, "reason": reason}


def _unavailable(fields, source, reason, status="not_derivable"):
    return {name: _unknown(source, reason, status) for name in fields}


def _unrecorded(reason):
    def absent(fields, source):
        return _unavailable(fields, source, reason, "not_recorded")

    return {
        "attempt_accounting": {
            **absent(_ATTEMPT_FIELDS, _ACTIVITY),
            "verifier_invocations": {
                **_unknown(_ACTIVITY, reason, "not_recorded"), "by_tool": None,
                "executed_total": None, "ok_results": None, "error_results": None,
                "other_non_ok_results": None,
            },
        },
        "transaction_accounting": absent(_TX_FIELDS, _INVENTORY),
        "endpoint_path_accounting": {**_PATH_DESCRIPTION, **absent(_PATH_FIELDS, _PATHS)},
        "authentication_accounting": {
            **absent(_LOGIN_FIELDS, _ACTIVITY), **absent(_CONTEXT_FIELDS, _BOUND),
            "status": "not_recorded", "auth_exploration_state": _UNKNOWN_AUTH,
            "declared_auth_header_status": "not_recorded", "authenticated_exploration_incomplete": None,
            "by_worker_run_id": None, "has_any_login_success": None, "has_any_login_failure": None,
            "successful_worker_run_ids": None, "failed_worker_run_ids": None,
        },
    }


def _public_id(identifier):
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", identifier) and not re.search(
        r"(?:cr1-[0-9a-f]{32}|ctx-[0-9]+)", identifier
    ):
        return identifier
    return "id:" + sha256(identifier.encode("utf-8", "surrogatepass")).hexdigest()


def _attempts(summaries, has_findings, triggers):
    results = Counter()
    stops = Counter()
    maxed = []
    by_tool = defaultdict(Counter)
    errors = Counter()
    for row in summaries:
        stop = row.get("stop_reason")
        if isinstance(stop, str) and stop in StopReason:
            stops[stop] += 1
        else:
            triggers.add("stop_reason:not_recorded")
        if stop == "max_tool_calls":
            maxed.append({k: _public_id(row[k]) for k in ("intent_id", "worker_run_id")})
        for activity in row["tool_activities"]:
            tool, status = activity["tool_name"], activity["status"]
            results[status] += 1
            if tool not in _VERIFIERS:
                continue
            group = by_tool[tool]
            group["executed"] += 1
            field = {"ok": "ok_results", "error": "error_results"}.get(status, "other_non_ok_results")
            group[field] += 1
            if tool == "sqli_verify" and status == "error":
                preview = activity.get("preview")
                category = "other_error"
                if isinstance(preview, str):
                    for prefix, name in _SQLI_VERIFY_ERRORS:
                        if preview.startswith(prefix):
                            category = name
                            break
                errors[category] += 1
    totals = sum(by_tool.values(), Counter())
    invocations = {name: {k: counts[k] for k in (
        "executed", "ok_results", "error_results", "other_non_ok_results"
    )} for name, counts in sorted(by_tool.items())}
    if errors:
        invocations["sqli_verify"]["error_breakdown"] = dict(errors)
    missing_stop = _unknown(_STOPS, "worker_stop_reason_missing_or_invalid", "not_recorded")
    return {
        "total_tool_attempts_count": _observed(results.total(), _ACTIVITY),
        "failed_or_blocked_attempts_count": _observed(results.total() - results["ok"], _ACTIVITY),
        "finding_producing_calls_count": (
            _unknown(_ACTIVITY, "no_direct_per_finding_call_id_link_in_public_record")
            if has_findings else _observed(0, "vulnerabilities")
        ),
        "guard_skipped_tool_calls_count": _unknown(
            _ACTIVITY, "loop_guard_skips_do_not_emit_tool_results_in_public_summaries"
        ),
        "stop_reason_counts": (_observed(dict(stops), _STOPS)
                               if stops.total() == len(summaries) else missing_stop),
        "workers_stopped_by_max_tool_calls": (_observed(maxed, _STOPS)
                                             if stops.total() == len(summaries) else missing_stop),
        "verifier_invocations": {
            "status": "observed", "source": _ACTIVITY, "executed_total": totals["executed"],
            "ok_results": totals["ok_results"], "error_results": totals["error_results"],
            "other_non_ok_results": totals["other_non_ok_results"], "by_tool": invocations,
        },
    }


def _identifier(value):
    return isinstance(value, str) and bool(value.strip()) and not _masked(value)


def _masked(value):
    return any(marker in value.lower() for marker in _MASKS)


def _cited_snapshots(doc):
    """Join finding references to their own worker's attached or explicitly bound snapshots."""
    snapshots = {}
    for snap in doc["evidence_snapshots"]:
        sid = snap.get("snapshot_id")
        if _identifier(sid):
            # An ambiguous snapshot ID cannot prove a binding.
            snapshots[sid] = snap if sid not in snapshots else None
    accepted = defaultdict(list)
    outcomes = doc.get("binding_outcomes", [])
    for binding in outcomes if isinstance(outcomes, list) else ():
        if isinstance(binding, dict) and binding.get("accepted") is True and (
            binding.get("run_id") == doc.get("run_id")
        ) and all(
            _identifier(binding.get(k)) for k in ("vulnerability_id", "transaction_id", "snapshot_id")
        ):
            key = (binding["vulnerability_id"], binding.get("worker_run_id"), binding.get("intent_id"))
            if all(isinstance(x, str) for x in key):
                accepted[key].append((binding["snapshot_id"], binding["transaction_id"]))
    bound = {}
    unresolved = False
    for record in doc["vulnerabilities"]:
        finding = record["finding"]
        refs, ids = finding.get("evidence"), record.get("snapshot_ids")
        if not isinstance(refs, list) or not isinstance(ids, list):
            unresolved = True
            continue
        expected = {ref["call_id"] for ref in refs if isinstance(ref, dict)
                    and _identifier(ref.get("call_id"))}
        if any(not isinstance(ref, dict) or not _identifier(ref.get("call_id")) for ref in refs):
            unresolved = True
        owner = (record.get("vulnerability_id"), record.get("worker_run_id"), record.get("intent_id"))
        if not all(_identifier(x) for x in owner):
            unresolved |= bool(refs)
            continue
        matched = set()
        links = [(sid, None) for sid in ids if _identifier(sid)] + accepted[owner]
        for sid, accepted_tx in links:
            snap = snapshots.get(sid)
            if not snap or any(snap.get(k) != record.get(k) for k in ("run_id", "worker_run_id", "intent_id")):
                continue
            tx = snap.get("transaction_id")
            body = snap.get("masked_transaction")
            if (_identifier(tx) and tx in expected and isinstance(body, dict) and body
                    and body.get("transaction_id", tx) == tx
                    and body.get("run_id", record["run_id"]) in (record["run_id"], owner[1])
                    and snap.get("call_id", tx) == tx and (accepted_tx is None or accepted_tx == tx)):
                matched.add(tx)
                bound[sid] = snap
        unresolved |= bool(expected - matched)
    return list(bound.values()), unresolved


def _reference_origin(snap):
    """Return the public origin pair, False for a direct capture, or None if indeterminate."""
    body = snap["masked_transaction"]
    if "reference" not in body and body.get("source") != "reference" and snap.get("source") != "reference":
        return False if isinstance(body.get("request"), dict) else None
    ref = body.get("reference")
    if (isinstance(ref, dict) and _identifier(ref.get("source_worker_run_id"))
            and _identifier(ref.get("source_transaction_id"))
            and ref.get("kind", "read_only_reference") == "read_only_reference"
            and body.get("source", "reference") == "reference"
            and ref["source_worker_run_id"] != snap.get("worker_run_id")):
        return ref["source_worker_run_id"], ref["source_transaction_id"]
    return None


def _transactions(summaries, snapshots, cited, unresolved, triggers):
    inventory = set()
    inventory_known = True
    for row in summaries:
        ids = row.get("transaction_ids")
        if not isinstance(ids, list) or not all(_identifier(tx) for tx in ids):
            inventory_known = False
        else:
            inventory.update((row["worker_run_id"], tx) for tx in ids)
    origins = {}
    for snap in snapshots:
        if not (_identifier(snap.get("worker_run_id")) and _identifier(snap.get("transaction_id"))
                and isinstance(snap.get("masked_transaction"), dict) and snap["masked_transaction"]):
            continue
        key = (snap["worker_run_id"], snap["transaction_id"])
        origin = _reference_origin(snap)
        origins[key] = origin if origins.get(key, origin) == origin else None
    cited_ids = {(s["worker_run_id"], s["transaction_id"]) for s in cited}
    copies = {key for key, origin in origins.items() if origin}
    uncertain = {key for key, origin in origins.items() if origin is None}
    captured = inventory - copies
    local = cited_ids - copies
    if not inventory_known:
        triggers.add("transaction_ids:not_recorded")
    if uncertain.intersection(inventory | cited_ids):
        triggers.add("transaction_reference_metadata:not_derivable")
    if inventory_known and local - uncertain - captured:
        triggers.add("cited_transactions_missing_from_capture_inventory")

    if not inventory_known:
        capture_metric = _unknown(_INVENTORY, "worker_transaction_ids_not_archived", "not_recorded")
    elif uncertain & inventory:
        capture_metric = _unknown(_INVENTORY, "reference_copy_metadata_missing_or_inconsistent")
    else:
        capture_metric = _observed(len(captured), _INVENTORY)
    reason = None
    if unresolved:
        reason = "citation_without_bound_public_transaction"
    elif uncertain & cited_ids:
        reason = "reference_copy_metadata_missing_or_inconsistent"
    cited_count = _unknown(_BOUND, reason) if reason else _observed(len(local), _BOUND)
    cited_origins = {origins[key] for key in cited_ids & copies}
    copy_count = _unknown(_BOUND, reason) if reason else _observed(len(cited_origins), _BOUND)
    if capture_metric["status"] == cited_count["status"] == "observed" and local <= captured:
        uncited = _observed(len(captured - local), "captured_minus_cited_http_transactions")
    else:
        uncited = _unknown(_INVENTORY, "capture_inventory_or_cited_set_incomplete")
    no_response = (_observed(0, _INVENTORY) if uncited["value"] == 0 else _unknown(
        _INVENTORY, "uncited_transaction_bodies_not_embedded_in_report_json"
    ))
    return dict(zip(_TX_FIELDS, (capture_metric, cited_count, copy_count, uncited, no_response), strict=True))


def _context_counts(cited, triggers):
    refs = []
    without = 0
    for snap in cited:
        req = snap["masked_transaction"].get("request")
        if isinstance(req, dict) and req:
            if "context_ref" not in req:
                without += 1
                continue
            ref = req["context_ref"]
            if isinstance(ref, str) and _CONTEXT.fullmatch(ref):
                refs.append(ref)
                continue
        triggers.add("cited_request_context:not_derivable")
        return _unavailable(_CONTEXT_FIELDS, _BOUND, "bound_request_or_context_reference_unavailable")
    return {key: _observed(n, _BOUND)
            for key, n in zip(_CONTEXT_FIELDS, (len(refs), without, len(set(refs))), strict=True)}


def _login_state(events):
    outcomes = Counter(events)
    success, failure = outcomes["success"], outcomes["failure"]
    if success and failure:
        last = next(e for e in reversed(events) if e in ("success", "failure"))
        return "succeeded_after_prior_failure" if last == "success" else "failed_after_prior_success"
    if success:
        return "succeeded_without_failures"
    if failure:
        return "failed_only"
    if outcomes["duplicate"]:
        return "context_preexisting_unobserved_source"
    if outcomes["other"]:
        return "unclassified_non_ok"
    return "no_login_attempted"


def _login_event(activity):
    if activity["status"] == "ok":
        return "success"
    preview = activity.get("preview")
    if activity["status"] == "error" and isinstance(preview, str):
        if preview.startswith("Browser login failed at "):
            return "failure"
        if preview.startswith("Authentication context already exists"):
            return "duplicate"
    return "other"


def _login_metrics(events, errors):
    counts = Counter(events)
    values = (len(events), counts["success"], counts["failure"], counts["duplicate"], counts["other"], errors)
    return {key: _observed(n, _ACTIVITY) for key, n in zip(_LOGIN_FIELDS, values, strict=True)}


def _public_auth_error_detail(status, preview):
    # Event and export masking cannot identify an arbitrary secret in exception text.
    if not isinstance(preview, str) or not preview or preview.isspace():
        return _unknown(_ACTIVITY_PREVIEW, "public_preview_missing", "not_recorded")
    if preview in _AUTH_PREVIEW_EXACT.get(status, ()):
        return _observed(preview, _ACTIVITY_PREVIEW)
    for prefix, detail in _AUTH_PREVIEW_PREFIXES.get(status, ()):
        if preview.startswith(prefix):
            return _observed(detail, _ACTIVITY_PREVIEW)
    return _unknown(_ACTIVITY_PREVIEW, "no_safe_public_preview_text")


def _authentication(summaries, baseline, evaluated, cited, triggers):
    by_worker = {}
    successes, failures = set(), set()
    all_events = []
    errors = 0
    states = set()
    unknown = {"context_preexisting_unobserved_source", "unclassified_non_ok",
               "mixed_worker_outcomes_order_not_derivable"}
    for row in summaries:
        worker = _public_id(row["worker_run_id"])
        logins = [act for act in row["tool_activities"] if act["tool_name"] == "browser_login"]
        events = [_login_event(act) for act in logins]
        n_errors = sum(act["status"] == "error" for act in logins)
        errors += n_errors
        all_events.extend(events)
        if "success" in events:
            successes.add(worker)
        if "failure" in events:
            failures.add(worker)
        state = _login_state(events)
        states.add(state)
        unclassified_calls = [
            {
                "call_id_sha256": sha256(
                    act["call_id"].encode("utf-8", "surrogatepass")
                ).hexdigest(),
                "tool_status": act["status"],
                "message": (
                    "The archived browser login outcome was not successful. "
                    "The cause could not be classified from the public record."
                ),
                "public_error_detail": _public_auth_error_detail(act["status"], act.get("preview")),
            }
            for act, event in zip(logins, events, strict=True) if event == "other"
        ]
        by_worker[worker] = {
            "auth_exploration_state": state, "status": "not_derivable" if state in unknown else "observed",
            **_login_metrics(events, n_errors),
            "unclassified_non_ok_calls": _observed(unclassified_calls, _ACTIVITY),
        }
    if successes and failures and len(successes | failures) > 1:
        state = "mixed_worker_outcomes_order_not_derivable"
    elif "context_preexisting_unobserved_source" in states:
        state = "context_preexisting_unobserved_source"
    else:
        # Mixed success/failure can only reach this branch within one worker.
        state = _login_state(all_events)
    if state in unknown or state in ("failed_only", "failed_after_prior_success"):
        triggers.add("auth:" + state)
    if "other" in all_events:
        triggers.add("auth:unclassified_non_ok")
    if "context_preexisting_unobserved_source" in states:
        triggers.add("auth:context_preexisting_unobserved_source")
    incomplete = evaluated["summary"].get("authenticated_exploration_incomplete")
    if type(incomplete) is not bool:
        incomplete = any(isinstance(w, dict) and w.get("reason") == "authentication_failed"
                         for w in evaluated["incomplete_work"])
    if incomplete:
        triggers.add("authenticated_exploration_incomplete")
    objective = baseline.get("objective")
    metadata = objective.get("metadata") if isinstance(objective, dict) else None
    declared = "not_recorded"
    if isinstance(metadata, dict):
        declared = "declared" if metadata.get("declared_auth_header") else "not_declared"
    contexts = _context_counts(cited, triggers)
    if state == "no_login_attempted" and contexts["distinct_context_ref_count"]["value"]:
        state = "context_ref_observed_without_browser_login"
    return {
        "status": "not_derivable" if state in unknown else "observed", "auth_exploration_state": state,
        **_login_metrics(all_events, errors), **contexts,
        "declared_auth_header_status": declared, "authenticated_exploration_incomplete": incomplete,
        "has_any_login_success": bool(successes), "has_any_login_failure": bool(failures),
        "successful_worker_run_ids": sorted(successes), "failed_worker_run_ids": sorted(failures),
        "by_worker_run_id": by_worker,
    }


def _url_path(raw):
    """Reporter path identity. Bounds and identities never include query data."""
    if not isinstance(raw, str):
        return None
    try:
        url = urlsplit(raw)
        host = url.hostname
        if (url.scheme not in ("http", "https") or not host or url.username is not None
                or _masked(unquote(url.netloc + url.path))
                or any(c.isspace() or c in "*\\" for c in url.netloc)):
            return None
        port = url.port if url.port is not None else {"https": 443, "http": 80}[url.scheme]
        return url.scheme, host.lower(), port, url.path.rstrip("/") or "/"
    except ValueError:
        return None


def _scope_bounds(objective):
    """Use archived HTTP host/port bounds. ScopeSpec.allowed_paths governs files."""
    scope = objective.get("scope") if isinstance(objective, dict) else None
    if not isinstance(scope, dict):
        return None
    hosts = scope.get("allowed_hosts", [])
    if not isinstance(hosts, list):
        return None
    bounds = set()
    if hosts:
        for host in hosts:
            if (not _identifier(host) or any(c.isspace() or c in "*/?#@\\" for c in host)
                    or _masked(unquote(host))):
                return None
            try:
                parsed = urlsplit("//" + host)
                if not parsed.hostname:
                    return None
                bounds.add((parsed.hostname.lower(), parsed.port))
            except ValueError:
                return None
    else:
        targets = scope.get("target_urls")
        if not isinstance(targets, list):
            return None
        for target in targets:
            parts = _url_path(target)
            if parts is None:
                return None
            bounds.add((parts[1], parts[2]))
    return bounds or None


def _endpoint_paths(baseline, evaluated, triggers):
    state = baseline["state"]
    observations = []
    for asset in state["assets"]:
        if isinstance(asset, dict) and asset.get("kind") == "url":
            observations.append(asset.get("value"))
    for row in state["summaries"]:
        discovered = row.get("discovered_assets", [])
        if not isinstance(discovered, list):
            observations.append(None)  # Cannot prove that the missing observations were empty.
            discovered = []
        for raw in discovered:
            if isinstance(raw, str) and (raw.lower().startswith(("http:", "https:")) or _masked(raw)):
                observations.append(raw)
        for act in row["tool_activities"]:
            raw = act.get("target")
            if act["status"] == "ok" and isinstance(raw, str) and raw.lower().startswith(("http:", "https:")):
                observations.append(raw)
    for snap in evaluated["evidence_snapshots"]:
        body = snap.get("masked_transaction")
        request = body.get("request") if isinstance(body, dict) else None
        if isinstance(request, dict) and "url" in request:
            observations.append(request["url"])
    findings = defaultdict(set)
    for record in baseline["vulnerabilities"]:
        finding = record["finding"]
        raw = finding.get("target")
        if isinstance(raw, str) and (raw.lower().startswith(("http:", "https:")) or _masked(raw)):
            observations.append(raw)
            findings[_url_path(raw)].add(finding["verdict"])
    paths = {_url_path(raw) for raw in observations}
    bounds = _scope_bounds(baseline.get("objective"))
    if paths and (None in paths or bounds is None):
        reason = "scope_bounds_missing_or_masked" if bounds is None else "observed_url_missing_or_masked"
        triggers.add("endpoint_paths:" + reason)
        return {**_PATH_DESCRIPTION, **_unavailable(_PATH_FIELDS, _PATHS, reason)}
    scoped = {p for p in paths if (p[1], p[2]) in bounds or (p[1], None) in bounds}
    with_records = scoped.intersection(findings)
    pass_or_fail = {p for p in with_records if findings[p] & {"PASS", "FAIL"}}
    values = (len(scoped), len(with_records), len(pass_or_fail),
              len(with_records - pass_or_fail), len(scoped - with_records))
    return {**_PATH_DESCRIPTION, **{
        k: _observed(n, _PATHS) for k, n in zip(_PATH_FIELDS, values, strict=True)
    }}


def derive_activity(baseline: dict | None, evaluated: dict, *, shape_reason: str | None) -> tuple[dict, set[str]]:
    """Account for historical worker activity and public evidence at the evaluated revision.

    The caller owns archive shape and original-citation completeness triggers.
    """
    if shape_reason is not None or baseline is None:
        return _unrecorded(shape_reason or "baseline_rev0_missing"), set()
    summaries = baseline["state"]["summaries"]
    triggers = set()
    cited, unresolved = _cited_snapshots(evaluated)
    return {
        "attempt_accounting": _attempts(summaries, bool(baseline["vulnerabilities"]), triggers),
        "transaction_accounting": _transactions(
            summaries, evaluated["evidence_snapshots"], cited, unresolved, triggers
        ),
        "endpoint_path_accounting": _endpoint_paths(baseline, evaluated, triggers),
        "authentication_accounting": _authentication(summaries, baseline, evaluated, cited, triggers),
    }, triggers
