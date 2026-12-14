"""실험 문서와 하위 설정 검증."""

from __future__ import annotations

import dataclasses
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from base_harness import worker_profiles
from base_harness.auth_contract import canonical_http_origin
from base_harness.checklist_pdf import ChecklistPdfError
from base_harness.config import (
    LoopLimits,
    PentestOracleSettings,
    PolicyConfig,
    ToolLimits,
    url_path_is_ambiguous,
)
from base_harness.contracts import ContractCatalog, ContractCatalogError, parse_catalog
from base_harness.experiment_io import _kind, _Reader
from base_harness.experiment_types import (
    CHECKLIST_TARGET_KINDS,
    ORACLE_PROFILE_ID,
    SCHEMA_VERSION,
    XSS_SCOPE_MODE_EXACT,
    XSS_SCOPE_MODE_ORIGIN,
    XSS_SCOPE_MODES,
    AuthHeaderDeclaration,
    ChecklistPdfSpec,
    ExperimentConfig,
    ExperimentError,
    PrivateOracleConfig,
    PrivateSqlmapConfig,
    TargetConfig,
    XssBrowserConfig,
    XssBrowserQueryPath,
    checklist_path_parts,
)
from base_harness.planner.frontier import (
    DEFAULT_TOP_K,
    MAX_STAGNANT_ROUNDS,
    MAX_TOP_K,
    FrontierCoverageGate,
)
from base_harness.policy.write_policy import (
    WritePolicyError,
    parse_write_policy,
)
from base_harness.redaction import is_sensitive_name
from base_harness.requirements import RequirementError, normalize_requirement_texts
from base_harness.scan_selection import (
    SCAN_PROFILE_IDS,
    validate_scan_profiles,
)
from base_harness.settlement import (
    CONTRACT_CRITERIA_UNSUPPORTED,
    CONTRACT_PRODUCER,
    COVERAGE_CRITERIA_UNSUPPORTED,
    COVERAGE_PRODUCER,
    Criteria,
    canonical,
    normalize_coverage_scope,
    validate_coverage_scope,
)
from base_harness.tools.builtin.auth.token_tamper import (
    MAX_TAMPERED_REQUESTS_PER_ACCOUNT,
    AuthTokenTamperSettings,
)
from base_harness.tools.builtin.file_download.observed import TraversalProfile
from base_harness.tools.builtin.oracle.catalog import (
    ORACLE_BUNDLES,
    kinds_for_bundles,
    replay_count,
    require_pinned_version,
)
from base_harness.tools.builtin.xss.browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    normalize_external_static_origin,
)
from base_harness.types import (
    CONTEXT_MODES,
    LEDGER_PROJECTION_DEFAULT,
    LEDGER_PROJECTIONS,
    LLM_ADMISSION_MODES,
    MAX_FINAL_REVIEW_SWEEP_ROUNDS,
    MAX_RETRY_CAP,
    PI_COMPACTION_TOKENS_MAX,
    PLANNER_GUIDANCE_FAMILIES,
    PLANNER_GUIDANCE_PROFILE,
    PLANNER_PROMPT_MODE_DEFAULT,
    PLANNER_PROMPT_MODES,
    REQUIRED_WORK_UNSUPPORTED,
    REVIEW_PROFILE_ID,
    WORKER_PROFILE_ID_RE,
    PiCompactionConfig,
    RunConstraints,
)
from base_harness.worker_profiles import (
    AUTH_TAMPER_PROFILE_ID,
    AUTH_TOKEN_TAMPER_TOOL,
    GROUP_PROVIDER_PREFIX,
    PENTEST_ORACLE_TOOL,
    expand_group_provider_files,
    expand_worker_profile_selectors,
    has_group_selector,
    is_standalone_selection,
)

MAX_WORKER_PROFILE_PROVIDERS = 32
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


# --------------------------------------------------------------------------- 로더
# 상한이 None 인 항목은 하한만 검사한다. 인텐트 개수는 실험 작성자가 정하는 값이라
# 코드가 상한으로 막지 않는다(사용자 결정, 2026-12-03).
_BUDGET_RANGES: dict[str, tuple[int, int | None]] = {
    "max_rounds": (1, 100),
    "max_intents_per_round": (1, None),
    "max_total_intents": (1, None),
    # Sized for a 24-hour run: about 440 steps and 525 tool calls an hour were observed.
    "max_total_steps": (1, 100_000),
    "max_total_tool_calls": (1, 100_000),
    "min_intent_steps": (0, 200),
    "min_intent_tool_calls": (0, 1000),
    "max_concurrency": (1, 16),
    "max_no_progress_rounds": (1, 100),
    "max_planner_steps_per_round": (1, 100),
    "max_planner_tool_calls_per_round": (0, 100),
    "max_permission_revisions": (0, 1),
    "max_consecutive_planner_errors": (0, 10),
    "max_retries_per_reason": (0, MAX_RETRY_CAP),
    "max_retries_per_target": (0, MAX_RETRY_CAP),
    "max_final_review_sweep_rounds": (0, MAX_FINAL_REVIEW_SWEEP_ROUNDS),
}
_TIME_FIELDS: dict[str, str] = {  # timeouts JSON 키 -> RunConstraints 필드 (모두 초)
    "run_s": "max_run_seconds",
    "planner_round_s": "planner_round_timeout_s",
    "request_s": "request_timeout_s",
    "finalize_reserve_s": "finalize_reserve_s",
}
_NULLABLE_TIMES = frozenset({"run_s", "planner_round_s", "request_s"})
_TIME_MAX_S = 86_400
WAIT_GRACE_S = 60.0  # 파생 run_wait_s = run_s + 이 값(엔진이 run_s 안에 끝내고 남는 여유)


_LOOP_RANGES: dict[str, tuple[int, int]] = {
    "max_steps": (1, 200),
    "max_tool_calls": (1, 1000),
    "repeat_call_limit": (1, 50),
    "max_truncated_retries": (0, 20),
    "stop_after_findings": (0, 100),
}


def _approval_url(r: _Reader, value: Any, path: str, target: TargetConfig) -> str:
    """An approval URL pattern of a private tool: the target origin, no query."""
    approval_url = r.string(value, path)
    parsed_approval = urlsplit(approval_url)
    parsed_target = urlsplit(target.base_url)
    if (parsed_approval.scheme != parsed_target.scheme
            or parsed_approval.netloc != parsed_target.netloc
            or parsed_approval.username or parsed_approval.password
            or parsed_approval.query or parsed_approval.fragment
            or "*" in parsed_approval.netloc
            or not parsed_approval.path.startswith("/")):
        raise r.fail(path, "must stay on target origin without query")
    return approval_url


def _load_private_oracle(
    r: _Reader, value: Any, target: TargetConfig, python_override: str | None
) -> PrivateOracleConfig:
    """`$.private_tools.pentest_oracle` (design 9.1). Reads no environment variable and starts
    no process; the interpreter is only looked at as a file."""
    prefix = f"$.private_tools.{PENTEST_ORACLE_TOOL}"
    raw = r.obj(
        value, prefix,
        required=("python", "ptai_version", "approval_url", "bundles"),
        optional=("methods", "intensity", "max_requests", "timeout_s", "max_calls"),
    )
    python = r.string(raw["python"], f"{prefix}.python", max_len=1024)
    python_path = f"{prefix}.python"
    if python_override is not None:
        python, python_path = python_override, "--pentest-oracle-python"
    # Used exactly as written: no PATH lookup, no "~" and no variable expansion.
    if not python.strip() or not os.path.isabs(python) or "~" in python or "$" in python:
        raise r.fail(python_path, "must be an absolute path without ~ or variable expansion")
    if not os.path.isfile(python) or not os.access(python, os.X_OK):
        raise r.fail(python_path, "must be an existing executable regular file")
    version = r.string(raw["ptai_version"], f"{prefix}.ptai_version", max_len=32)
    try:
        require_pinned_version(version)
    except ValueError as exc:
        raise r.fail(f"{prefix}.ptai_version", str(exc)) from None
    approval_url = _approval_url(r, raw["approval_url"], f"{prefix}.approval_url", target)
    bundles = r.strings(raw["bundles"], f"{prefix}.bundles")
    try:
        kinds = kinds_for_bundles(bundles)
    except ValueError as exc:
        raise r.fail(
            f"{prefix}.bundles", f"{exc}; bundles: {', '.join(ORACLE_BUNDLES)}"
        ) from None
    methods = r.strings(raw.get("methods", ["GET"]), f"{prefix}.methods")
    # As for sqlmap_sqli_scan: one approval record per method. POST admits recorded JSON and
    # form bodies as baselines (`location` json_body / form_body).
    if not methods or len(set(methods)) != len(methods) or set(methods) - {"GET", "POST"}:
        raise r.fail(f"{prefix}.methods", "only unique GET and POST are supported")
    intensity = r.string(raw.get("intensity", "normal"), f"{prefix}.intensity", max_len=16)
    try:
        replays = replay_count(intensity)
    except ValueError:
        raise r.fail(f"{prefix}.intensity", 'must be "safe" or "normal"') from None
    max_requests = r.integer(raw.get("max_requests", 40), f"{prefix}.max_requests", 1, 100)
    # A run without a signal must fit: the largest enabled kind plus the baseline replay.
    needed = max(spec.max_requests(replays) for spec in kinds) + 1
    if max_requests < needed:
        raise r.fail(
            f"{prefix}.max_requests",
            f"{max_requests} is less than the {needed} requests the enabled kinds need at "
            f"intensity {intensity!r}",
        )
    timeout_s = r.number(raw.get("timeout_s", 120), f"{prefix}.timeout_s", 0, 600)
    if timeout_s < 10:
        raise r.fail(f"{prefix}.timeout_s", f"{timeout_s:g} is out of range [10, 600]")
    return PrivateOracleConfig(
        settings=PentestOracleSettings(
            python=python, ptai_version=version, bundles=bundles, intensity=intensity,
            max_requests=max_requests, timeout_s=timeout_s,
        ),
        approval_url=approval_url,
        methods=methods,
        max_calls=r.integer(raw.get("max_calls", 5), f"{prefix}.max_calls", 1, None),
    )


# Top-level keys of an experiment-1 document besides the required ones. Shared with the jobs
# editor (`ui_job_config`), which may name only these fields in a diagnostic.
EXPERIMENT_OPTIONAL_TOP_FIELDS: tuple[str, ...] = (
    "budgets",
    "loop",
    "timeouts",
    "provider_file",
    "planner_provider_file",
    "worker_provider_file",
    "judge_provider_file",
    "worker_profile_provider_files",
    "output",
    "file_download",
    "auth_header",
    "criteria",
    "auto_criteria",
    "coverage_checks",
    "archive_coverage_report",
    "frontier_coverage_gate",
    "bola_read_attestation",
    "contract_checks",
    "checklist_pdf",
    "private_tools",
    "llm_admission",
    "worker_profiles",
    "scan_profiles",
    "planner_guidance",
    "xss_browser",
    "write_policy",
    "passive_http_verify",
    "requirements",
    "ledger_projection",
    "ledger_fold_threshold_bytes",
    "core_compat",
    "planner_prompt_mode",
    "pi_compaction",
    "run_notes",
)
EXPERIMENT_REQUIRED_TOP_FIELDS: tuple[str, ...] = ("schema_version", "name", "objective", "target")


def _validate_experiment(
    source: Path,
    data: Any,
    *,
    llm_admission: str | None = None,
    pentest_oracle_python: str | None = None,
    context_mode: str | None = None,
) -> ExperimentConfig:
    r = _Reader(source)
    base = source.parent

    if isinstance(data, dict) and "required_work" in data:
        raise r.fail("$.required_work", REQUIRED_WORK_UNSUPPORTED)
    top = r.obj(
        data,
        "$",
        required=EXPERIMENT_REQUIRED_TOP_FIELDS,
        optional=EXPERIMENT_OPTIONAL_TOP_FIELDS,
    )
    if top["schema_version"] != SCHEMA_VERSION:
        raise r.fail(
            "$.schema_version", f"must be {SCHEMA_VERSION!r}, got {top['schema_version']!r}"
        )
    name = r.string(top["name"], "$.name", max_len=64, pattern=_NAME_RE)
    objective = r.string(top["objective"], "$.objective")
    requirements: tuple[str, ...] = ()
    if "requirements" in top:
        try:
            requirements = normalize_requirement_texts(top["requirements"])
        except RequirementError as exc:
            raise r.fail("$.requirements", str(exc)) from None
    ledger_projection, ledger_fold_threshold_bytes, core_compat = _load_ledger_options(r, top)
    planner_prompt_mode = top.get("planner_prompt_mode", PLANNER_PROMPT_MODE_DEFAULT)
    if type(planner_prompt_mode) is not str or planner_prompt_mode not in PLANNER_PROMPT_MODES:
        # Iter52 opt-in: the accepted values only, never the given one.
        raise r.fail("$.planner_prompt_mode", f"must be one of {list(PLANNER_PROMPT_MODES)}")
    pi_compaction = _load_pi_compaction(r, top)
    # Iter54 opt-in: shared advisory worker run notes (boolean, default false).
    run_notes = r.boolean(top["run_notes"], "$.run_notes") if "run_notes" in top else False
    if "scan_profiles" in top:
        # Legacy name written by earlier scan-launch jobs: the same list, read as worker_profiles.
        if "worker_profiles" in top:
            raise r.fail("$.scan_profiles", "is the legacy name of worker_profiles; use one")
        top = {**top, "worker_profiles": top["scan_profiles"]}

    report_config = r.obj(top.get("archive_coverage_report", {"enabled": False}),
                          "$.archive_coverage_report", required=("enabled",))
    coverage_enabled = r.boolean(report_config["enabled"], "$.archive_coverage_report.enabled")
    frontier_gate = (
        _load_frontier_coverage_gate(r, top["frontier_coverage_gate"])
        if "frontier_coverage_gate" in top else None
    )
    bola_read_attestation = r.boolean(
        top.get("bola_read_attestation", True), "$.bola_read_attestation"
    )
    target = _load_target(r, top["target"])
    xss_browser = _load_xss_browser(r, top["xss_browser"], target) if "xss_browser" in top else None
    private_sqlmap = None
    private_oracle = None
    private: dict[str, Any] = {}
    if "private_tools" in top:
        private = r.obj(top["private_tools"], "$.private_tools",
                        optional=("sqlmap_sqli_scan", PENTEST_ORACLE_TOOL,
                                  AUTH_TOKEN_TAMPER_TOOL))
        if not private:
            raise r.fail(
                "$.private_tools",
                f"must declare sqlmap_sqli_scan or {PENTEST_ORACLE_TOOL} (or both), or "
                f"{AUTH_TOKEN_TAMPER_TOOL}",
            )
    auth_token_tamper = (
        _load_auth_token_tamper(r, private[AUTH_TOKEN_TAMPER_TOOL])
        if AUTH_TOKEN_TAMPER_TOOL in private else None
    )
    passive_http_verify = False
    if "passive_http_verify" in top:
        raw_passive = r.obj(top["passive_http_verify"], "$.passive_http_verify",
                            required=("enabled",))
        passive_http_verify = r.boolean(raw_passive["enabled"], "$.passive_http_verify.enabled")
    write_policy = None
    if "write_policy" in top:
        try:
            write_policy = parse_write_policy(top["write_policy"], target_base_url=target.base_url)
        except WritePolicyError as exc:
            raise r.fail(exc.path, exc.why) from None
    if PENTEST_ORACLE_TOOL in private:
        private_oracle = _load_private_oracle(
            r, private[PENTEST_ORACLE_TOOL], target, pentest_oracle_python
        )
    elif pentest_oracle_python is not None:
        raise r.fail(
            "--pentest-oracle-python", f"requires private_tools.{PENTEST_ORACLE_TOOL}"
        )
    declared_admission = llm_admission
    admission_path = "--llm-admission"
    if declared_admission is None and "llm_admission" in top:
        declared_admission, admission_path = top["llm_admission"], "$.llm_admission"
    if declared_admission is not None and declared_admission not in LLM_ADMISSION_MODES:
        raise r.fail(admission_path, f"must be one of {list(LLM_ADMISSION_MODES)}")
    if private_oracle is not None and declared_admission is None:
        # No silent default beside a host verifier: the operator states how findings that no
        # verifier attested are admitted.
        raise r.fail(
            "$.llm_admission",
            f"llm_admission_required: private_tools.{PENTEST_ORACLE_TOOL} needs an explicit "
            f"llm_admission ({' or '.join(LLM_ADMISSION_MODES)})",
        )
    if "sqlmap_sqli_scan" in private:
        raw_scan = r.obj(
            private["sqlmap_sqli_scan"], "$.private_tools.sqlmap_sqli_scan",
            required=("executable", "approval_url", "methods"),
            optional=("max_requests", "timeout_s", "max_calls"),
        )
        prefix = "$.private_tools.sqlmap_sqli_scan"
        executable = _resolve(base, r.string(raw_scan["executable"], f"{prefix}.executable"))
        if not executable.is_file() or executable.name != "sqlmap.py":
            raise r.fail(f"{prefix}.executable", "must point to an existing sqlmap.py")
        approval_url = _approval_url(r, raw_scan["approval_url"], f"{prefix}.approval_url", target)
        methods = r.strings(raw_scan["methods"], f"{prefix}.methods")
        if len(set(methods)) != len(methods) or set(methods) - {"GET", "POST"}:
            raise r.fail(f"{prefix}.methods", "only unique GET and POST are supported")
        private_sqlmap = PrivateSqlmapConfig(
            executable=executable,
            # Per-job cap with no global ceiling, as for max_calls: the job's value is the scan
            # tool's schema maximum and gateway request budget for every call in this run.
            max_requests=r.integer(raw_scan.get("max_requests", 40),
                                   f"{prefix}.max_requests", 1, None),
            timeout_s=r.number(raw_scan.get("timeout_s", 540),
                               f"{prefix}.timeout_s", 0, 600),
            approval_url=approval_url,
            methods=methods,
            # No upper bound, as for pentest_oracle: the experiment author sets the call count.
            max_calls=r.integer(raw_scan.get("max_calls", 1), f"{prefix}.max_calls", 1, None),
        )
    auth_header = None
    if "auth_header" in top:
        raw = r.obj(top["auth_header"], "$.auth_header", required=("name", "value_env"))
        # Only the public field name reaches the model. Never resolve the reference.
        if not isinstance(raw["name"], str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9-]{0,63}", raw["name"]
        ):
            raise r.fail("$.auth_header.name", "expected an ASCII header name")
        if (
            not is_sensitive_name(raw["name"])
            or raw["name"].lower() == "proxy-authorization"
            or raw["name"].lower().startswith(("x-harness-", "x-base-harness-"))
        ):
            raise r.fail("$.auth_header.name", "expected a credential header name")
        if not isinstance(raw["value_env"], str) or not re.fullmatch(
            r"[A-Z_][A-Z0-9_]{0,127}", raw["value_env"]
        ):
            raise r.fail("$.auth_header.value_env", "expected an environment variable name")
        auth_header = AuthHeaderDeclaration(raw["name"], raw["value_env"])
    file_download = None
    if "file_download" in top:
        raw_download = r.obj(
            top["file_download"],
            "$.file_download",
            required=("target_path",),
            optional=("max_depth", "expected_markers"),
        )
        try:
            file_download = TraversalProfile(
                target_path=r.string(raw_download["target_path"], "$.file_download.target_path"),
                max_depth=r.integer(
                    raw_download.get("max_depth", 4), "$.file_download.max_depth", 1, 6
                ),
                expected_markers=tuple(
                    r.strings(
                        raw_download.get("expected_markers", []),
                        "$.file_download.expected_markers",
                        min_items=0,
                    )
                ),
            )
        except ValueError as exc:
            raise r.fail("$.file_download", str(exc)) from None

    b = r.obj(
        top.get("budgets", {}),
        "$.budgets",
        optional=(*_BUDGET_RANGES, "stop_on_worker_failure", "context_mode"),
    )
    budget: dict[str, Any] = {
        k: r.integer(v, f"$.budgets.{k}", *_BUDGET_RANGES[k])
        for k, v in b.items()
        if k in _BUDGET_RANGES and not (k == "max_rounds" and type(v) is int and v == 0)
    }
    if "max_rounds" in b and type(b["max_rounds"]) is int and b["max_rounds"] == 0:
        budget["max_rounds"] = 0
    if "stop_on_worker_failure" in b:
        budget["stop_on_worker_failure"] = r.boolean(
            b["stop_on_worker_failure"], "$.budgets.stop_on_worker_failure"
        )
    # `--context-mode` replaces the JSON value before validation, like `--llm-admission`.
    has_mode, mode_value, mode_path = context_mode is not None, context_mode, "--context-mode"
    if not has_mode and "context_mode" in b:
        # A JSON null is a declared value and is refused below, not read as "absent".
        has_mode, mode_value, mode_path = True, b["context_mode"], "$.budgets.context_mode"
    if has_mode:
        # RFC v6 section 8: an enum string only; the fixed message never echoes the value.
        if type(mode_value) is not str or mode_value not in CONTEXT_MODES:
            raise r.fail(mode_path, "must be one of " + ", ".join(CONTEXT_MODES))
        budget["context_mode"] = mode_value
    lp = r.obj(top.get("loop", {}), "$.loop", optional=tuple(_LOOP_RANGES))
    loop_kwargs = {k: r.integer(v, f"$.loop.{k}", *_LOOP_RANGES[k]) for k, v in lp.items()}

    t = r.obj(
        top.get("timeouts", {}),
        "$.timeouts",
        optional=("run_wait_s", "tool_s", *_TIME_FIELDS),
    )
    defaults = RunConstraints()
    times: dict[str, float | None] = {}
    for key, attr in _TIME_FIELDS.items():
        if key not in t:
            times[key] = getattr(defaults, attr)
        elif t[key] is None:
            if key not in _NULLABLE_TIMES:
                raise r.fail(f"$.timeouts.{key}", "must be a number (null is not allowed)")
            times[key] = None
        else:
            times[key] = r.number(t[key], f"$.timeouts.{key}", 0, _TIME_MAX_S)
    run_s, round_s, request_s = times["run_s"], times["planner_round_s"], times["request_s"]
    reserve_s = times["finalize_reserve_s"]
    assert reserve_s is not None
    if run_s is not None:
        if reserve_s >= run_s:
            raise r.fail(
                "$.timeouts.finalize_reserve_s",
                f"{reserve_s:g} must be less than run_s ({run_s:g})",
            )
        for key, value in (("planner_round_s", round_s), ("request_s", request_s)):
            if value is not None and value > run_s:
                raise r.fail(f"$.timeouts.{key}", f"{value:g} must not exceed run_s ({run_s:g})")
    tool_s = r.number(t.get("tool_s", ToolLimits().timeout_s), "$.timeouts.tool_s", 0, 600)
    derived_wait = float(_TIME_MAX_S) if run_s is None else run_s + WAIT_GRACE_S
    if "run_wait_s" in t:
        wait_s = r.number(t["run_wait_s"], "$.timeouts.run_wait_s", 0, 2 * _TIME_MAX_S)
        if run_s is not None and wait_s < run_s + 1.0:
            raise r.fail(
                "$.timeouts.run_wait_s",
                f"{wait_s:g} must be >= run_s + 1 ({run_s + 1.0:g}) so the engine can finish "
                "and synthesize before the manager cancels (omit it to derive run_s + "
                f"{WAIT_GRACE_S:g})",
            )
    else:
        wait_s = derived_wait

    provider: Path | None = None
    if (raw := top.get("provider_file")) is not None:
        provider = _resolve(base, r.string(raw, "$.provider_file", max_len=1024))
    role_providers: dict[str, Path | None] = {}
    for role_key in ("planner_provider_file", "worker_provider_file", "judge_provider_file"):
        role_raw = top.get(role_key)
        role_providers[role_key] = (
            _resolve(base, r.string(role_raw, f"$.{role_key}", max_len=1024))
            if role_raw is not None
            else None
        )
    worker_profile_files = _load_worker_profile_provider_files(
        r, base, top.get("worker_profile_provider_files")
    )
    out = r.obj(top.get("output", {}), "$.output", optional=("dir",))
    out_raw = out.get("dir")
    output_dir = (
        _resolve(base, r.string(out_raw, "$.output.dir", max_len=1024))
        if out_raw is not None
        else Path("runs/experiments").resolve() / name
    )
    try:
        criteria = Criteria.parse(top.get("criteria", {}))
        if any(rule.producer == COVERAGE_PRODUCER for rule in criteria.rules):
            # A coverage rule is bound to a scope pinned in the objective metadata, which an
            # experiment file cannot carry; there is no declaration field for it yet.
            raise r.fail("$.criteria", COVERAGE_CRITERIA_UNSUPPORTED)
        if any(rule.producer == CONTRACT_PRODUCER for rule in criteria.rules):
            # Only contract_checks may declare the contract receipts (bound to its digest).
            raise r.fail("$.criteria", CONTRACT_CRITERIA_UNSUPPORTED)
        auto_criteria = (
            r.boolean(top["auto_criteria"], "$.auto_criteria")
            if "auto_criteria" in top
            else False
        )
        if auto_criteria and "criteria" in top:
            raise r.fail("$.auto_criteria", "cannot be true when criteria is explicitly set")
        coverage_checks = _load_coverage_checks(
            r, top, criteria=criteria, auto_criteria=auto_criteria,
            private_sqlmap=private_sqlmap is not None,
        )
        selected_profiles, declared_profiles = _load_worker_profiles(
            r, top, coverage_checks=coverage_checks, private_sqlmap=private_sqlmap is not None,
            private_oracle=private_oracle is not None,
            file_download=file_download is not None,
            profile_files={
                pid: p for pid, p in worker_profile_files.items()
                if not pid.startswith(GROUP_PROVIDER_PREFIX)
            },
        )
        declared_profile_files: Mapping[str, Path] | None = None
        if any(pid.startswith(GROUP_PROVIDER_PREFIX) for pid in worker_profile_files):
            declared_profile_files = worker_profile_files
            worker_profile_files = _expand_group_provider_files(
                r, worker_profile_files, selected_profiles
            )
        if (xss_browser is not None and selected_profiles is not None
                and "xss_proof" not in selected_profiles):
            raise r.fail("$.xss_browser", "requires xss_proof in worker_profiles")
        # The tamper tool is served to its bound profile only (HOST_VERIFIER_TOOLS).
        if (auth_token_tamper is not None and selected_profiles is not None
                and AUTH_TAMPER_PROFILE_ID not in selected_profiles):
            raise r.fail(
                f"$.private_tools.{AUTH_TOKEN_TAMPER_TOOL}",
                f"requires {AUTH_TAMPER_PROFILE_ID} in worker_profiles",
            )
        # Only an explicit `true` is a declaration; the built-in default needs no bola_idor.
        if (top.get("bola_read_attestation") is True and selected_profiles is not None
                and "bola_idor" not in selected_profiles):
            raise r.fail("$.bola_read_attestation", "requires bola_idor in worker_profiles")
        planner_guidance = _load_planner_guidance(r, top, selected_profiles=selected_profiles)
        contract_checks = _load_contract_checks(
            r, top, criteria=criteria, auto_criteria=auto_criteria,
            coverage_checks=coverage_checks, selected_profiles=selected_profiles,
        )
        checklist_pdf = _load_checklist_spec(r, top)
        constraints = RunConstraints(
            **budget,
            max_run_seconds=run_s,
            planner_round_timeout_s=round_s,
            request_timeout_s=request_s,
            finalize_reserve_s=reserve_s,
        )
        loop = LoopLimits(**loop_kwargs)
        # An omitted floor takes the RunConstraints default, bounded by this loop's per-worker
        # limits; only an explicitly configured floor above them is a configuration error.
        implicit_floors = {
            key: min(getattr(constraints, key), getattr(loop, limit))
            for key, limit in (
                ("min_intent_steps", "max_steps"),
                ("min_intent_tool_calls", "max_tool_calls"),
            )
            if key not in budget
        }
        if implicit_floors:
            constraints = dataclasses.replace(constraints, **implicit_floors)
        if constraints.min_intent_steps > loop.max_steps:
            raise ValueError("min_intent_steps must not exceed loop.max_steps")
        if constraints.min_intent_tool_calls > loop.max_tool_calls:
            raise ValueError("min_intent_tool_calls must not exceed loop.max_tool_calls")
    except ValueError as exc:  # 방어용: 범위 검사를 통과했는데 라이브러리가 거부하는 경우
        raise ExperimentError(f"{source}: {exc}") from None
    return ExperimentConfig(
        archive_coverage_report=coverage_enabled,
        frontier_coverage_gate=frontier_gate,
        bola_read_attestation=bola_read_attestation,
        name=name,
        objective=objective,
        criteria=criteria,
        criteria_declared="criteria" in top,
        auto_criteria=auto_criteria,
        target=target,
        constraints=constraints,
        loop=loop,
        tool_timeout_s=tool_s,
        wait_timeout_s=wait_s,
        output_dir=output_dir,
        provider_file=provider,
        planner_provider_file=role_providers["planner_provider_file"],
        worker_provider_file=role_providers["worker_provider_file"],
        judge_provider_file=role_providers["judge_provider_file"],
        worker_profile_provider_files=worker_profile_files,
        worker_profile_provider_declared=declared_profile_files,
        source=source,
        file_download=file_download,
        private_sqlmap=private_sqlmap,
        private_oracle=private_oracle,
        llm_admission_declared=declared_admission,
        auth_header=auth_header,
        xss_browser=xss_browser,
        coverage_checks=coverage_checks,
        worker_profiles=selected_profiles,
        worker_profiles_declared=declared_profiles,
        planner_guidance=planner_guidance,
        contract_checks=contract_checks,
        checklist_pdf=checklist_pdf,
        write_policy=write_policy,
        passive_http_verify=passive_http_verify,
        auth_token_tamper=auth_token_tamper,
        requirements=requirements,
        ledger_projection=ledger_projection,
        ledger_fold_threshold_bytes=ledger_fold_threshold_bytes,
        core_compat=core_compat,
        planner_prompt_mode=planner_prompt_mode,
        pi_compaction=pi_compaction,
        run_notes=run_notes,
    )


def _load_pi_compaction(r: _Reader, top: Mapping[str, Any]) -> PiCompactionConfig | None:
    """Iter53 opt-in `$.pi_compaction`: `reserve_tokens`, `keep_recent_tokens` (Pi defaults
    16384 / 20000) and `context_window` (null or absent: the planner model's configured
    window, else a fixed fallback). Read only by a `context_mode: "pi_compaction"` run; an
    absent block keeps the defaults and stays absent from `to_dict`."""
    if "pi_compaction" not in top:
        return None
    block = r.obj(
        top["pi_compaction"], "$.pi_compaction",
        optional=("reserve_tokens", "keep_recent_tokens", "context_window"),
    )
    kwargs: dict[str, Any] = {}
    for key in ("reserve_tokens", "keep_recent_tokens"):
        if key in block:
            kwargs[key] = r.integer(
                block[key], f"$.pi_compaction.{key}", 1, PI_COMPACTION_TOKENS_MAX
            )
    if block.get("context_window") is not None:
        kwargs["context_window"] = r.integer(
            block["context_window"], "$.pi_compaction.context_window", 1,
            PI_COMPACTION_TOKENS_MAX,
        )
    try:
        return PiCompactionConfig(**kwargs)
    except ValueError as exc:
        raise r.fail("$.pi_compaction", str(exc)) from None


def _load_ledger_options(r: _Reader, top: Mapping[str, Any]) -> tuple[str, int | None, bool]:
    """Iter51 opt-ins: `$.ledger_projection` (`sliding_window` default, or `stable_prefix`),
    `$.ledger_fold_threshold_bytes` (positive integer or null; stable_prefix only) and
    `$.core_compat` (boolean, default false). Absent keys keep the legacy defaults."""
    projection = top.get("ledger_projection", LEDGER_PROJECTION_DEFAULT)
    if projection not in LEDGER_PROJECTIONS or type(projection) is not str:
        raise r.fail("$.ledger_projection", f"must be one of {list(LEDGER_PROJECTIONS)}")
    threshold = top.get("ledger_fold_threshold_bytes")
    if threshold is not None:
        threshold = r.integer(threshold, "$.ledger_fold_threshold_bytes", 1, None)
        if projection != "stable_prefix":
            raise r.fail(
                "$.ledger_fold_threshold_bytes", "requires ledger_projection 'stable_prefix'",
            )
    core_compat = (
        r.boolean(top["core_compat"], "$.core_compat") if "core_compat" in top else False
    )
    return projection, threshold, core_compat


def _load_auth_token_tamper(r: _Reader, raw: Any) -> AuthTokenTamperSettings:
    """`$.private_tools.auth_token_tamper_verify` (Coverage Unlock RFC section 3.1). Shape only;
    the tool checks each account against the run's declared logins."""
    prefix = f"$.private_tools.{AUTH_TOKEN_TAMPER_TOOL}"
    fields = r.obj(raw, prefix, required=("accounts",),
                   optional=("max_tampered_requests_per_account",))
    accounts = r.strings(fields["accounts"], f"{prefix}.accounts")
    if not accounts or len(set(accounts)) != len(accounts) or not all(
        item.strip() for item in accounts
    ):
        raise r.fail(f"{prefix}.accounts", "must list unique, nonblank account ids")
    cap = r.integer(
        fields.get("max_tampered_requests_per_account", MAX_TAMPERED_REQUESTS_PER_ACCOUNT),
        f"{prefix}.max_tampered_requests_per_account", 1, MAX_TAMPERED_REQUESTS_PER_ACCOUNT,
    )
    return AuthTokenTamperSettings(
        accounts=tuple(accounts), max_tampered_requests_per_account=cap,
    )


def _load_checklist_spec(r: _Reader, top: dict[str, Any]) -> ChecklistPdfSpec | None:
    """Validate `$.checklist_pdf` (string or `{"path", "target_kind"}`) without opening it."""
    if "checklist_pdf" not in top:
        return None
    raw = top["checklist_pdf"]
    where, declared, target = "$.checklist_pdf", raw, "web"
    if isinstance(raw, dict):
        fields = r.obj(raw, where, required=("path",), optional=("target_kind",))
        where, declared = "$.checklist_pdf.path", fields["path"]
        target = fields.get("target_kind", "web")
        if not isinstance(target, str) or target not in CHECKLIST_TARGET_KINDS:
            raise r.fail(
                "$.checklist_pdf.target_kind",
                f"must be one of {list(CHECKLIST_TARGET_KINDS)}",
            )
    try:
        checklist_path_parts(declared)
    except ChecklistPdfError as exc:
        raise r.fail(where, f"{exc.code}: {exc}") from None
    return ChecklistPdfSpec(declared, target, isinstance(raw, dict))


def _load_contract_checks(
    r: _Reader, top: dict[str, Any], *, criteria: Criteria, auto_criteria: bool,
    coverage_checks: Mapping[str, Any] | None, selected_profiles: tuple[str, ...] | None,
) -> ContractCatalog | None:
    """Validate `$.contract_checks` (v1). `advisory` needs a run with no harness-written
    `incomplete`: no coverage_checks and a worker_profiles list without bola_idor."""
    if "contract_checks" not in top:
        return None
    try:
        catalog = parse_catalog(top["contract_checks"])
    except ContractCatalogError as exc:
        text = str(exc)
        path, _, why = text.partition(": ")
        raise r.fail(path, why or "invalid contract_checks") from None
    if auto_criteria:
        raise r.fail("$.contract_checks", "cannot be combined with auto_criteria")
    if any(rule.artifact in ("contract_ledger", "contract_samples") for rule in criteria.rules):
        raise r.fail("$.contract_checks", "criteria already declares a contract receipt artifact")
    if catalog.planner_claim == "advisory":
        if coverage_checks is not None:
            raise r.fail(
                "$.contract_checks.planner_claim",
                "advisory cannot be combined with coverage_checks",
            )
        if selected_profiles is None or "bola_idor" in selected_profiles:
            raise r.fail(
                "$.contract_checks.planner_claim",
                "advisory requires worker_profiles that exclude bola_idor",
            )
    return catalog


def _load_planner_guidance(
    r: _Reader,
    top: dict[str, Any],
    *,
    selected_profiles: tuple[str, ...] | None,
) -> tuple[str, ...]:
    """Validate optional `$.planner_guidance` family list against `worker_profiles`."""
    if "planner_guidance" not in top:
        return ()
    path = "$.planner_guidance"
    selected = r.strings(top["planner_guidance"], path)
    allowed = set(PLANNER_GUIDANCE_FAMILIES)
    for index, family in enumerate(selected):
        if family not in allowed:
            allowed_text = ", ".join(PLANNER_GUIDANCE_FAMILIES)
            raise r.fail(
                f"{path}[{index}]",
                f"unknown planner guidance {family!r}; allowed: {allowed_text}",
            )
    if len(set(selected)) != len(selected):
        raise r.fail(path, "must not repeat a guidance family")
    # Omitted worker_profiles permits any family. Once worker_profiles is given, each declared
    # guidance family requires its matching profile: general no longer carries specialist tools.
    if selected_profiles is not None:
        for family in selected:
            needed = PLANNER_GUIDANCE_PROFILE[family]
            if needed not in selected_profiles:
                raise r.fail(
                    "$.worker_profiles",
                    f"must include {needed} because planner_guidance includes {family}",
                )
    return selected


def _load_worker_profiles(
    r: _Reader, top: dict[str, Any], *, coverage_checks: Mapping[str, Any] | None,
    private_sqlmap: bool, file_download: bool, profile_files: Mapping[str, Path],
    private_oracle: bool = False,
) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None]:
    """Syntax and cross-field check of `$.worker_profiles`.

    Returns `(leaf ids, declaration)`: the declaration is None unless it holds a
    `group:<id>` selector, which is expanded against the profile snapshot (the only case that
    reads it). Every cross-field rule below checks the expanded leaf ids.
    """
    if "worker_profiles" not in top:
        return None, None
    path = "$.worker_profiles"
    declared = r.strings(top["worker_profiles"], path)
    for index, item in enumerate(declared):
        group_id = item.removeprefix(GROUP_PROVIDER_PREFIX)
        if not WORKER_PROFILE_ID_RE.fullmatch(group_id):
            raise r.fail(
                f"{path}[{index}]",
                "must be a worker profile id or group:<group id>"
                if group_id != item else "must be a worker profile id",
            )
    if len(set(declared)) != len(declared):
        raise r.fail(path, "must not repeat a profile")
    selected = declared
    declaration: tuple[str, ...] | None = None
    if has_group_selector(declared):
        try:
            snapshot = worker_profiles.load_snapshot()
        except (OSError, ValueError) as exc:
            raise r.fail(path, f"cannot load worker profiles: {exc}") from None
        try:
            selected = expand_worker_profile_selectors(declared, snapshot)
        except ValueError as exc:
            raise r.fail(path, str(exc)) from None
        declaration = tuple(declared)
    # A selection made only of opt-in comparison arms (sandbox_only) or with sandbox_recon runs
    # without general.
    scan_only = (
        "general" not in selected
        and "sandbox_recon" not in selected
        and not is_standalone_selection(selected)
    )
    if scan_only:
        # Without general the run is a scan-only run over the scan families.
        try:
            validate_scan_profiles(list(selected))
        except ValueError as exc:
            raise r.fail(
                path,
                f"without general, {exc}; scan profiles: {', '.join(SCAN_PROFILE_IDS)}",
            ) from None
    needed = (
        ("bola_idor", coverage_checks is not None and "bola" in coverage_checks,
         "coverage_checks.bola"),
        ("sqli_proof", coverage_checks is not None and "sqli" in coverage_checks,
         "coverage_checks.sqli"),
        # A scan-only run may declare these and leave the family unselected: they stay unused.
        ("sqli_proof", private_sqlmap and not scan_only, "private_tools.sqlmap_sqli_scan"),
        ("file_download_proof", file_download and not scan_only, "file_download"),
        # The oracle tool is registered for this profile only, so a selection without it
        # could never use the declaration.
        (ORACLE_PROFILE_ID, private_oracle, f"private_tools.{PENTEST_ORACLE_TOOL}"),
    )
    for profile_id, declared, field_name in needed:
        if declared and profile_id not in selected:
            raise r.fail(path, f"must include {profile_id} because {field_name} is declared")
    extra = sorted(set(profile_files) - set(selected))
    if extra:
        raise r.fail(
            path, f"must include the profiles of worker_profile_provider_files: {', '.join(extra)}"
        )
    return tuple(selected), declaration


# The coverage checks an experiment can declare, each with its only accepted value. BOLA is
# read-only: `methods` is required so that leaving POST candidates out is written down.
_COVERAGE_CHECKS = {"bola": {"methods": ["GET"]}}
_SQLI_COVERAGE_CHECK = "sqli"


def _load_coverage_checks(
    r: _Reader, top: dict[str, Any], *, criteria: Criteria, auto_criteria: bool,
    private_sqlmap: bool,
) -> Mapping[str, Any] | None:
    if "coverage_checks" not in top:
        return None
    raw = top["coverage_checks"]
    if not isinstance(raw, dict) or not raw:
        raise r.fail("$.coverage_checks", "must be a nonempty object of coverage checks")
    for check, value in raw.items():
        if check == _SQLI_COVERAGE_CHECK:
            # Validated against the settlement grammar after sorting into canonical order, so
            # the order of a config file does not change the pinned scope hash.
            try:
                validate_coverage_scope(check, normalize_coverage_scope(check, value))
            except ValueError as exc:
                raise r.fail(f"$.coverage_checks.{check}", str(exc)) from None
            continue
        if check not in _COVERAGE_CHECKS:
            raise r.fail(f"$.coverage_checks.{check}", "coverage check is not supported yet")
        expected = _COVERAGE_CHECKS[check]
        if not isinstance(value, dict) or set(value) != set(expected):
            raise r.fail(
                f"$.coverage_checks.{check}",
                f"must be exactly {json.dumps(expected, separators=(',', ':'))}",
            )
        methods = value["methods"]
        if (
            not isinstance(methods, list)
            or any(type(item) is not str for item in methods)
            or methods != expected["methods"]
        ):
            raise r.fail(
                f"$.coverage_checks.{check}.methods",
                f"must be exactly {json.dumps(expected['methods'])}",
            )
    if auto_criteria:
        raise r.fail("$.coverage_checks", "cannot be combined with auto_criteria")
    if any(rule.artifact in {f"coverage_{check}" for check in raw} for rule in criteria.rules):
        raise r.fail("$.coverage_checks", "criteria already declares the same coverage artifact")
    if private_sqlmap:
        # A sqlmap scan marks the run's secret coverage incomplete, after which every
        # api_inventory is partial and the BOLA ledger can never close.
        raise r.fail(
            "$.coverage_checks", "cannot be combined with private_tools.sqlmap_sqli_scan"
        )
    return json.loads(canonical({
        check: normalize_coverage_scope(check, value) for check, value in raw.items()
    }))


def _load_worker_profile_provider_files(
    r: _Reader, base: Path, raw: Any
) -> Mapping[str, Path]:
    """Syntax-only check of `$.worker_profile_provider_files` (no profile snapshot I/O).

    Keys are leaf profile ids or `group:<group_id>`; group ids are checked against the
    snapshot by `_expand_group_provider_files`.
    """
    path = "$.worker_profile_provider_files"
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, dict):
        raise r.fail(path, f"must be an object, got {_kind(raw)}")
    if len(raw) > MAX_WORKER_PROFILE_PROVIDERS:
        raise r.fail(path, f"must have at most {MAX_WORKER_PROFILE_PROVIDERS} entries")
    resolved: dict[str, Path] = {}
    for profile_id in sorted(raw):
        group_id = profile_id.removeprefix(GROUP_PROVIDER_PREFIX)
        if group_id != profile_id:
            if not WORKER_PROFILE_ID_RE.fullmatch(group_id):
                raise r.fail(f"{path}.{profile_id[:64]}", "invalid worker group id")
            value = r.string(raw[profile_id], f"{path}.{profile_id}", max_len=1024)
            resolved[profile_id] = _resolve(base, value)
            continue
        if not WORKER_PROFILE_ID_RE.fullmatch(profile_id):
            raise r.fail(f"{path}.{profile_id[:64]}", "invalid worker profile id")
        if profile_id == REVIEW_PROFILE_ID:
            raise r.fail(
                f"{path}.{profile_id}", "reserved for private retrospective review"
            )
        value = r.string(raw[profile_id], f"{path}.{profile_id}", max_len=1024)
        resolved[profile_id] = _resolve(base, value)
    return MappingProxyType(resolved)


def _expand_group_provider_files(
    r: _Reader, declared: Mapping[str, Path], selected: tuple[str, ...] | None
) -> Mapping[str, Path]:
    """Leaf routes for a declaration holding `group:<id>` keys (reads the profile snapshot)."""
    path = "$.worker_profile_provider_files"
    try:
        snapshot = worker_profiles.load_snapshot()
    except (OSError, ValueError) as exc:
        raise r.fail(path, f"cannot load worker profiles: {exc}") from None
    for key in declared:
        group_id = key.removeprefix(GROUP_PROVIDER_PREFIX)
        if group_id != key and group_id not in snapshot.groups:
            known = ", ".join(sorted(snapshot.groups)) or "none"
            raise r.fail(f"{path}.{key}", f"unknown worker group {group_id!r}; known: {known}")
    try:
        expanded = expand_group_provider_files(declared, snapshot, selected)
    except ValueError as exc:
        raise r.fail(path, str(exc)) from None
    return MappingProxyType(dict(sorted(expanded.items())))


def _resolve(base: Path, value: str) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (base / p).resolve()


def _load_target(r: _Reader, raw: Any) -> TargetConfig:
    if not isinstance(raw, dict):
        raise r.fail("$.target", f"must be an object, got {_kind(raw)}")
    t = r.obj(raw, "$.target", required=("base_url", "allowed_hosts"))
    base_url = r.string(t["base_url"], "$.target.base_url", max_len=2048)
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise r.fail("$.target.base_url", "must be an absolute http(s) URL with a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise r.fail("$.target.base_url", "must not contain credentials, query or fragment")
    hosts = r.strings(t["allowed_hosts"], "$.target.allowed_hosts")
    if parts.hostname not in hosts and parts.netloc not in hosts:
        raise r.fail(
            "$.target.allowed_hosts",
            f"must include the target host {parts.hostname!r} (or {parts.netloc!r})",
        )
    return TargetConfig(base_url, hosts)


def _load_frontier_coverage_gate(r: _Reader, raw: Any) -> FrontierCoverageGate | None:
    """`{"enabled": bool, "max_stagnant_rounds"?: 1..20, "top_k"?: 1..50}`; disabled -> None."""
    path = "$.frontier_coverage_gate"
    value = r.obj(raw, path, required=("enabled",), optional=("max_stagnant_rounds", "top_k"))
    enabled = r.boolean(value["enabled"], f"{path}.enabled")
    stagnant = r.integer(
        value.get("max_stagnant_rounds", 2), f"{path}.max_stagnant_rounds", 1, MAX_STAGNANT_ROUNDS
    )
    top_k = r.integer(value.get("top_k", DEFAULT_TOP_K), f"{path}.top_k", 1, MAX_TOP_K)
    if not enabled:
        return None
    return FrontierCoverageGate(enabled=True, max_stagnant_rounds=stagnant, top_k=top_k)


def _load_xss_browser(
    r: _Reader, raw: Any, target: TargetConfig,
) -> XssBrowserConfig:
    path = "$.xss_browser"
    value = r.obj(
        raw, path,
        required=("enabled", "repeat_safe_get_confirmed", "target_urls"),
        optional=(
            "static_paths", "repeat_safe_query_paths", "external_static_origins",
            "local_signer_status", "customer_target_urls", "scope_mode",
        ),
    )
    if not r.boolean(value["enabled"], f"{path}.enabled"):
        raise r.fail(f"{path}.enabled", "must be true; omit xss_browser to disable it")
    if not r.boolean(value["repeat_safe_get_confirmed"], f"{path}.repeat_safe_get_confirmed"):
        raise r.fail(
            f"{path}.repeat_safe_get_confirmed",
            "must explicitly confirm that every target URL is a repeat-safe GET",
        )
    local_signer_status = r.boolean(
        value.get("local_signer_status", False), f"{path}.local_signer_status"
    )
    scope_mode = value.get("scope_mode", XSS_SCOPE_MODE_EXACT)
    if type(scope_mode) is not str or scope_mode not in XSS_SCOPE_MODES:
        raise r.fail(f"{path}.scope_mode", f"must be one of {list(XSS_SCOPE_MODES)}")
    urls = value["target_urls"]
    if type(urls) is not list or not 1 <= len(urls) <= 16:
        raise r.fail(f"{path}.target_urls", "must contain 1..16 exact URLs")
    base = urlsplit(target.base_url)
    try:
        if scope_mode == XSS_SCOPE_MODE_ORIGIN:
            canonical_http_origin(target.base_url)
        base_origin = (
            base.scheme, base.hostname,
            base.port or (443 if base.scheme == "https" else 80),
        )
    except ValueError:
        raise r.fail("$.target.base_url", "has an invalid port") from None
    parsed_urls: list[str] = []
    for index, url in enumerate(urls):
        field = f"{path}.target_urls[{index}]"
        if type(url) is not str or not 1 <= len(url) <= 2048:
            raise r.fail(field, "must be an exact absolute URL")
        try:
            parts = urlsplit(url)
            if scope_mode == XSS_SCOPE_MODE_ORIGIN:
                canonical_http_origin(url)
                if url_path_is_ambiguous(parts.path):
                    raise ValueError
            origin = (
                parts.scheme, parts.hostname,
                parts.port or (443 if parts.scheme == "https" else 80),
            )
        except ValueError:
            raise r.fail(field, "must be an exact absolute URL") from None
        if (
            origin != base_origin
            or parts.username is not None or parts.password is not None
            or not parts.path.startswith("/")
            or parts.query or parts.fragment
            or "?" in url or "#" in url or "*" in url or "\\" in url
            or any(ord(char) <= 32 or ord(char) == 127 for char in url)
            or any(segment in {".", ".."} for segment in parts.path.split("/"))
            or url != f"{parts.scheme}://{parts.netloc}{parts.path}"
        ):
            raise r.fail(field, "must be a queryless, same-origin, exact GET URL")
        if url in parsed_urls:
            raise r.fail(field, "duplicate target URL")
        parsed_urls.append(url)

    raw_customer_urls = value.get("customer_target_urls", [])
    if type(raw_customer_urls) is not list or len(raw_customer_urls) > 16:
        raise r.fail(f"{path}.customer_target_urls", "must contain at most 16 exact URLs")
    customer_urls: list[str] = []
    customer_origin: tuple[str, str | None, int] | None = None
    host_policy = PolicyConfig(allowed_hosts=target.allowed_hosts)
    for index, url in enumerate(raw_customer_urls):
        field = f"{path}.customer_target_urls[{index}]"
        if type(url) is not str or not 1 <= len(url) <= 2048:
            raise r.fail(field, "must be an exact absolute URL")
        try:
            parts = urlsplit(url)
            origin = (parts.scheme, parts.hostname, parts.port or 443)
            valid = (
                parts.scheme == "https" and bool(parts.hostname)
                and origin != base_origin
                and (customer_origin is None or customer_origin == origin)
                and parts.username is None and parts.password is None
                and parts.path.startswith("/") and not parts.query and not parts.fragment
                and url == f"{parts.scheme}://{parts.netloc}{parts.path}"
                and not any(char in url for char in "?#*\\;%")
                and not any(ord(char) <= 32 or ord(char) == 127 for char in url)
                and "//" not in parts.path
                and all(segment not in {".", ".."} for segment in parts.path.split("/"))
                and host_policy.url_scope_error("customer target", url) is None
                and url not in customer_urls
            )
        except ValueError:
            valid = False
        if not valid:
            raise r.fail(field, "must be one queryless, in-scope customer GET origin")
        customer_origin = origin
        customer_urls.append(url)

    raw_static = value.get("static_paths", [])
    if type(raw_static) is not list or len(raw_static) > 64:
        raise r.fail(f"{path}.static_paths", "must contain at most 64 exact static paths")
    static_paths: list[str] = []
    for index, static in enumerate(raw_static):
        field = f"{path}.static_paths[{index}]"
        if (
            type(static) is not str or not 1 <= len(static) <= 256
            or not static.startswith("/") or "//" in static
            or any(char in static for char in "?#*%\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in static)
            or any(segment in {".", ".."} for segment in static.split("/"))
            or urlsplit(static).path != static
            or Path(static).suffix.lower() not in STATIC_ASSET_SUFFIXES
        ):
            raise r.fail(field, "must be an exact queryless static asset path")
        if static in static_paths:
            raise r.fail(field, "duplicate static path")
        static_paths.append(static)
    raw_query_paths = value.get("repeat_safe_query_paths", [])
    if type(raw_query_paths) is not list or len(raw_query_paths) > 16:
        raise r.fail(f"{path}.repeat_safe_query_paths", "must contain at most 16 exact paths")
    query_paths: list[XssBrowserQueryPath] = []
    for index, item in enumerate(raw_query_paths):
        field = f"{path}.repeat_safe_query_paths[{index}]"
        entry = r.obj(item, field, required=("path", "parameter_names"))
        query_path = entry["path"]
        if (
            type(query_path) is not str or not 1 <= len(query_path) <= 256
            or not query_path.startswith("/") or "//" in query_path
            or any(char in query_path for char in "?#*%\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in query_path)
            or any(segment in {".", ".."} for segment in query_path.split("/"))
            or urlsplit(query_path).path != query_path
        ):
            raise r.fail(field, "must be an exact queryless same-origin path")
        names = entry["parameter_names"]
        if type(names) is not list or not 1 <= len(names) <= 8:
            raise r.fail(f"{field}.parameter_names", "must contain 1..8 exact names")
        if any(
            type(name) is not str
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name) is None
            for name in names
        ) or len(set(names)) != len(names):
            raise r.fail(f"{field}.parameter_names", "must contain unique plain parameter names")
        if any(entry.path == query_path for entry in query_paths):
            raise r.fail(field, "duplicate query path")
        query_paths.append(XssBrowserQueryPath(query_path, tuple(names)))
    raw_external = value.get("external_static_origins", [])
    if type(raw_external) is not list or len(raw_external) > 4:
        raise r.fail(
            f"{path}.external_static_origins", "must contain at most 4 exact HTTPS origins"
        )
    external_origins: list[str] = []
    for index, origin in enumerate(raw_external):
        field = f"{path}.external_static_origins[{index}]"
        try:
            normalized = normalize_external_static_origin(origin)
        except ValueError:
            raise r.fail(field, "must be an exact HTTPS origin") from None
        if normalized != origin or origin in external_origins:
            raise r.fail(field, "must be a unique canonical HTTPS origin")
        if base_origin == ("https", urlsplit(origin).hostname, 443):
            raise r.fail(field, "must differ from the target origin")
        external_origins.append(origin)
    if scope_mode == XSS_SCOPE_MODE_ORIGIN and customer_urls:
        raise r.fail(
            f"{path}.customer_target_urls",
            "is a second origin and cannot be combined with scope_mode 'origin'",
        )
    return XssBrowserConfig(
        target_urls=tuple(parsed_urls), customer_target_urls=tuple(customer_urls),
        static_paths=tuple(static_paths), repeat_safe_query_paths=tuple(query_paths),
        external_static_origins=tuple(external_origins),
        local_signer_status=local_signer_status,
        scope_mode=scope_mode,
    )
