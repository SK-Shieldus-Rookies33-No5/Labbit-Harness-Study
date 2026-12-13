"""기본 HTTP 수집·파일 조회·판정 기록 도구를 제공한다."""

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from base_harness.bola_post_gate import BolaPostGate
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import CredentialReference, PolicyConfig, ToolLimits
from base_harness.policy.write_policy import WritePolicy
from base_harness.protocols import OracleAuthorize, PolicyGuard
from base_harness.tools.auth import AuthContextStore, CredentialVariant
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolSpec
from base_harness.worker_profiles import VerifierRequirements
from base_harness.xss_workflow import XssFireStoreProtocol

from .auth.e2e_login import e2e_encrypt_login_password_tool
from .auth.token_tamper import AuthTokenTamperSettings, auth_token_tamper_verify_tool
from .bola.access_plan import bola_plan_tool
from .bola.candidates import bola_find_candidates_tool
from .bola.case import bola_case_tools
from .bola.family_receipts import BolaFamilyClaim
from .bola.inventory import bola_register_inventory_tool
from .bola.list_receipts import (
    BolaListClaim,
    BolaListReceiptRegistry,
    bola_pin_account_list_tool,
)
from .bola.observed_post import ObservedPostRegistry, bola_observed_post_case_tool
from .bola.operator_proof import ScopedOperatorProof
from .bola.replay import bola_replay_plan_tool
from .bola.scan_plan import bola_scan_plan_tool
from .common.api_checks import (
    api_verify_field_rule_tool,
    api_verify_public_access_tool,
    api_verify_rate_limit_tool,
    api_verify_response_fields_tool,
)
from .common.api_inventory import api_inventory_tool
from .common.api_lifecycle import api_verify_lifecycle_tool
from .common.auth_handoff import (
    EnsureOutcome,
    HostGetSender,
    auth_context_handoff_tool,
    ensure_account_context_outcome,
)
from .common.browser_e2e_discover import (
    BrowserE2ECatalog,
    browser_e2e_catalog_tool,
    browser_e2e_discover_tool,
    browser_e2e_session_discover_tool,
)
from .common.browser_e2e_flow import browser_e2e_flow_tool
from .common.browser_e2e_probe import browser_e2e_probe_tool, browser_e2e_session_probe_tool
from .common.browser_login import browser_login_tool
from .common.discoveries import record_discovery_tool
from .common.e2e_body import prepare_e2e_body_tool
from .common.e2e_crypto_probe import (
    e2e_crypto_field_probe_tool,
    e2e_encrypt_field_adapter_tool,
)
from .common.endpoints import discover_endpoints_tool
from .common.files import read_file_tool
from .common.findings import report_finding_tool, report_review_tool
from .common.http import ProxySource, http_tools, send_recorded
from .common.param_discover import param_discover_tool
from .common.param_discover_post import param_discover_post_tool
from .common.request_budget import NetworkRequestBudget
from .common.run_api_inventory import run_api_inventory_tool
from .common.verifier_baseline import verifier_baseline_tool
from .cve import cve_applicability_tool
from .file_download.case import TraversalCase
from .file_download.coverage import VerifiedDownloadSurfaces
from .file_download.discovery import file_download_discover_urls_tool
from .file_download.flow import file_download_verify_flow_tool
from .file_download.observed import TraversalProfile
from .file_download.plan import DownloadPlans, file_download_plan_tool
from .file_download.surface import file_download_find_candidates_tool
from .file_download.verify import file_download_verify_tool
from .passive import passive_http_verify_tool
from .sqli import SqliVerifierBinding, sqli_tools
from .sqli.blind_sqli import blind_sqli_tools
from .sqli.capture_review import sqli_review_captures_tool
from .sqli.sqlmap import sqlmap_scan_tool
from .xss.admin_page import xss_admin_page_inspect_tool
from .xss.admin_stored import (
    xss_admin_stored_probe_plan_tool,
    xss_browser_observe_admin_stored_tool,
    xss_verify_admin_stored_tool,
)
from .xss.admin_surface import xss_admin_surface_inspect_tool
from .xss.api_spa import (
    xss_api_spa_plan_tool,
    xss_api_spa_verify_tool,
    xss_spa_inspect_tool,
)
from .xss.browser_runtime import BrowserObserver, xss_browser_observe_tool
from .xss.capability import xss_capability_tools
from .xss.cookie_login import (
    xss_browser_cookie_login_tool,
    xss_cookie_session_handoff_tool,
)
from .xss.discovery import xss_discover_inputs_tool
from .xss.filter_profile import xss_probe_feedback_tool
from .xss.js_discovery import xss_js_discover_inputs_tool
from .xss.managed_fire import xss_managed_fire_tools
from .xss.marker_post import xss_send_marker_post_tool
from .xss.planned_post import xss_send_planned_post_tool
from .xss.png_attachment import xss_send_png_attachment_tool
from .xss.probe_plan import xss_probe_plan_tool
from .xss.reflected_dom import (
    xss_browser_probe_post_tool,
    xss_browser_probe_tool,
    xss_verify_dom_tool,
    xss_verify_reflected_tool,
)
from .xss.stored_flow import xss_verify_stored_flow_tool
from .xss.stored_generic import (
    xss_browser_observe_stored_generic_tool,
    xss_verify_stored_generic_tool,
)
from .xss.surface_map import xss_surface_map_tool
from .xss.verdict import XssObservationStore, xss_verify_stored_tool
from .xss.xss_context import xss_reflection_context_tool

if TYPE_CHECKING:
    from base_harness.discovery_release import DiscoveryLedger
    from base_harness.tools.browser_session import BrowserSessions

__all__ = [
    "blind_sqli_tools",
    "browser_login_tool",
    "prepare_e2e_body_tool",
    "e2e_crypto_field_probe_tool",
    "e2e_encrypt_field_adapter_tool",
    "api_inventory_tool",
    "run_api_inventory_tool",
    "api_verify_public_access_tool",
    "api_verify_field_rule_tool",
    "api_verify_rate_limit_tool",
    "api_verify_response_fields_tool",
    "api_verify_lifecycle_tool",
    "bola_find_candidates_tool",
    "bola_register_inventory_tool",
    "bola_plan_tool",
    "bola_case_tools",
    "bola_scan_plan_tool",
    "bola_replay_plan_tool",
    "bola_observed_post_case_tool",
    "ObservedPostRegistry",
    "default_tools",
    "cve_applicability_tool",
    "discover_endpoints_tool",
    "e2e_encrypt_login_password_tool",
    "file_download_plan_tool",
    "file_download_verify_tool",
    "file_download_verify_flow_tool",
    "file_download_find_candidates_tool",
    "file_download_discover_urls_tool",
    "http_tools",
    "param_discover_tool",
    "param_discover_post_tool",
    "read_file_tool",
    "record_discovery_tool",
    "report_finding_tool",
    "report_review_tool",
    "sqlmap_scan_tool",
    "verifier_baseline_tool",
    "xss_reflection_context_tool",
    "xss_discover_inputs_tool",
    "xss_js_discover_inputs_tool",
    "xss_surface_map_tool",
    "xss_probe_plan_tool",
    "xss_send_marker_post_tool",
    "xss_send_planned_post_tool",
    "xss_probe_feedback_tool",
    "xss_managed_fire_tools",
    "XssObservationStore",
    "BrowserObserver",
    "xss_browser_observe_tool",
    "xss_browser_probe_tool",
    "xss_browser_probe_post_tool",
    "xss_api_spa_plan_tool",
    "xss_spa_inspect_tool",
    "xss_admin_page_inspect_tool",
    "xss_admin_surface_inspect_tool",
    "xss_api_spa_verify_tool",
    "xss_capability_tools",
    "xss_verify_reflected_tool",
    "xss_verify_dom_tool",
    "xss_verify_stored_tool",
    "xss_verify_stored_generic_tool",
    "xss_verify_stored_flow_tool",
    "xss_browser_observe_stored_generic_tool",
    "xss_admin_stored_probe_plan_tool",
    "xss_browser_observe_admin_stored_tool",
    "xss_verify_admin_stored_tool",
    "xss_send_png_attachment_tool",
]


def default_tools(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    credentials: Mapping[str, str] | None = None,
    credential_origins: Mapping[str, str | None] | None = None,
    login_credentials: Mapping[str, CredentialReference] | None = None,
    xss_login_credentials: Mapping[str, CredentialReference] | None = None,
    enable_labbit_e2e_login: bool = False,
    secret_registrar: Callable[[str], None] | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    xss_observations: XssObservationStore | None = None,
    xss_live_browser: bool = False,
    xss_browser_policy: PolicyConfig | None = None,
    xss_browser_observer: BrowserObserver | None = None,
    xss_admin_browser_observer: BrowserObserver | None = None,
    xss_admin_http_policy: PolicyConfig | None = None,
    xss_repeat_safe_target_check: Callable[[str], bool] | None = None,
    xss_stored_write_target_check: Callable[[str, str, str], bool] | None = None,
    xss_stored_flow_authorize: OracleAuthorize | None = None,
    xss_stored_flow_available: Callable[[str, str, str], bool] | None = None,
    xss_stored_flow_artifact_root: Path | None = None,
    xss_stored_flow_secrets: Callable[[], Sequence[str]] | None = None,
    xss_fire_public_base_url: str | None = None,
    xss_fire_store: XssFireStoreProtocol | None = None,
    file_download_case: TraversalCase | None = None,
    file_download_profile: TraversalProfile | None = None,
    browser_login_policy: PolicyConfig | None = None,
    browser_e2e_guard: PolicyGuard | None = None,
    browser_login_local_signer_status: bool = False,
    xss_network_budget: NetworkRequestBudget | None = None,
    bola_post_gate: BolaPostGate | None = None,
    bola_read_gate: BolaReadGate | None = None,
    observed_post_registry: ObservedPostRegistry | None = None,
    observed_post_guard: PolicyGuard | None = None,
    bola_list_registry: BolaListReceiptRegistry | None = None,
    operator_read_proof_reviewer: (
        Callable[
            [BolaListClaim | BolaFamilyClaim, tuple[str, ...]],
            tuple[ScopedOperatorProof, str] | None,
        ]
        | None
    ) = None,
    operator_post_audit_reviewer: (
        Callable[[str, str, tuple[str, ...], str], dict[str, Any] | None] | None
    ) = None,
    normal_flow_tool: ToolSpec | None = None,
    preview_sender_tool: ToolSpec | None = None,
    post_preview_sender_tool: ToolSpec | None = None,
    discovery_seed_tools: tuple[ToolSpec, ...] = (),
    sqli_binding: SqliVerifierBinding | None = None,
    verifier_requirements: VerifierRequirements | None = None,
    bola_read_attestation: bool = True,
    param_discover_authorize_for: Callable[[ToolSpec], OracleAuthorize] | None = None,
    param_discover_url_check: Callable[[str], bool] | None = None,
    param_discover_secrets: Callable[[], Sequence[str]] | None = None,
    browser_e2e_sessions: "BrowserSessions | None" = None,
    discovery_ledger: "DiscoveryLedger | None" = None,
    passive_http_verify_artifact_root: Path | None = None,
    passive_http_verify_secrets: Callable[[str], Sequence[str]] | None = None,
    auth_token_tamper: AuthTokenTamperSettings | None = None,
    auth_token_tamper_artifact_root: Path | None = None,
    write_policy: WritePolicy | None = None,
    write_policy_redactions: Sequence[str] = (),
) -> list[ToolSpec]:
    """기본 제공 도구를 등록 순서대로 반환한다. 모두 같은 트랜잭션 저장소를 쓴다.

    Coverage Unlock (opt-in, absent by default): `passive_http_verify` is registered only with
    an artifact root, and `auth_token_tamper_verify` only with its settings and an artifact
    root; both need the host GET binding (`param_discover_authorize_for`). `write_policy` only
    rides on `http_send` as planner-manifest metadata (never on the wire, never enforced here);
    `write_policy_redactions` are the run credential values and login user IDs masked out of
    that manifest's paths."""
    if sqli_binding is not None and sqli_binding.store is not store:
        raise ValueError("sqli_binding was built for a different transaction store")
    observations = xss_observations if xss_observations is not None else XssObservationStore()
    if xss_live_browser and xss_browser_policy is None:
        raise ValueError("xss_live_browser requires an explicit browser policy")
    if xss_live_browser and xss_browser_observer is None:
        raise ValueError("xss_live_browser requires a network-confined operator observer")
    # None keeps every specialist verifier requirement (legacy unrestricted run).
    gates = verifier_requirements if verifier_requirements is not None else VerifierRequirements()
    download_plans = DownloadPlans()
    download_coverage = VerifiedDownloadSurfaces()
    http_specs = http_tools(
        store,
        limits,
        auth_store=auth_store,
        transport=transport,
        proxy=proxy,
        network_budget=xss_network_budget,
        bola_post_gate=bola_post_gate,
        bola_read_gate=bola_read_gate,
        write_policy=write_policy,
        write_policy_redactions=write_policy_redactions,
    )
    # Hidden parameter discovery: only when the composition root supplies the guard check of
    # the real http_request / http_send specs, so each probe spends one call of that grant.
    discovery_specs: list[ToolSpec] = []
    # Iter42: the one binding for host-sent GETs (auth_context_handoff ensure, browser_login's
    # own publication, verifier_baseline). Only when the composition root supplies the guard
    # check of the real http_request spec; otherwise those paths stay unregistered or refuse.
    host_get: HostGetSender | None = None
    if param_discover_authorize_for is not None:
        by_name = {spec.name: spec for spec in http_specs}
        # One guard check of the real http_request spec, shared by param_discover and the
        # host GETs, so the factory is asked once per HTTP tool.
        http_get_authorize = param_discover_authorize_for(by_name["http_request"])

        def send_get(
            arguments: dict[str, Any], context: ToolContext, producer_call_id: str = "", /,
            *, credential_variant: CredentialVariant | None = None,
        ) -> dict[str, Any]:
            # Exactly the bindings http_tools received above (the parity invariant); the
            # variant handle (Coverage Unlock seam) is forwarded as given.
            return send_recorded(
                arguments, None, context,
                store=store, limits=limits, transport=transport, proxy=proxy,
                auth_store=auth_store, network_budget=xss_network_budget,
                producer_call_id=producer_call_id,
                bola_post_gate=bola_post_gate, bola_read_gate=bola_read_gate,
                credential_variant=credential_variant,
            )

        host_get = HostGetSender(
            send=send_get,
            authorize=http_get_authorize,
            # Each host GET is held to the calling worker's own http_request (its call scope);
            # a narrowed spec in the worker's catalog is authorized as that spec.
            http_spec=by_name["http_request"],
            authorize_for=param_discover_authorize_for,
            # The run's XSS exact-GET check, as param_discover receives it. It equals the
            # executor's http_request check in exact mode and is stricter in origin mode.
            url_check=param_discover_url_check,
            bola_read_gate=bola_read_gate,
        )
        discovery_specs = [
            param_discover_tool(
                store, limits,
                authorize=http_get_authorize,
                auth_store=auth_store, transport=transport, proxy=proxy,
                network_budget=xss_network_budget, bola_read_gate=bola_read_gate,
                url_check=param_discover_url_check, extra_secrets=param_discover_secrets,
            ),
            param_discover_post_tool(
                store, limits,
                authorize=param_discover_authorize_for(by_name["http_send"]),
                auth_store=auth_store, transport=transport, proxy=proxy,
                network_budget=xss_network_budget, bola_read_gate=bola_read_gate,
                bola_post_gate=bola_post_gate, extra_secrets=param_discover_secrets,
            ),
        ]
    browser_e2e_catalog = BrowserE2ECatalog(
        account_label=auth_store.account_label if auth_store is not None else None,
    )
    # Iteration 17 (lineage only): reuse of a verified account context. None (every legacy
    # and non-reuse run) registers exactly the tools and specs of the parent commit.
    sessions = (
        browser_e2e_sessions
        if browser_e2e_sessions is not None and auth_store is not None
        and browser_login_policy is not None and browser_e2e_guard is not None
        else None
    )
    return [
        *([normal_flow_tool] if normal_flow_tool is not None else []),
        *([preview_sender_tool] if preview_sender_tool is not None else []),
        *([post_preview_sender_tool] if post_preview_sender_tool is not None else []),
        *discovery_seed_tools,
        *http_specs,
        *discovery_specs,
        xss_send_marker_post_tool(
            store, limits, auth_store=auth_store, transport=transport, proxy=proxy,
            network_budget=xss_network_budget,
        ),
        xss_send_planned_post_tool(
            store, limits, auth_store=auth_store, transport=transport, proxy=proxy,
            network_budget=xss_network_budget,
        ),
        *(
            [
                browser_login_tool(
                    auth_store,
                    browser_login_policy,
                    store,
                    login_credentials=login_credentials,
                    local_signer_status=browser_login_local_signer_status,
                    publish=_login_publisher(auth_store, store, host_get),
                )
            ]
            if auth_store is not None and browser_login_policy is not None
            else []
        ),
        *(
            [auth_context_handoff_tool(auth_store, store, sender=host_get)]
            if auth_store is not None else []
        ),
        *([verifier_baseline_tool(auth_store, store, host_get)] if host_get is not None else []),
        *(
            [passive_http_verify_tool(
                store, host_get, auth_store=auth_store,
                declared_secrets=passive_http_verify_secrets or (lambda url: ()),
                artifact_root=passive_http_verify_artifact_root,
            )]
            if host_get is not None and passive_http_verify_artifact_root is not None else []
        ),
        *(
            [auth_token_tamper_verify_tool(
                store, auth_store, host_get, settings=auth_token_tamper,
                artifact_root=auth_token_tamper_artifact_root,
            )]
            if host_get is not None and auth_store is not None
            and auth_token_tamper is not None and auth_token_tamper_artifact_root is not None
            else []
        ),
        *(
            [browser_e2e_discover_tool(
                browser_login_policy, browser_e2e_guard, store,
                login_credentials, browser_e2e_catalog,
            ), browser_e2e_catalog_tool(store, browser_e2e_catalog),
             browser_e2e_probe_tool(
                 browser_login_policy, browser_e2e_guard, store,
                 login_credentials, browser_e2e_catalog,
             )]
            if browser_login_policy is not None and browser_e2e_guard is not None
            and login_credentials else []
        ),
        *(
            [browser_e2e_session_discover_tool(
                browser_login_policy, browser_e2e_guard, store, browser_e2e_catalog, sessions,
            ), browser_e2e_session_probe_tool(
                browser_login_policy, browser_e2e_guard, store, browser_e2e_catalog, sessions,
            )]
            if sessions is not None and browser_login_policy is not None
            and browser_e2e_guard is not None else []
        ),
        *(
            [browser_e2e_flow_tool(
                browser_login_policy, browser_e2e_guard, store, login_credentials,
                browser_e2e_catalog,
                **({"sessions": sessions} if sessions is not None else {}),
            )]
            if browser_login_policy is not None and browser_e2e_guard is not None
            and login_credentials else []
        ),
        *(
            [
                xss_browser_cookie_login_tool(
                    auth_store, browser_login_policy, store, xss_login_credentials,
                ),
                xss_cookie_session_handoff_tool(auth_store, store, xss_login_credentials),
            ]
            if auth_store is not None and browser_login_policy is not None
            and xss_login_credentials
            else []
        ),
        *(
            [bola_pin_account_list_tool(bola_list_registry)]
            if bola_list_registry is not None
            else []
        ),
        *(
            [e2e_encrypt_login_password_tool(store, credentials, credential_origins)]
            if enable_labbit_e2e_login and credentials
            else []
        ),
        read_file_tool(max_output_chars=limits.public_output_chars),
        *(
            [
                prepare_e2e_body_tool(
                    browser_login_policy,
                    store,
                    auth_store=auth_store,
                    secret_registrar=secret_registrar,
                )
            ]
            if browser_login_policy is not None
            else []
        ),
        *(  # Browser bypass probe; same scope/secret policy as prepare_e2e_body.
            [
                e2e_crypto_field_probe_tool(
                    browser_login_policy, store, secret_registrar=secret_registrar,
                ),
            ]
            if browser_login_policy is not None
            else []
        ),
        # Spec-direct ciphertext adapter: no browser, no network; store only fingerprints
        # the plaintext for redaction.
        e2e_encrypt_field_adapter_tool(store, secret_registrar=secret_registrar),
        discover_endpoints_tool(store),
        cve_applicability_tool(store),
        file_download_discover_urls_tool(store),
        file_download_find_candidates_tool(store, download_coverage),
        file_download_plan_tool(
            file_download_case, download_plans, store, file_download_profile, download_coverage
        ),
        file_download_verify_tool(store, file_download_case, download_plans, download_coverage),
        # ENH-05 one-call facade of plan + planned GETs + verify for an observed download. Only
        # with the host GET binding (its GETs are the worker's own http_request GETs) and no
        # operator-controlled case (whose plan needs operator headers a host GET cannot add).
        *(
            [file_download_verify_flow_tool(
                store, host_get, plans=download_plans, profile=file_download_profile,
                coverage=download_coverage,
            )]
            if host_get is not None and file_download_case is None else []
        ),
        api_inventory_tool(store),
        run_api_inventory_tool(store),
        api_verify_public_access_tool(store),
        api_verify_field_rule_tool(store),
        api_verify_rate_limit_tool(store),
        api_verify_response_fields_tool(store),
        api_verify_lifecycle_tool(store),
        bola_find_candidates_tool(store),
        bola_scan_plan_tool(),
        *([bola_plan_tool(auth_store)] if auth_store is not None else []),
        *([bola_replay_plan_tool(store, auth_store)] if auth_store is not None else []),
        *([bola_register_inventory_tool(store, auth_store)] if auth_store is not None else []),
        *(
            [
                bola_observed_post_case_tool(
                    observed_post_registry,
                    store,
                    auth_store,
                    limits,
                    observed_post_guard,
                    bola_post_gate,
                    transport=transport,
                    proxy=proxy,
                )
            ]
            if auth_store is not None
            and observed_post_registry is not None
            and observed_post_guard is not None
            and bola_post_gate is not None
            else []
        ),
        *(
            bola_case_tools(
                store,
                auth_store,
                observed_post_registry=observed_post_registry,
                observed_post_gate=bola_post_gate,
                read_gate=bola_read_gate,
                operator_read_proof_reviewer=operator_read_proof_reviewer,
                operator_post_audit_reviewer=operator_post_audit_reviewer,
                read_attestation=bola_read_attestation,
            )
            if auth_store is not None
            else []
        ),
        xss_reflection_context_tool(store),
        xss_discover_inputs_tool(store),
        xss_js_discover_inputs_tool(store),
        xss_surface_map_tool(store),
        # Registered only with a configured collector: unconfigured, every call could only
        # return XSS_FIRE_NOT_CONFIGURED, and the planner would plan delayed_fire for nothing.
        *(
            xss_managed_fire_tools(
                store, xss_fire_store, public_base_url=xss_fire_public_base_url
            )
            if xss_fire_store is not None and xss_fire_public_base_url
            else ()
        ),
        xss_probe_plan_tool(
            store,
            linked_repeat_safe_target_check=xss_repeat_safe_target_check,
            stored_write_target_check=xss_stored_write_target_check,
            repeat_safe_targets=(
                xss_browser_policy.repeat_safe_get_targets if xss_browser_policy else ()
            ),
            stored_write_targets=(
                tuple(
                    approval.url
                    for approval in xss_browser_policy.approvals
                    if approval.tool == "xss_stored_get_write" and approval.method == "GET"
                )
                if xss_browser_policy
                else ()
            ),
        ),
        xss_probe_feedback_tool(store),
        xss_verify_stored_tool(store, observations),
        xss_verify_stored_generic_tool(store, observations),
        xss_verify_reflected_tool(store, observations),
        xss_verify_dom_tool(store, observations),
        *(
            [
                xss_api_spa_plan_tool(
                    store, repeat_safe_target_check=xss_repeat_safe_target_check,
                ),
                xss_browser_observe_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_browser_probe_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_browser_probe_post_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_spa_inspect_tool(
                    store, observations, xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_admin_page_inspect_tool(
                    store, xss_browser_observer, policy=xss_browser_policy,
                ),
                *(
                    [xss_admin_surface_inspect_tool(
                        store, auth_store, xss_browser_observer,
                        policy=xss_browser_policy,
                    )]
                    if auth_store is not None
                    else []
                ),
                xss_api_spa_verify_tool(
                    store, observations, xss_browser_observer,
                    policy=xss_browser_policy,
                    repeat_safe_target_check=xss_repeat_safe_target_check,
                ),
                *xss_capability_tools(
                    store,
                    observations,
                    repeat_safe_targets=xss_browser_policy.repeat_safe_get_targets,
                ),
                xss_browser_observe_stored_generic_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                # The one-call stored verifier: only when the composition root supplies the
                # own-name approval check, the spend and a private artifact root.
                *(
                    [
                        xss_verify_stored_flow_tool(
                            store, observations, xss_browser_observer,
                            policy=xss_browser_policy,
                            limits=limits,
                            artifact_root=xss_stored_flow_artifact_root,
                            authorize=xss_stored_flow_authorize,
                            available=xss_stored_flow_available,
                            http_policy=xss_admin_http_policy,
                            auth_store=auth_store,
                            admin_observer=xss_admin_browser_observer,
                            repeat_safe_target_check=xss_repeat_safe_target_check,
                            transport=transport, proxy=proxy,
                            network_budget=xss_network_budget,
                            extra_secrets=xss_stored_flow_secrets,
                        )
                    ]
                    if xss_stored_flow_authorize is not None
                    and xss_stored_flow_available is not None
                    and xss_stored_flow_artifact_root is not None
                    else []
                ),
                *(
                    [
                        xss_admin_stored_probe_plan_tool(),
                        xss_send_png_attachment_tool(
                            store, limits, auth_store=auth_store,
                            transport=transport, proxy=proxy,
                            network_budget=xss_network_budget,
                        ),
                        xss_browser_observe_admin_stored_tool(
                            store, observations, auth_store, xss_admin_http_policy,
                            xss_browser_policy,
                            xss_admin_browser_observer,
                        ),
                        xss_verify_admin_stored_tool(
                            store, observations, auth_store, xss_admin_http_policy,
                        ),
                    ]
                    if auth_store is not None and xss_admin_browser_observer is not None
                    and xss_admin_http_policy is not None
                    and xss_login_credentials else []
                ),
            ]
            if xss_live_browser
            else []
        ),
        record_discovery_tool(discovery_ledger),
        report_finding_tool(
            store,
            require_sqli_verifier=gates.sqli,
            require_bola_verifier=gates.bola,
            require_xss_verifier=gates.xss,
            require_file_download_verifier=gates.file_download,
        ),
        report_review_tool(store),
        *(sqli_binding.specs if sqli_binding is not None else sqli_tools(store)),
        *blind_sqli_tools(store),
        sqli_review_captures_tool(store),
    ]


def _login_publisher(
    auth_store: AuthContextStore, store: TransactionStore, host_get: HostGetSender | None,
) -> Callable[[ToolContext, str, str], EnsureOutcome] | None:
    """browser_login's own publication (Iter42 A2): `ensure` for the account just logged in,
    with the identity GET stored under `<call>.identity`. None when host GETs are not wired."""
    if host_get is None:
        return None

    def publish(context: ToolContext, origin: str, account_id: str) -> EnsureOutcome:
        return ensure_account_context_outcome(
            auth_store, store, host_get, context, origin, account_id,
            identity_call_id=f"{context.call_id}.identity",
        )

    return publish
