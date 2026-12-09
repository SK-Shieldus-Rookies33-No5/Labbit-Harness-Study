"""One approved login and one app-generated POST in the same isolated browser."""

from __future__ import annotations

import hashlib
import json
import re
import time
from base64 import b64decode
from binascii import Error as Base64Error
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from urllib.parse import urldefrag, urlsplit

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.protocols import PolicyGuard
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

if TYPE_CHECKING:
    from base_harness.tools.browser_session import BrowserSessions, SessionGate

from .browser_e2e_discover import (
    AUTH_CONTEXT_ID_DESCRIPTION,
    COMPANION_STATUS_URL_DESCRIPTION,
    BrowserE2ECatalog,
    credential_owner,
)
from .browser_permissions import (
    contains_secret_form,
    forward_without_redirect,
    grant_scoped_loopback_access,
    guard_check,
    read_request_spec,
    route_companion_status,
    sanitize_url_metadata,
    valid_companion_status_url,
)
from .credential_refs import (
    CredentialResolutionError,
    is_password_input_handle,
    resolve_login_credentials,
    snapshot_login_credentials,
)
from .e2e_body import (
    E2EPreparationError,
    _browser,
    _field_value,
    _origin,
    fill_browser_control,
)
from .e2e_verdict import (
    E2EVerdictResult,
    FieldInput,
    FieldVerdict,
    collect_page_ignored_values,
    evaluate_e2e_verdict,
    read_locator_dom_attrs,
    read_request_body_bytes,
)

_REQUEST_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}\Z")
_MAX_ENVELOPE_MEMBER = 8192
_MAX_FLOW_REQUESTS = 80
# Failure stages that mean the flow ran out of time (Playwright's `TimeoutError` reaches
# `sent_outcome` as its class name; the flow's own budget raises the "deadline" stage).
_TIMEOUT_STAGES = frozenset({"TimeoutError", "deadline"})


def _decoded_binary(value: Any) -> bytes | None:
    """Strict standard or URL-safe base64 member of a sealed envelope."""
    if not isinstance(value, str) or not value or len(value) > _MAX_ENVELOPE_MEMBER:
        return None
    for alphabet in (None, b"-_"):
        try:
            padded = value + "=" * (-len(value) % 4)
            return b64decode(padded, altchars=alphabet, validate=True)
        except (Base64Error, ValueError):
            continue
    return None


def _sealed_envelope(envelope: dict[str, Any], secret: str) -> bool:
    """Generic sealed-object shape: no key names are assumed.

    Every member is a bounded string; at least two members are binary (an IV/nonce and a
    ciphertext), one of them at least 16 bytes, together at least 28 bytes; no member, raw
    or base64-decoded, carries the typed secret.
    """
    if len(envelope) < 2 or len(envelope) > 12:
        return False
    if any(not isinstance(key, str) or not isinstance(value, str) or not value
           or len(value) > _MAX_ENVELOPE_MEMBER for key, value in envelope.items()):
        return False
    binaries = [item for item in map(_decoded_binary, envelope.values()) if item is not None]
    secret_bytes = secret.encode()
    if any(secret_bytes in item for item in binaries):
        return False
    sizes = sorted((len(item) for item in binaries), reverse=True)
    return len(sizes) >= 2 and sizes[0] >= 16 and sizes[1] >= 8 and sum(sizes) >= 28


def _verified_envelope_verdict(
    verdict: E2EVerdictResult, body: bytes, fields: list[FieldInput],
    aliases: Mapping[str, str], *, decode_ok: bool = True, content_encoding: str = "",
) -> E2EVerdictResult:
    """Recognize a sealed E2E envelope for short secrets such as PINs.

    It can only turn a sensitive `unknown` into `transformed`; a `plain` or
    `not_sent` sensitive field, or any trace of a secret (literal or encoded) anywhere in
    the body, keeps the body withheld.
    """
    if not verdict.body_withheld:
        return verdict
    media_type = (verdict.parsed_content_type or "").lower()
    if (
        not decode_ok or body is None
        or (content_encoding or "").strip().lower() not in {"", "identity"}
        or not (media_type == "application/json" or media_type.endswith("+json"))
    ):
        # evaluate_e2e_verdict rejected the body encoding (or could not read it as JSON):
        # nothing here may clear its withheld verdict.
        return verdict
    if any(
        field.sensitive and item.verdict in {"plain", "not_sent"}
        for field, item in zip(fields, verdict.fields, strict=True)
    ):
        return verdict
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError, RecursionError):
        return verdict

    def envelopes(value: Any, name: str) -> list[dict[str, Any]]:
        if isinstance(value, dict):
            found = [item for key, item in value.items()
                     if key == name and isinstance(item, dict)]
            return found + [envelope for item in value.values()
                            for envelope in envelopes(item, name)]
        if isinstance(value, list):
            return [envelope for item in value for envelope in envelopes(item, name)]
        return []

    sensitive_values = [field.value for field in fields if field.sensitive and field.value]
    if contains_secret_form(body, sensitive_values):
        return verdict
    updated = []
    for field, item in zip(fields, verdict.fields, strict=True):
        if not field.sensitive or item.verdict != "unknown":
            updated.append(item)
            continue
        name = aliases.get(field.selector, "")
        matches = envelopes(parsed, name) if _REQUEST_FIELD.fullmatch(name) else []
        if len(matches) != 1 or not _sealed_envelope(matches[0], field.value):
            updated.append(item)
            continue
        updated.append(FieldVerdict(field.selector, "transformed"))
    withheld = any(
        field.sensitive and item.verdict != "transformed"
        for field, item in zip(fields, updated, strict=True)
    )
    return E2EVerdictResult(
        verdict.url, tuple(updated), withheld, verdict.parsed_content_type,
    )


def _flow_runner(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog | None,
) -> tuple[Callable[..., ToolOutput], tuple[str, ...]]:
    """One flow body for both modes; `gate=None` runs the login-mode statements unchanged."""
    credential_map, credential_ids = snapshot_login_credentials(credentials)

    def run(
        args: dict[str, Any], context: ToolContext, *, gate: SessionGate | None = None,
    ) -> ToolOutput:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return ToolOutput("Browser E2E flow requires Playwright", is_error=True)

        if gate is not None:
            try:
                origin = gate.binding.origin
                intermediate_urls = args.get("intermediate_post_urls", [])
                urls = [args["url"], *intermediate_urls, *args.get("resource_urls", [])]
                if any(
                    _origin(url) != origin or urlsplit(url).fragment
                    or policy.url_scope_error("url", url) is not None
                    for url in urls
                ):
                    raise E2EPreparationError("scope", "flow URL outside exact origin/scope")
                action_page = args["action_page_url"]
                if (
                    _origin(action_page) != origin
                    or policy.url_scope_error("url", action_page) is not None
                    or not valid_companion_status_url(
                        args.get("companion_status_url", ""), policy,
                    )
                ):
                    raise E2EPreparationError("scope", "action or companion URL outside scope")
                if any(urlsplit(url).query for url in intermediate_urls) or len(
                    set(intermediate_urls)
                ) != len(intermediate_urls) or args["url"] in intermediate_urls:
                    raise E2EPreparationError("scope", "intermediate POST URLs must be unique")
                steps = args.get("action_steps", [])
                expected_posts = [step.get("expect_post_url") for step in steps
                                  if step.get("expect_post_url")]
                if steps and (
                    expected_posts != [*intermediate_urls, args["url"]]
                    or any(step.get("kind") == "keypad" and "value_env" not in step
                           for step in steps)
                ):
                    raise E2EPreparationError("scope", "journey POST sequence does not match")
                if not steps and not args.get("action_submit_selector"):
                    raise E2EPreparationError("input_validation", "action submit missing")
            except (E2EPreparationError, TypeError, ValueError) as exc:
                return ToolOutput(f"Browser E2E flow rejected: {type(exc).__name__}",
                                  is_error=True)
        else:
            try:
                origin = _origin(args["login_page_url"])
                parts = urlsplit(args["login_page_url"])
                if parts.scheme != "https" and parts.hostname not in {
                    "127.0.0.1", "localhost", "::1",
                }:
                    raise E2EPreparationError("scope", "HTTPS or loopback required")
                urls = [args["login_url"], args["url"]]
                intermediate_urls = args.get("intermediate_post_urls", [])
                urls.extend(intermediate_urls)
                urls.extend(args.get("resource_urls", []))
                if any(
                    _origin(url) != origin or urlsplit(url).fragment
                    or policy.url_scope_error("url", url) is not None
                    for url in urls
                ) or policy.url_scope_error("url", args["login_page_url"]) is not None:
                    raise E2EPreparationError("scope", "flow URL outside exact origin/scope")
                action_page = args["action_page_url"]
                if (
                    _origin(action_page) != origin
                    or policy.url_scope_error("url", action_page) is not None
                    or not valid_companion_status_url(
                        args.get("companion_status_url", ""), policy,
                    )
                ):
                    raise E2EPreparationError("scope", "action or companion URL outside scope")
                if args["url"] == args["login_url"]:
                    raise E2EPreparationError("scope", "target must differ from login POST")
                if args["login_url"] in intermediate_urls or any(
                    urlsplit(url).query for url in intermediate_urls
                ) or len(
                    set(intermediate_urls)
                ) != len(intermediate_urls) or args["url"] in intermediate_urls:
                    raise E2EPreparationError("scope", "intermediate POST URLs must be unique")
                steps = args.get("action_steps", [])
                expected_posts = [step.get("expect_post_url") for step in steps
                                  if step.get("expect_post_url")]
                if steps and (
                    expected_posts != [*intermediate_urls, args["url"]]
                    or any(step.get("kind") == "keypad" and "value_env" not in step
                           for step in steps)
                ):
                    raise E2EPreparationError("scope", "journey POST sequence does not match")
                if not steps and not args.get("action_submit_selector"):
                    raise E2EPreparationError("input_validation", "action submit missing")
                resolved = resolve_login_credentials(
                    {"credential_id": args["credential_id"]}, credential_map,
                    login_url=args["login_url"], page_url=args["login_page_url"],
                )
            except (E2EPreparationError, CredentialResolutionError, TypeError, ValueError) as exc:
                return ToolOutput(f"Browser E2E flow rejected: {type(exc).__name__}",
                                  is_error=True)

        run_id = store.cookie_run_id(context.run_id)
        owner: tuple[str, ...] = (
            credential_owner(args["credential_id"]) if gate is None else gate.binding.owner
        )
        candidate_id = args.get("candidate_id", "")
        if candidate_id and (
            catalog is None or not catalog.matches(
                run_id, candidate_id, owner, args["action_page_url"],
                args.get("action_submit_selector", ""), args["url"],
                args.get("action_activations", []),
            )
        ):
            return ToolOutput("Browser E2E candidate does not match discovered action",
                              is_error=True)
        if gate is None:
            store.register_run_secrets(context.run_id, resolved.password)

        allowed_gets = {
            *([urldefrag(args["login_page_url"]).url] if gate is None else []),
            urldefrag(args["action_page_url"]).url,
            *args.get("resource_urls", []),
        }
        observed: dict[str, Any] = {
            "login_posts": 0, "target_posts": 0, "requests": 0, "sent_posts": [],
            "redirects_blocked": 0,
        }
        field_inputs: list[FieldInput] = []
        field_aliases: dict[str, str] = {}
        # Every sensitive value typed in an earlier stage, and the login password, stays
        # checked in every later POST of this flow.
        prior_secrets: list[str] = (
            [resolved.password] if gate is None else list(gate.seal.values())
        )
        spend: Callable[[str, Callable[[], bool]], bool] = (
            gate.authorize if gate is not None else (lambda _url, check: check())
        )
        intermediate_counts: dict[str, int] = {}
        stage_verdicts: list[dict[str, Any]] = []
        ignored: set[str] = set()
        # Finish (and close the browser) before the executor's own timeout fires.
        budget_s = min(context.timeout_s or 90, 90)
        deadline = time.monotonic() + max(1.0, budget_s - 2)

        def remaining_ms() -> int:
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining < 1000:
                raise E2EPreparationError("deadline", "browser flow timed out")
            return min(remaining, 10000)

        def in_scope(url: str) -> bool:
            try:
                return _origin(url) == origin and policy.url_scope_error("url", url) is None
            except (E2EPreparationError, TypeError, ValueError):
                return False

        def listed_get(url: str) -> bool:
            try:
                bare = urlsplit(url)._replace(query="", fragment="").geturl()
            except ValueError:
                return False
            return in_scope(url) and bare in allowed_gets

        def read_allowed(url: str) -> bool:
            allowed = spend(url, lambda: guard_check(
                guard, read_request_spec(), {"method": "GET", "url": url}, context.run_id,
            ).allowed)
            if not allowed and (gate is None or not gate.lost_reason):
                observed["blocked_get_count"] = observed.get("blocked_get_count", 0) + 1
            return allowed

        def redirect_hop_allowed(url: str) -> bool:
            observed["requests"] += 1
            return (
                observed["requests"] <= _MAX_FLOW_REQUESTS
                and listed_get(url) and read_allowed(url)
            )

        def forward(
            route: Any, *, allow_hops: bool, target: bool = False,
            on_dispatch: Callable[[], None] | None = None,
        ) -> bool:
            """Forward once; False when the request was stopped before it was sent.

            `on_dispatch` records the send at the moment this call's own request is handed
            to the network, never earlier: an exception raised before that claims no send.
            """
            hop = redirect_hop_allowed if allow_hops else (lambda _url: False)
            if gate is None:
                probe = _DispatchProbe(route, on_dispatch)
                outcome = forward_without_redirect(probe, hop)
                sent = probe.sent
            else:
                # Only this stage's typed sensitive values may ride in this request's body.
                # `sent` is this call's own dispatch flag: a reentrant route handled while
                # this one waits in `route.fetch` cannot overwrite it.
                outcome, sent = gate.forward_dispatch(
                    route, hop, post_body_ok=True, body_values=[
                        field.value for field in field_inputs if field.sensitive and field.value
                    ], on_dispatch=on_dispatch,
                )
                if target:
                    observed["target_forward_outcome"] = outcome
            if outcome == "redirect_blocked":
                observed["redirects_blocked"] += 1
            return sent

        def leaks_prior_secret(body: bytes) -> bool:
            current = {field.value for field in field_inputs if field.sensitive}
            return contains_secret_form(
                body, [value for value in prior_secrets if value not in current],
            )

        def _companion(route: Any) -> bool:
            def handle(candidate: Any) -> bool:
                return route_companion_status(
                    candidate, args.get("companion_status_url", ""), policy, guard,
                    context.run_id,
                )
            if gate is not None:
                # Session mode: the grant is spent through `gate.authorize`, the request is
                # sent host-side with no cookie jar.
                return gate.companion(
                    route, args.get("companion_status_url", ""), policy, guard, context.run_id,
                )
            return handle(route)

        def route_request(route: Any) -> None:
            request = route.request
            observed["requests"] += 1
            method, url = request.method, request.url
            if observed["requests"] > _MAX_FLOW_REQUESTS:
                route.abort()
                return
            if _companion(route):
                return
            if not in_scope(url):
                route.abort()
            elif method == "GET" and listed_get(url):
                if read_allowed(url):
                    forward(route, allow_hops=True)
                else:
                    route.abort()
            elif gate is None and method == "POST" and url == args["login_url"]:
                observed["login_posts"] += 1
                if observed["login_posts"] != 1 or observed.get("phase") != "login":
                    route.abort()
                    return
                login_spec = ToolSpec(
                    name="browser_login", description="", parameters={},
                    handler=lambda _args, _context: ToolOutput(""),
                    mutating=True, url_params=("url",),
                )
                decision = guard_check(
                    guard, login_spec, {"method": "POST", "url": url}, context.run_id,
                )
                if not decision.allowed:
                    observed["login_denied"] = True
                    route.abort()
                else:
                    forward(route, allow_hops=False)
            elif method == "POST" and url in intermediate_urls:
                intermediate_counts[url] = intermediate_counts.get(url, 0) + 1
                if (
                    intermediate_counts[url] != 1
                    or observed.get("phase") != "action"
                    or observed.get("expected_post_url") != url
                ):
                    route.abort()
                    return
                intermediate_spec = ToolSpec(
                    name="browser_e2e_flow", description="", parameters={},
                    handler=lambda _args, _context: ToolOutput(""),
                    mutating=True, url_params=("url",),
                )
                intermediate_allowed = spend(url, lambda: guard_check(
                    guard, intermediate_spec, {"method": "POST", "url": url}, context.run_id,
                ).allowed)
                body, decode_ok = read_request_body_bytes(request)
                if (
                    not intermediate_allowed or body is None or len(body) > 65536
                    or not decode_ok
                ):
                    observed["intermediate_denied"] = True
                    route.abort()
                    return
                verdict = evaluate_e2e_verdict(
                    url=url, fields=field_inputs, body_bytes=body, decode_ok=decode_ok,
                    content_type=request.headers.get("content-type", ""),
                    content_encoding=request.headers.get("content-encoding", ""),
                    ignored_values=ignored,
                )
                verdict = _verified_envelope_verdict(
                    verdict, body, field_inputs, field_aliases, decode_ok=decode_ok,
                    content_encoding=request.headers.get("content-encoding", ""),
                )
                if verdict.body_withheld or leaks_prior_secret(body):
                    observed["intermediate_denied"] = True
                    route.abort()
                    return
                stage_verdicts.append({
                    "url": url,
                    "field_verdicts": [item.to_dict() for item in verdict.fields],
                })
                if not forward(route, allow_hops=False,
                               on_dispatch=lambda: observed["sent_posts"].append(url)):
                    observed["intermediate_denied"] = True
            elif method == "POST" and url == args["url"]:
                observed["target_posts"] += 1
                if (observed["target_posts"] != 1 or observed.get("phase") != "action"
                        or observed.get("expected_post_url") != url):
                    route.abort()
                    return
                body, decode_ok = read_request_body_bytes(request)
                observed["body"] = body
                observed["decode_ok"] = decode_ok
                observed["content_type"] = request.headers.get("content-type", "")
                observed["content_encoding"] = request.headers.get("content-encoding", "")
                if body is None or len(body) > 65536 or not decode_ok:
                    observed["target_denied"] = True
                    route.abort()
                else:
                    verdict = evaluate_e2e_verdict(
                        url=url, fields=field_inputs, body_bytes=body,
                        decode_ok=decode_ok,
                        content_type=observed["content_type"],
                        content_encoding=observed["content_encoding"],
                        ignored_values=ignored,
                    )
                    verdict = _verified_envelope_verdict(
                        verdict, body, field_inputs, field_aliases, decode_ok=decode_ok,
                        content_encoding=observed["content_encoding"],
                    )
                    observed["verdict"] = verdict
                    if verdict.body_withheld or leaks_prior_secret(body):
                        observed["target_denied"] = True
                        route.abort()
                    else:
                        def dispatched() -> None:
                            # From here on the write may have happened: every outcome
                            # reports it, including an exception raised after this point.
                            observed["target_transmitted"] = True
                            observed["sent_posts"].append(url)

                        if not forward(route, allow_hops=False, target=True,
                                       on_dispatch=dispatched):
                            # Stopped before transmission: nothing was sent.
                            observed["target_denied"] = True
            else:
                route.abort()

        def sent_outcome(stage: str) -> ToolOutput | None:
            """A failure after an approved POST left the browser is never a plain failure."""
            if not observed["sent_posts"]:
                return None
            target_sent = bool(observed.get("target_transmitted"))
            if target_sent and candidate_id and catalog is not None:
                catalog.mark_attempted(
                    run_id, candidate_id, args["url"], secrets=prior_secrets, owner=owner,
                    seal=gate.seal if gate is not None else None,
                )
            target_response = observed.get("target_response")
            failed_stage = stage
            if (
                gate is not None and target_sent and not gate.lost_reason
                and not observed.get("target_response_state")
                and observed.get("target_forward_outcome", "") in {"", "response_lost"}
                and (stage in _TIMEOUT_STAGES
                     or observed.get("target_forward_outcome") == "response_lost")
            ):
                # Dispatched, then its response was lost: not a session failure. A timeout is
                # "timeout"; any other loss (renderer closed, fetch error) is normalised to
                # "target_response", never an exception class name.
                observed["target_response_state"] = "response_lost"
                failed_stage = "timeout" if stage in _TIMEOUT_STAGES else "target_response"
            return ToolOutput(json.dumps({
                "login_observed": gate is None,
                "target_sent": target_sent,
                "outcome": "indeterminate",
                "failed_stage": failed_stage,
                "target_status": getattr(target_response, "status", 0) if target_sent else 0,
                "candidate_id": candidate_id,
                "sent_post_urls": [
                    sanitize_url_metadata(url, prior_secrets) for url in observed["sent_posts"]
                ],
                "intermediate_posts": stage_verdicts,
                "redirects_blocked": observed["redirects_blocked"],
                **({"target_response_state": observed.get("target_response_state", "")}
                   if gate is not None else {}),
                "note": (
                    "An approved POST was transmitted before the flow failed; its effect is "
                    "unknown. Do not repeat it without a fresh approval and a state check."
                ),
                **(_session_fields(gate) if gate is not None else {}),
            }), is_error=True)

        try:
            with sync_playwright() as playwright:
                browser = _browser(playwright)
                try:
                    browser_context = browser.new_context(service_workers="block")
                    grant_scoped_loopback_access(browser_context, policy, origin)
                    browser_context.route(
                        "**/*", route_request if gate is None else gate.guard_route(route_request),
                    )
                    if not hasattr(browser_context, "route_web_socket"):
                        raise E2EPreparationError("browser", "WebSocket routing required")
                    browser_context.route_web_socket("**/*", lambda socket: socket.close())
                    page = browser_context.new_page()
                    def visible_unique(selector: str, stage: str) -> Any:
                        control = page.locator(selector)
                        control.first.wait_for(state="visible", timeout=remaining_ms())
                        if control.count() != 1:
                            raise E2EPreparationError(stage, "selector is not unique")
                        return control

                    if gate is not None:
                        gate.install(browser_context, page)
                    if gate is None:
                        observed["phase"] = "login"
                        page.goto(args["login_page_url"], wait_until="domcontentloaded",
                                  timeout=remaining_ms())
                        for selector in args.get("login_activations", []):
                            control = visible_unique(selector, "login")
                            control.click(timeout=remaining_ms())
                        user = visible_unique(args["user_selector"], "login")
                        password = visible_unique(args["password_selector"], "login")
                        submit = visible_unique(args["login_submit_selector"], "login")
                        if not is_password_input_handle(password):
                            raise E2EPreparationError(
                                "login", "password field is not type=password",
                            )
                        user.fill(resolved.user_id, timeout=remaining_ms())
                        password.fill(resolved.password, timeout=remaining_ms())
                        with page.expect_response(
                            lambda response: response.url == args["login_url"]
                            and response.request.method == "POST", timeout=remaining_ms(),
                        ) as pending_login:
                            submit.click(timeout=remaining_ms())
                        if observed.get("login_denied") or observed["login_posts"] != 1 or not (
                            200 <= pending_login.value.status < 300
                        ):
                            raise E2EPreparationError("login", "approved login did not succeed")
                        if args.get("login_success_selector"):
                            visible_unique(args["login_success_selector"], "login")
                        else:
                            page.wait_for_load_state("networkidle", timeout=remaining_ms())
                    page.goto(args["action_page_url"], wait_until="domcontentloaded",
                              timeout=remaining_ms())
                    if _origin(page.url) != origin or page.url != args["action_page_url"]:
                        raise E2EPreparationError("action", "action page was not reached")
                    for selector in args.get("action_activations", []):
                        visible_unique(selector, "action").click(timeout=remaining_ms())
                    if page.url != args["action_page_url"]:
                        raise E2EPreparationError("action", "activation left action page")
                    ignored = collect_page_ignored_values(page)
                    ignored = set(ignored)
                    observed["phase"] = "action"
                    if steps:
                        def perform_step(step: dict[str, Any]) -> None:
                            kind, selector = step["kind"], step["selector"]
                            control = visible_unique(selector, "action")
                            if kind == "wait_visible":
                                return
                            if kind in {"fill", "select", "keypad"}:
                                value = _field_value(step)
                                sensitive = "value_env" in step or bool(
                                    step.get("sensitive")
                                )
                                if sensitive:
                                    store.register_run_secrets(context.run_id, value)
                                    if gate is not None:
                                        gate.add_sensitive(value)
                                dom_name, dom_id = read_locator_dom_attrs(page, selector)
                                field_inputs.append(FieldInput(
                                    selector=selector, value=value, sensitive=sensitive,
                                    dom_name=step.get("request_field") or dom_name,
                                    dom_id=dom_id,
                                ))
                                if step.get("request_field"):
                                    field_aliases[selector] = step["request_field"]
                                if kind == "keypad":
                                    for digit in value:
                                        button = control.locator("button").filter(
                                            has_text=re.compile(rf"^{re.escape(digit)}$")
                                        )
                                        if button.count() != 1:
                                            raise E2EPreparationError(
                                                "action", "keypad digit is not unique",
                                            )
                                        button.click(timeout=remaining_ms())
                                else:
                                    fill_browser_control(
                                        control, value, timeout_ms=remaining_ms(),
                                    )
                            elif kind == "click":
                                control.click(timeout=remaining_ms())
                            else:
                                raise E2EPreparationError("action", "unsupported step")

                        for step in steps:
                            expected = step.get("expect_post_url", "")
                            observed["expected_post_url"] = expected
                            if expected:
                                with page.expect_response(
                                    lambda response, target=expected:
                                    response.url == target
                                    and response.request.method == "POST",
                                    timeout=remaining_ms(),
                                ) as pending:
                                    perform_step(step)
                                response = pending.value
                                if expected == args["url"]:
                                    observed["target_response"] = response
                                else:
                                    if observed.get("intermediate_denied") or not (
                                        200 <= response.status < 300
                                    ):
                                        raise E2EPreparationError(
                                            "action", "intermediate POST did not succeed",
                                        )
                                    prior_secrets.extend(
                                        field.value for field in field_inputs
                                        if field.sensitive and field.value
                                    )
                                    field_inputs.clear()
                                    field_aliases.clear()
                            else:
                                perform_step(step)
                        response = observed.get("target_response")
                        if response is None:
                            raise E2EPreparationError("action", "target response missing")
                    else:
                        for field in args.get("fields", []):
                            value = _field_value(field)
                            sensitive = "value_env" in field or bool(field.get("sensitive"))
                            if sensitive:
                                store.register_run_secrets(context.run_id, value)
                                if gate is not None:
                                    gate.add_sensitive(value)
                            dom_name, dom_id = read_locator_dom_attrs(page, field["selector"])
                            field_inputs.append(FieldInput(
                                selector=field["selector"], value=value,
                                sensitive=sensitive,
                                dom_name=field.get("request_field") or dom_name,
                                dom_id=dom_id,
                            ))
                            if field.get("request_field"):
                                field_aliases[field["selector"]] = field["request_field"]
                            control = visible_unique(field["selector"], "action")
                            fill_browser_control(
                                control, value, timeout_ms=remaining_ms(),
                            )
                        observed["expected_post_url"] = args["url"]
                        with page.expect_response(
                            lambda response: response.url == args["url"]
                            and response.request.method == "POST", timeout=remaining_ms(),
                        ) as pending_target:
                            submit = visible_unique(
                                args["action_submit_selector"], "action",
                            )
                            submit.click(timeout=remaining_ms())
                        response = pending_target.value
                        observed["target_response"] = response
                    if observed.get("target_denied") or observed["target_posts"] != 1:
                        raise E2EPreparationError("action", "target request was blocked")
                    body = observed["body"]
                    verdict = observed["verdict"]
                    if gate is not None:
                        # The target left with the session credential, but its response was
                        # withheld or the session was lost: never completed evidence.
                        target_outcome = observed.get("target_forward_outcome", "")
                        if gate.lost_reason or target_outcome == "session_lost":
                            observed["target_response_state"] = "session_lost"
                        elif target_outcome == "withheld":
                            observed["target_response_state"] = "withheld"
                        elif target_outcome == "response_lost":
                            # Dispatched; the response was lost after the send.
                            observed["target_response_state"] = "response_lost"
                            raise E2EPreparationError("target_response", "response lost")
                        elif target_outcome not in {"delivered", "redirect_blocked"}:
                            observed["target_response_state"] = "not_delivered"
                        if observed.get("target_response_state"):
                            raise E2EPreparationError("session", "target response not usable")
                    if args.get("success_selector"):
                        try:
                            visible_unique(args["success_selector"], "success")
                        except E2EPreparationError:
                            raise
                        except Exception as exc:
                            raise E2EPreparationError(
                                "success", "success marker not shown",
                            ) from exc
                    try:
                        response_sha256 = hashlib.sha256(response.body()).hexdigest()
                    except Exception:
                        response_sha256 = ""
                    if candidate_id and catalog is not None:
                        catalog.mark_executed(
                            run_id, candidate_id, args["url"], secrets=prior_secrets,
                            owner=owner, seal=gate.seal if gate is not None else None,
                        )
                    return ToolOutput(json.dumps({
                        "login_observed": gate is None,
                        "target_sent": True,
                        "outcome": "completed",
                        "target_status": response.status,
                        "candidate_id": candidate_id,
                        "request_sha256": hashlib.sha256(body).hexdigest(),
                        "field_verdicts": [item.to_dict() for item in verdict.fields],
                        "intermediate_posts": stage_verdicts,
                        "redirects_blocked": observed["redirects_blocked"],
                        "response_sha256": response_sha256,
                        **(_session_fields(gate) if gate is not None else {}),
                    }))
                finally:
                    if gate is not None:
                        # Resolve every route still in flight before teardown; the page is
                        # never closed over a paused request (Chromium would release it).
                        gate.abort_inflight(strict=False)
                    browser.close()
        except E2EPreparationError as exc:
            sent = sent_outcome(exc.stage)
            if sent is not None:
                return sent
            return ToolOutput(f"Browser E2E flow failed at {exc.stage}", is_error=True)
        except Exception as exc:
            sent = sent_outcome(type(exc).__name__)
            if sent is not None:
                return sent
            if observed.get("target_denied"):
                return ToolOutput(
                    "Browser E2E flow blocked target request before send", is_error=True,
                )
            return ToolOutput(
                f"Browser E2E flow failed: {type(exc).__name__}", is_error=True
            )

    return run, credential_ids


class _DispatchProbe:
    """Login-mode route wrapper: records the request's own handoff to `route.fetch`."""

    def __init__(self, route: Any, on_dispatch: Callable[[], None] | None) -> None:
        self._route = route
        self._on_dispatch = on_dispatch
        self.sent = False

    @property
    def request(self) -> Any:
        return self._route.request

    def fetch(self, **options: Any) -> Any:
        if not self.sent:
            if self._on_dispatch is not None:
                self._on_dispatch()
            self.sent = True
        return self._route.fetch(**options)

    def fulfill(self, **options: Any) -> None:
        self._route.fulfill(**options)

    def abort(self, *args: Any, **kwargs: Any) -> None:
        self._route.abort(*args, **kwargs)


def _session_fields(gate: SessionGate) -> dict[str, Any]:
    return {
        "auth_mode": "session", "account_id": gate.binding.account_id,
        "session_ref": gate.binding.session_ref, "session_lost": bool(gate.lost_reason),
        "lost_reason": gate.lost_reason, **gate.counters(),
    }


FLOW_SESSION_REQUIRED = ["method", "url", "action_page_url"]


def _session_flow_spec(
    spec: ToolSpec, run: Callable[..., ToolOutput], sessions: BrowserSessions,
) -> ToolSpec:
    """Lineage session-reuse registration: optional `auth_context_id` on the same tool.

    Mode consistency (no login field with `auth_context_id`, today's full list without it)
    and the worker-profile binding are enforced by `preflight` with fixed messages before
    the guard; the schema carries no `if`/`then`/`not`.
    """
    parameters = deepcopy(spec.parameters)
    parameters["properties"]["auth_context_id"] = {"type": "string"}
    parameters["properties"]["companion_status_url"] = {
        "type": "string", "description": COMPANION_STATUS_URL_DESCRIPTION,
    }
    parameters["required"] = list(FLOW_SESSION_REQUIRED)
    legacy_handler = spec.handler

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput | str:
        if "auth_context_id" not in args:
            return legacy_handler(args, context)
        return sessions.run_sealed(
            spec.name, context, args, lambda gate: run(args, context, gate=gate),
        )

    return replace(
        spec,
        description=spec.description + (
            " Session mode: pass auth_context_id of an account that browser_login and "
            "auth_context_handoff already verified, in place of credential_id and every "
            "login field; no login POST is sent or approved, only this target POST. "
            "auth_context_id: " + AUTH_CONTEXT_ID_DESCRIPTION
        ),
        parameters=parameters,
        handler=handler,
        resolve_arguments=sessions.preflight_for(spec.name),
    )


def browser_e2e_flow_tool(
    policy: PolicyConfig,
    guard: PolicyGuard,
    store: TransactionStore,
    credentials: Mapping[str, CredentialReference],
    catalog: BrowserE2ECatalog | None = None,
    *,
    sessions: BrowserSessions | None = None,
) -> ToolSpec:
    """Use the site's own login/session code without parsing its token storage.

    With `sessions=None` (every legacy and non-reuse run) the spec is today's, including
    `resolve_arguments is None`.
    """
    run, credential_ids = _flow_runner(policy, guard, store, credentials, catalog)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        return run(args, context, gate=None)

    spec = ToolSpec(
        name="browser_e2e_flow",
        description=(
            "Run an approved login and ordered browser action steps through the "
            "site's own JavaScript in the same isolated browser. Each intermediate POST "
            "needs an exact approval and E2E verdict. No sessionStorage, "
            "cookie, or Bearer format is assumed. Supply a credential_id and observed "
            "same-origin URLs/selectors. Only listed GET paths and approved POSTs can send. "
            "Returns status, digests, and field transformation verdicts, never secrets."
        ),
        parameters={
            "type": "object",
            "properties": {
                "method": {"const": "POST"}, "url": {"type": "string"},
                "candidate_id": {"type": "string"},
                "login_url": {"type": "string"},
                "login_page_url": {"type": "string"},
                "action_page_url": {"type": "string"},
                "resource_urls": {"type": "array", "items": {"type": "string"},
                                  "maxItems": 30},
                "intermediate_post_urls": {
                    "type": "array", "items": {"type": "string"}, "maxItems": 5,
                },
                "action_steps": {
                    "type": "array", "maxItems": 20, "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"enum": ["fill", "select", "click", "keypad",
                                              "wait_visible"]},
                            "selector": {"type": "string"},
                            "value": {"type": "string"},
                            "value_env": {"type": "string",
                                          "pattern": "HARNESS_E2E_[A-Z0-9_]{1,52}"},
                            "sensitive": {"type": "boolean"},
                            "request_field": {"type": "string", "maxLength": 80},
                            "expect_post_url": {"type": "string"},
                        },
                        "required": ["kind", "selector"],
                        "additionalProperties": False,
                    },
                },
                "success_selector": {"type": "string"},
                "companion_status_url": {"type": "string"},
                "credential_id": {"type": "string", "enum": list(credential_ids)},
                "login_activations": {"type": "array", "items": {"type": "string"},
                                      "maxItems": 3},
                "user_selector": {"type": "string"},
                "password_selector": {"type": "string"},
                "login_submit_selector": {"type": "string"},
                "login_success_selector": {"type": "string"},
                "fields": {"type": "array", "items": {
                    "type": "object", "properties": {
                        "selector": {"type": "string"},
                        "request_field": {"type": "string", "maxLength": 80},
                        "value": {"type": "string"},
                        "value_env": {"type": "string", "pattern": "HARNESS_E2E_[A-Z0-9_]{1,52}"},
                        "sensitive": {"type": "boolean"},
                    }, "required": ["selector"],
                    "oneOf": [{"required": ["value"]}, {"required": ["value_env"]}],
                    "additionalProperties": False,
                }, "minItems": 0, "maxItems": 20},
                "action_submit_selector": {"type": "string"},
                "action_activations": {"type": "array", "items": {"type": "string"},
                                       "maxItems": 3},
            },
            "required": [
                "method", "url", "login_url", "login_page_url", "action_page_url",
                "credential_id", "user_selector", "password_selector",
                "login_submit_selector",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url", "login_url", "login_page_url", "action_page_url",
                    "companion_status_url"),
        timeout_s=90,
    )
    if sessions is None:
        return spec
    return _session_flow_spec(spec, run, sessions)
