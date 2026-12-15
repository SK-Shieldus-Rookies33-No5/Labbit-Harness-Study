"""Loopback HTTP transport and route dispatch for UI jobs."""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from base_harness.ui_attachments import MAX_START_BYTES, Attachments
from base_harness.ui_config_files import UiJobApiError
from base_harness.ui_pdf import MAX_ANALYSIS_REQUEST_BYTES, PdfAnalysisError

if TYPE_CHECKING:
    from base_harness.ui_jobs import UiJobService


_MAX_BODY_BYTES = 65_536
_MAX_JOB_BODY_BYTES = 512 * 1024
_BODY_TIMEOUT_S = 10.0
_PROVIDER_DETAIL_RE = re.compile(r"^/providers/([^/]+)$")
_PROVIDER_KEY_RE = re.compile(r"^/providers/([^/]+)/key$")
_XSS_CREDENTIALS_RE = re.compile(r"^/jobs/([^/]+)/xss-credentials$")
_XSS_CREDENTIAL_RE = re.compile(r"^/jobs/([^/]+)/xss-credentials/([^/]+)$")
_JOB_DETAIL_RE = re.compile(r"^/jobs/([^/]+)$")
_WORKER_PROFILE_DETAIL_RE = re.compile(r"^/worker-profiles/([A-Za-z0-9_-]{1,64})$")
_JOB_START_RE = re.compile(r"^/jobs/([^/]+)/start$")
_START_LOOKUP_RE = re.compile(r"^/starts/([^/]+)$")
_RUN_DETAIL_RE = re.compile(r"^/runs/([^/]+)$")
_ASSET_OBSERVATIONS_RE = re.compile(
    r"^/runs/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/asset-observations$"
)
_RUN_CANCEL_RE = re.compile(r"^/runs/([^/]+)/cancel$")
_RUN_PAUSE_RE = re.compile(r"^/runs/([^/]+)/(pause|resume)$")
# ENH-06: crash recovery (`/resume` keeps its pause meaning).
_RUN_RECOVERY_RE = re.compile(r"^/runs/([^/]+)/recovery$")
_RUN_RECOVER_RE = re.compile(r"^/runs/([^/]+)/recover$")
_ANALYZE_RE = re.compile(r"^/runs/([^/]+)/documents/(d(?:0[1-9]|1[0-9]|20))/analyze$")
_RUN_STATE_RE = re.compile(r"^/runs/([^/]+)/state$")
_RUN_EVENTS_RE = re.compile(r"^/runs/([^/]+)/events$")
_RUN_PERMS_RE = re.compile(r"^/runs/([^/]+)/permissions$")
_RUN_REVISIONS_RE = re.compile(r"^/runs/([^/]+)/report/revisions$")
_RUN_NODE_TRACE_RE = re.compile(r"^/runs/([^/]+)/node-trace$")
_RUN_JUDGE_SUMMARY_RE = re.compile(r"^/runs/([^/]+)/judge-summary$")
_RUN_PUBLISHED_RE = re.compile(
    r"^/runs/([^/]+)/report/revisions/(0|[1-9][0-9]{0,3})/published/(json|markdown|html|docx)$"
)
_XSS_RUN_ID = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_XSS_FIRE_ID = r"[a-f0-9]{32}"
_XSS_PROBES_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/probes$")
_XSS_FIRES_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/fires$")
_XSS_FIRE_RE = re.compile(rf"^/runs/({_XSS_RUN_ID})/xss/fires/({_XSS_FIRE_ID})$")
_XSS_ARTIFACT_RE = re.compile(
    rf"^/runs/({_XSS_RUN_ID})/xss/fires/({_XSS_FIRE_ID})/artifact/(dom|cookies|screenshot)$"
)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


class _UiJobHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        service: UiJobService,
        token_principals: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(server_address, handler_class)
        self.closing = threading.Event()
        self.service = service
        self.token_principals = dict(token_principals) if token_principals is not None else None

    def shutdown(self) -> None:
        self.closing.set()
        super().shutdown()


# A write that failed because the client closed its end (a proxy that aborts a response, a
# closed browser tab). Nothing more can reach that socket, an error reply least of all.
_CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class _UiJobHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if self.command != "GET" and _ASSET_OBSERVATIONS_RE.fullmatch(self.path.partition("?")[0]):
            self.close_connection = True
            if self._check_host() and self._authenticate() is not None:
                self._send_error_json(405, "method_not_allowed", "GET required")
            return False
        return True

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self._finish_response(body if self.command != "HEAD" else None)

    def _finish_response(self, body: bytes | None) -> None:
        """End the headers and write the body; every response of this handler ends here.

        Only these writes are treated as a client disconnect: the same exception raised while
        a response is being produced still reaches the caller's `except Exception` as a 500.
        Swallowing it here keeps that handler from writing an error JSON to the dead socket,
        which raised a second, unhandled BrokenPipeError."""
        try:
            self.end_headers()
            if body is not None:
                self.wfile.write(body)
        except _CLIENT_GONE:
            self.close_connection = True

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None,
    ) -> None:
        # BaseHTTPRequestHandler otherwise uses an HTML response for unknown methods.
        path = getattr(self, "path", "").partition("?")[0]
        if code == HTTPStatus.NOT_IMPLEMENTED and _ANALYZE_RE.fullmatch(path):
            if self._check_host() and self._authenticate() is not None:
                self._send_error_json(405, "method_not_allowed", "analysis requires POST")
            return
        try:
            super().send_error(code, message, explain)
        except _CLIENT_GONE:
            self.close_connection = True

    def _send_attachment(
        self, content: bytes, content_type: str, filename: str, *, sandbox: bool = False
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if sandbox:
            self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("Connection", "close")
        self._finish_response(content)

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _check_host(self) -> bool:
        port = self.server.server_port
        expected = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
        if self.headers.get_all("Host") != [expected]:
            self._send_error_json(HTTPStatus.FORBIDDEN, "invalid_host", "loopback Host required")
            return False
        return True

    def _authenticate(self) -> str | None:
        principals = self.server.token_principals
        if principals is None:
            return "local"
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "unauthorized", "bearer token required")
            return None
        token = auth.removeprefix("Bearer ").strip()
        owner = principals.get(token)
        if not owner:
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "unauthorized", "invalid bearer token")
            return None
        return owner

    def _read_json_body(
        self, *, max_bytes: int = _MAX_BODY_BYTES, unique_keys: bool = False
    ) -> dict[str, Any]:
        self.close_connection = True
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get_all("Transfer-Encoding") or len(lengths) != 1
            or not lengths[0].isascii() or not lengths[0].isdecimal()
        ):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "one Content-Length required"
            )
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(max_bytes)) or int(digits) > max_bytes:
            raise UiJobApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload_too_large", "body too large"
            )
        length = int(digits)
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise UiJobApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "application/json required",
            )
        raw = bytearray()
        previous_timeout = self.connection.gettimeout()
        deadline = time.monotonic() + _BODY_TIMEOUT_S
        try:
            while len(raw) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.connection.settimeout(remaining)
                # read1 performs at most one socket read per remaining budget calculation.
                chunk = self.rfile.read1(length - len(raw))
                if time.monotonic() > deadline:
                    raise TimeoutError
                if not chunk:
                    raise UiJobApiError(400, "incomplete_body", "incomplete request body")
                raw.extend(chunk)
        except TimeoutError as exc:
            raise UiJobApiError(408, "request_timeout", "request body timed out") from exc
        finally:
            self.connection.settimeout(previous_timeout)
        if self.server.closing.is_set():
            raise UiJobApiError(503, "service_closing", "service is shutting down")
        try:
            obj = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_unique_json_object if unique_keys else None
            )
        except (ValueError, RecursionError) as exc:
            if isinstance(exc, RecursionError) and not unique_keys:
                raise
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_json", "malformed JSON body"
            ) from exc
        if not isinstance(obj, dict):
            raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_json", "JSON object required")
        return obj

    def _require_empty_xss_get(self, path: str) -> None:
        if (
            self.requestline.split()[1] != path
            or self.headers.get_all("Transfer-Encoding")
            or self.headers.get_all("Content-Length", []) not in ([], ["0"])
        ):
            self.close_connection = True
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_request", "query and body are not allowed"
            )


    def _dispatch(
        self, method: str, route: Callable[[str, str, str, UiJobService], None]
    ) -> None:
        if not self._check_host():
            return
        owner = self._authenticate()
        if owner is None:
            return
        path, _, query = self.path.partition("?")
        svc = self.server.service
        try:
            if self.server.closing.is_set():
                raise UiJobApiError(503, "service_closing", "service is shutting down")
            route(owner, path, query, svc)
        except UiJobApiError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except Exception as exc:
            if method == "GET" and isinstance(exc, ValueError):
                self._send_error_json(HTTPStatus.BAD_REQUEST, "invalid_query_param", str(exc))
            elif method == "POST" and isinstance(exc, PdfAnalysisError):
                self._send_json(exc.status, exc.payload())
            else:
                self._send_error_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "internal server error"
                )

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET", self._get)

    def _get(self, owner: str, path: str, query: str, svc: UiJobService) -> None:
        if path == "/providers":
            return self._send_json(HTTPStatus.OK, svc.list_providers())
        if m := _PROVIDER_DETAIL_RE.fullmatch(path):
            return self._send_json(HTTPStatus.OK, svc.get_provider(m.group(1)))
        if path == "/jobs":
            return self._send_json(HTTPStatus.OK, svc.list_jobs())
        if m := _XSS_CREDENTIALS_RE.fullmatch(path):
            self._require_empty_xss_get(path)
            return self._send_json(
                HTTPStatus.OK, svc.list_xss_credentials(owner, m.group(1))
            )
        if path == "/skills":
            return self._send_json(HTTPStatus.OK, svc.list_skills())
        if path == "/checklist-pdfs":
            if query:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            return self._send_json(HTTPStatus.OK, svc.list_checklist_pdfs())
        if path == "/worker-profiles":
            if query:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            return self._send_json(HTTPStatus.OK, svc.list_worker_profiles())
        if m := _JOB_DETAIL_RE.fullmatch(path):
            return self._send_json(HTTPStatus.OK, svc.get_job(m.group(1)))
        if m := _START_LOOKUP_RE.fullmatch(path):
            status, body = svc.lookup_start(owner, m.group(1))
            return self._send_json(status, body)
        if path == "/runs":
            return self._send_json(HTTPStatus.OK, svc.list_runs(owner))
        if m := _RUN_RECOVERY_RE.fullmatch(path):
            if "?" in self.path:
                raise UiJobApiError(400, "invalid_query_param", "unexpected query")
            return self._send_json(HTTPStatus.OK, svc.recovery_status(owner, m.group(1)))
        if m := _ASSET_OBSERVATIONS_RE.fullmatch(path):
            if (
                self.requestline.split()[1] != path
                or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
            ):
                self.close_connection = True
                raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
            return self._send_json(HTTPStatus.OK, svc.asset_observations(owner, m.group(1)))
        if m := _XSS_PROBES_RE.fullmatch(path):
            self._require_empty_xss_get(path)
            return self._send_json(HTTPStatus.OK, svc.list_xss_probes(owner, m.group(1)))
        if m := _XSS_FIRES_RE.fullmatch(path):
            self._require_empty_xss_get(path)
            return self._send_json(HTTPStatus.OK, svc.list_xss_fires(owner, m.group(1)))
        if m := _XSS_FIRE_RE.fullmatch(path):
            self._require_empty_xss_get(path)
            return self._send_json(
                HTTPStatus.OK, svc.get_xss_fire(owner, m.group(1), m.group(2))
            )
        if m := _XSS_ARTIFACT_RE.fullmatch(path):
            self._require_empty_xss_get(path)
            content, ctype, filename = svc.get_xss_fire_artifact(
                owner, m.group(1), m.group(2), m.group(3)
            )
            return self._send_attachment(content, ctype, filename, sandbox=True)
        if m := _RUN_DETAIL_RE.fullmatch(path):
            return self._send_json(HTTPStatus.OK, svc.get_run_detail(owner, m.group(1)))
        if m := _RUN_STATE_RE.fullmatch(path):
            if query:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            return self._send_json(HTTPStatus.OK, svc.get_state(owner, m.group(1)))
        if m := _RUN_EVENTS_RE.fullmatch(path):
            qs = parse_qs(query, keep_blank_values=True)
            if set(qs) - {"after_seq", "limit"}:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            after_seq = int(qs["after_seq"][0]) if "after_seq" in qs else 0
            limit = int(qs["limit"][0]) if "limit" in qs else 100
            return self._send_json(
                HTTPStatus.OK,
                svc.get_events(owner, m.group(1), after_seq=after_seq, limit=limit),
            )
        if m := _RUN_PERMS_RE.fullmatch(path):
            return self._send_json(HTTPStatus.OK, svc.get_permissions(owner, m.group(1)))
        if m := _RUN_NODE_TRACE_RE.fullmatch(path):
            qs = parse_qs(query, keep_blank_values=True)
            if set(qs) - {"intent_id", "worker_run_id", "scope"} or any(
                len(values) != 1 for values in qs.values()
            ):
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            return self._send_json(
                HTTPStatus.OK,
                svc.get_node_trace(
                    owner,
                    m.group(1),
                    intent_id=qs["intent_id"][0] if "intent_id" in qs else None,
                    worker_run_id=qs["worker_run_id"][0] if "worker_run_id" in qs else None,
                    scope=qs["scope"][0] if "scope" in qs else "worker",
                ),
            )
        if m := _RUN_JUDGE_SUMMARY_RE.fullmatch(path):
            if query:
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_query_param", "unexpected query"
                )
            return self._send_json(HTTPStatus.OK, svc.get_judge_summary(owner, m.group(1)))
        if m := _RUN_REVISIONS_RE.fullmatch(path):
            return self._send_json(HTTPStatus.OK, svc.list_report_revisions(owner, m.group(1)))
        if m := _RUN_PUBLISHED_RE.fullmatch(path):
            content, ctype, filename = svc.get_published_report(
                owner, m.group(1), int(m.group(2)), m.group(3)
            )
            return self._send_attachment(content, ctype, filename)
        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST", self._post)

    def _post(self, owner: str, path: str, _query: str, svc: UiJobService) -> None:
        if path == "/worker-profiles":
            if "?" in self.path:
                raise UiJobApiError(400, "invalid_query_param", "unexpected query")
            body = self._read_json_body(unique_keys=True)
            profile_id = body.get("id")
            if not isinstance(profile_id, str):
                raise UiJobApiError(400, "invalid_profile", "Profile id is required.")
            return self._send_json(
                HTTPStatus.CREATED, svc.save_worker_profile(profile_id, body, create=True)
            )
        if path == "/provider-models":
            body = self._read_json_body(max_bytes=4096, unique_keys=True)
            return self._send_json(HTTPStatus.OK, svc.probe_provider_models(body))
        if path == "/provider-models/approve":
            body = self._read_json_body(max_bytes=4096, unique_keys=True)
            return self._send_json(HTTPStatus.OK, svc.approve_provider_probe(body))
        if path == "/providers":
            body = self._read_json_body()
            created = svc.create_provider(body)
            return self._send_json(HTTPStatus.CREATED, created)
        if path == "/jobs":
            body = self._read_json_body(max_bytes=_MAX_JOB_BODY_BYTES)
            created = svc.create_job(body)
            return self._send_json(HTTPStatus.CREATED, created)
        if m := _RUN_CANCEL_RE.fullmatch(path):
            if "?" in self.path or self._read_json_body(unique_keys=True):
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required"
                )
            return self._send_json(HTTPStatus.OK, svc.cancel_run(owner, m.group(1)))
        if m := _RUN_RECOVER_RE.fullmatch(path):
            if "?" in self.path or self._read_json_body(unique_keys=True):
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required"
                )
            return self._send_json(HTTPStatus.ACCEPTED, svc.recover_run(owner, m.group(1)))
        if m := _RUN_PAUSE_RE.fullmatch(path):
            if "?" in self.path or self._read_json_body(unique_keys=True):
                raise UiJobApiError(
                    HTTPStatus.BAD_REQUEST, "invalid_request", "empty JSON body required"
                )
            run, action = m.groups()
            toggle = svc.resume_run if action == "resume" else svc.pause_run
            return self._send_json(HTTPStatus.OK, toggle(owner, run))
        analysis = _ANALYZE_RE.fullmatch(path)
        if analysis is not None:
            if "?" in self.path:
                raise UiJobApiError(
                    400, "invalid_query_param", "query parameter is not allowed"
                )
            body = self._read_json_body(max_bytes=MAX_ANALYSIS_REQUEST_BYTES, unique_keys=True)
            result = svc.analyze_document(owner, *analysis.groups(), body)
            return self._send_json(HTTPStatus.OK, result)
        m = _JOB_START_RE.fullmatch(path)
        if m is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
            return
        body = self._read_json_body(max_bytes=MAX_START_BYTES, unique_keys=True)
        if (
            set(body) - {
                "start_request_id", "attachments", "api_key",
                "judge_on_cancel", "xss_browser_enabled",
            }
            or not isinstance(body.get("start_request_id"), str)
            or ("api_key" in body and not isinstance(body["api_key"], str))
            or ("judge_on_cancel" in body and type(body["judge_on_cancel"]) is not bool)
            or ("xss_browser_enabled" in body and type(body["xss_browser_enabled"]) is not bool)
        ):
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_request",
                "string start_request_id is required; attachments, api_key, "
                "judge_on_cancel and xss_browser_enabled are optional",
            )
        try:
            attachments = (
                Attachments.parse(body["attachments"]) if "attachments" in body else None
            )
        except ValueError as exc:
            raise UiJobApiError(
                HTTPStatus.BAD_REQUEST, "invalid_attachments", "invalid attachments"
            ) from exc
        status, payload = svc.start_job(
            owner, m.group(1), body["start_request_id"], attachments,
            api_key=body.get("api_key"),
            judge_on_cancel=body.get("judge_on_cancel"),
            xss_browser_enabled=body.get("xss_browser_enabled"),
        )
        self._send_json(status, payload)

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT", self._put)

    def _put(self, owner: str, path: str, _query: str, svc: UiJobService) -> None:
        if m := _WORKER_PROFILE_DETAIL_RE.fullmatch(path):
            if "?" in self.path:
                raise UiJobApiError(400, "invalid_query_param", "unexpected query")
            body = self._read_json_body(unique_keys=True)
            return self._send_json(
                HTTPStatus.OK, svc.save_worker_profile(m.group(1), body, create=False)
            )
        if m := _PROVIDER_KEY_RE.fullmatch(path):
            if "?" in self.path:
                raise UiJobApiError(400, "invalid_query_param", "unexpected query")
            body = self._read_json_body(max_bytes=8192, unique_keys=True)
            return self._send_json(HTTPStatus.OK, svc.set_provider_key(m.group(1), body))
        if m := _XSS_CREDENTIAL_RE.fullmatch(path):
            if "?" in self.path:
                raise UiJobApiError(400, "invalid_query_param", "unexpected query")
            body = self._read_json_body(max_bytes=8192, unique_keys=True)
            return self._send_json(
                HTTPStatus.OK,
                svc.set_xss_credential(owner, m.group(1), m.group(2), body),
            )
        if m := _PROVIDER_DETAIL_RE.fullmatch(path):
            body = self._read_json_body()
            return self._send_json(HTTPStatus.OK, svc.update_provider(m.group(1), body))
        if m := _JOB_DETAIL_RE.fullmatch(path):
            body = self._read_json_body(max_bytes=_MAX_JOB_BODY_BYTES)
            return self._send_json(HTTPStatus.OK, svc.update_job(m.group(1), body))
        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE", self._delete)

    def _delete(self, owner: str, path: str, query: str, svc: UiJobService) -> None:
        if m := _WORKER_PROFILE_DETAIL_RE.fullmatch(path):
            if (
                "?" in self.path
                or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
            ):
                raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
            return self._send_json(HTTPStatus.OK, svc.delete_worker_profile(m.group(1)))
        if m := _PROVIDER_KEY_RE.fullmatch(path):
            if (
                "?" in self.path
                or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
            ):
                raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
            return self._send_json(HTTPStatus.OK, svc.clear_provider_key(m.group(1)))
        if m := _XSS_CREDENTIAL_RE.fullmatch(path):
            if (
                "?" in self.path
                or self.headers.get_all("Transfer-Encoding")
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
            ):
                raise UiJobApiError(400, "invalid_request", "query and body are not allowed")
            return self._send_json(
                HTTPStatus.OK,
                svc.clear_xss_credential(owner, m.group(1), m.group(2)),
            )
        if m := _PROVIDER_DETAIL_RE.fullmatch(path):
            expected = None
            if query:
                params = parse_qs(query, keep_blank_values=True)
                if set(params) != {"expected_revision"} or len(params["expected_revision"]) != 1:
                    raise UiJobApiError(400, "invalid_query_param", "invalid revision query")
                expected = params["expected_revision"][0]
            return self._send_json(
                HTTPStatus.OK, svc.delete_provider(m.group(1), expected_revision=expected)
            )
        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "endpoint not found")
