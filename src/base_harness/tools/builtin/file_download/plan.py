"""Plan observed downloads or an explicitly operator-configured controlled file."""

import json
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.prompts import load_prompt
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

from .case import TraversalCase
from .coverage import VerifiedDownloadSurfaces, surface_keys
from .observed import ObservedDownloadCase, TraversalProfile, is_download_response
from .surface import inspect_download_url

DownloadCase = TraversalCase | ObservedDownloadCase

# The constant ValueError messages of the observed-download path that may be shown to the
# model. Any other text (urlsplit errors can quote the netloc) is replaced by the generic
# message alone. Sources: observed.py from_record, surface.validate_download_url,
# case.py nested-encoding check, and the path segment check below.
_PUBLIC_SELECTOR_ERRORS = frozenset(
    {
        "A successful observed GET download is required",
        "Select a file input from the observed download URL",
        "Use 1..8 bounded variations of the observed file value",
        "A probe must differ from the observed file value",
        "Invalid authentication context",
        "A credential-free, unambiguous observed HTTP(S) URL is required",
        "Nested encoding exceeds the controlled-file profile",
        "Invalid path segment index",
    }
)
_INVALID_SELECTOR = "Invalid observed download evidence or selector"
# Constant messages after which the valid selectors of the same baseline are listed. Selector
# names come from the observed URL, which file_download_find_candidates already discloses.
_SELECTOR_MISMATCH_ERRORS = frozenset(
    {"Select a file input from the observed download URL", "Invalid path segment index"}
)


def valid_selectors(url: str) -> list[dict[str, Any]]:
    """The selectors file_download_plan accepts for an observed URL, in argument form."""
    segments = urlsplit(url).path.split("/")
    return [
        (
            {"mutation_location": "query", "parameter": point.parameter}
            if point.location == "query"
            else {
                "mutation_location": "path_segment",
                "path_segment_index": segments.index(point.parameter),
            }
        )
        for point in inspect_download_url(url)
    ]


def _eligible_download(record: dict[str, Any]) -> bool:
    """Only a successful observed GET download may have its selector names listed."""
    request = record.get("request") or {}
    return request.get("method") == "GET" and is_download_response(record)


def _selector_error(detail: str, url: str, requested: Any) -> str:
    """Name the valid selectors so the model can correct a misspelled or quoted selector."""
    message = f"{_INVALID_SELECTOR}: {detail}"
    try:
        selectors = valid_selectors(url)
    except (TypeError, ValueError):
        return message
    if not selectors:
        return message + ". No file input was observed in this baseline URL."
    message += ". Valid selectors for this baseline: " + json.dumps(selectors)
    names = {item.get("parameter") for item in selectors}
    if (
        isinstance(requested, str)
        and requested not in names
        and requested.strip().strip("\"'`").strip() in names
    ):
        message += ". Pass the parameter name without quotes or spaces."
    return message


def _profile_description(profile: TraversalProfile) -> str:
    size = profile.plan_size()
    return (
        " A configured traversal target generates bounded probes; supply only the observed "
        "transaction ID and one candidate selector. Do not supply probe_values."
        f" Each plan has {size['probe_count']} probes: after the observed GET, send "
        f"{size['planned_send_count']} GET requests (baseline, probes, restoration), so "
        f"verification needs {size['required_http_evidence_count']} GET transactions on the "
        "download endpoint. Confirm the approval covers them before sending any."
        " When a directory-shaped query selector has exactly one filename-shaped sibling, "
        "the plan also sets that sibling to the target file name (a coupled plan of the "
        "same size)."
    )


class DownloadPlans:
    """Keep an immutable download case and at most one recorded finding for each run.

    Shared by file_download_plan, file_download_verify and file_download_verify_flow of one
    registry, so the one-plan and one-finding rules hold whichever of them a worker uses."""

    def __init__(self):
        self._cases: dict[str, DownloadCase] = {}
        self._recorded: set[str] = set()
        self._lock = Lock()

    def put(self, run_id: str, case: DownloadCase) -> bool:
        with self._lock:
            existing = self._cases.setdefault(run_id, case)
            return existing == case

    def get(self, run_id: str) -> DownloadCase | None:
        with self._lock:
            return self._cases.get(run_id)

    def recorded(self, run_id: str) -> bool:
        """Whether a download finding was already recorded for this run."""
        with self._lock:
            return run_id in self._recorded

    def record(self, run_id: str) -> bool:
        """Claim the run's one finding; False when one was already recorded."""
        with self._lock:
            if run_id in self._recorded:
                return False
            self._recorded.add(run_id)
            return True


def select_observed_case(
    arguments: dict[str, Any],
    context: ToolContext,
    store: TransactionStore | None,
    profile: TraversalProfile | None,
    coverage: VerifiedDownloadSurfaces | None,
) -> ObservedDownloadCase | ToolOutput:
    """Validate an observed-download selector exactly as file_download_plan does.

    Returns the case, or the error output (nothing is planned or sent). The baseline must be
    a successful GET download this worker recorded and may cite; selector and probe errors
    show only the allow-listed constant messages and the valid selectors of that baseline."""
    location = arguments.get("mutation_location")
    expected = (
        {"baseline_transaction_id", "mutation_location", "parameter"}
        if location == "query"
        else {
            "baseline_transaction_id",
            "mutation_location",
            "path_segment_index",
        }
    )
    if profile is None:
        expected.add("probe_values")
    if store is None or set(arguments) != expected:
        return ToolOutput("Invalid observed download plan", is_error=True)
    cid = arguments["baseline_transaction_id"]
    if not isinstance(cid, str) or cid not in context.evidence_ids:
        return ToolOutput("Use an observed HTTP download from this run", is_error=True)
    record = store.get(context.run_id, cid)
    if record is None or record.get("run_id") != context.run_id:
        return ToolOutput("Use an observed HTTP download from this run", is_error=True)
    try:
        parameter = arguments.get("parameter")
        if location == "path_segment":
            # Eligibility first: selector hints are only for a real GET download.
            if not _eligible_download(record):
                raise ValueError("A successful observed GET download is required")
            segments = urlsplit(record["request"]["url"]).path.split("/")
            index = arguments["path_segment_index"]
            if type(index) is not int or not 0 <= index < len(segments):
                raise ValueError("Invalid path segment index")
            parameter = segments[index]
        selected = ObservedDownloadCase.from_record(
            record,
            location=location,
            parameter=parameter,
            # A profile generates its own bounded values (single or coupled).
            probe_values=None if profile else arguments["probe_values"],
            profile=profile,
        )
    except ValueError as exc:
        detail = str(exc).strip()
        if detail in _SELECTOR_MISMATCH_ERRORS and _eligible_download(record):
            msg = _selector_error(detail, record["request"]["url"], arguments.get("parameter"))
        elif detail in _PUBLIC_SELECTOR_ERRORS:
            msg = f"{_INVALID_SELECTOR}: {detail}"
        else:
            msg = _INVALID_SELECTOR
        return ToolOutput(msg, is_error=True)
    except (AttributeError, KeyError, TypeError, StopIteration):
        return ToolOutput(_INVALID_SELECTOR, is_error=True)
    if coverage is not None and coverage.covered(
        store,
        context.run_id,
        *surface_keys(record, selected.mutation_location, selected.parameter),
    ):
        return ToolOutput(
            "An equivalent download surface was already verified in this run",
            is_error=True,
        )
    return selected


def observed_selector_schema(profile: TraversalProfile | None) -> dict[str, Any]:
    """The argument schema of an observed-download selector (file_download_plan without an
    operator case, and file_download_verify_flow)."""
    probe_values = (
        {}
        if profile
        else {
            "probe_values": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": {"type": "string"},
            }
        }
    )
    required_probe = [] if profile else ["probe_values"]
    return {
        "type": "object",
        "oneOf": [
            {
                "properties": {
                    "baseline_transaction_id": {"type": "string"},
                    "mutation_location": {"const": "query"},
                    "parameter": {"type": "string"},
                    **probe_values,
                },
                "required": [
                    "baseline_transaction_id",
                    "mutation_location",
                    "parameter",
                    *required_probe,
                ],
                "additionalProperties": False,
            },
            {
                "properties": {
                    "baseline_transaction_id": {"type": "string"},
                    "mutation_location": {"const": "path_segment"},
                    "path_segment_index": {"type": "integer", "minimum": 0},
                    **probe_values,
                },
                "required": [
                    "baseline_transaction_id",
                    "mutation_location",
                    "path_segment_index",
                    *required_probe,
                ],
                "additionalProperties": False,
            },
        ],
    }


def file_download_plan_tool(
    case: TraversalCase | None = None,
    plans: DownloadPlans | None = None,
    store: TransactionStore | None = None,
    profile: TraversalProfile | None = None,
    coverage: VerifiedDownloadSurfaces | None = None,
) -> ToolSpec:
    """검증된 케이스의 순서 있는 요청 목록을 읽기 전용으로 제공한다."""

    if case is not None and not isinstance(case, TraversalCase):
        raise ValueError("A validated TraversalCase is required")
    plans = plans if plans is not None else DownloadPlans()

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if case is not None:
            if arguments:
                return ToolOutput("This operator plan takes no arguments", is_error=True)
            selected = case
        else:
            chosen = select_observed_case(arguments, context, store, profile, coverage)
            if isinstance(chosen, ToolOutput):
                return chosen
            selected = chosen
        if not plans.put(context.run_id, selected):
            return ToolOutput("This run already has a different download plan", is_error=True)
        requests = selected.plan()
        if isinstance(selected, TraversalCase):
            for request in requests:
                if selected.request_headers:
                    request["headers"] = dict(selected.request_headers)
        observed = isinstance(selected, ObservedDownloadCase)
        return ToolOutput(
            json.dumps(
                {
                    "profile": (
                        "controlled_file" if isinstance(selected, TraversalCase) else "observed"
                    ),
                    "case_id": (
                        selected.case_id
                        if isinstance(selected, TraversalCase)
                        else selected.baseline_transaction_id
                    ),
                    "target": selected.baseline_url,
                    **({"selector": selected.selector} if observed else {}),
                    "planned_probe_count": len(selected.probe_values),
                    # Requests still to send; the observed GET is already spent.
                    "planned_send_count": len(requests),
                    "requests": requests,
                    "required_http_evidence_count": (
                        len(requests) + 1 if observed else len(requests)
                    ),
                    "instructions": (
                        "Before sending, confirm the approval for this download endpoint "
                        "covers planned_send_count more GET calls; if it does not, send none "
                        "of them and report the required count so a sufficient approval can "
                        "be requested, because a partial sequence cannot be verified. "
                        "Execute every request in the listed order, including probes that "
                        "return 400 or 404. Do not skip a probe or the final restoration. "
                        "Include the original observed GET plus every planned HTTP ID in "
                        "collection order when verifying. The verifier rejects an omitted "
                        "observed-case request without recording a finding."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="file_download_plan",
        description=load_prompt("tools/file_download_plan/description.md")
        + (_profile_description(profile) if profile else ""),
        parameters=(
            {"type": "object", "properties": {}, "additionalProperties": False}
            if case is not None
            else observed_selector_schema(profile)
        ),
        handler=handler,
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/profile",
                "/case_id",
                "/target",
                "/selector",
                "/planned_send_count",
                "/requests",
                "/required_http_evidence_count",
            ),
            max_preserved_chars=8192,
        ),
    )
