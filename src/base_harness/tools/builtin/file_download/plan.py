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
from .observed import ObservedDownloadCase, TraversalProfile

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


class DownloadPlans:
    """Keep an immutable download case for each run."""

    def __init__(self):
        self._cases: dict[str, DownloadCase] = {}
        self._lock = Lock()

    def put(self, run_id: str, case: DownloadCase) -> bool:
        with self._lock:
            existing = self._cases.setdefault(run_id, case)
            return existing == case

    def get(self, run_id: str) -> DownloadCase | None:
        with self._lock:
            return self._cases.get(run_id)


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
                    segments = urlsplit(record["request"]["url"]).path.split("/")
                    index = arguments["path_segment_index"]
                    if type(index) is not int or not 0 <= index < len(segments):
                        raise ValueError("Invalid path segment index")
                    parameter = segments[index]
                selected = ObservedDownloadCase.from_record(
                    record,
                    location=location,
                    parameter=parameter,
                    probe_values=list(profile.probes()) if profile else arguments["probe_values"],
                    profile=profile,
                )
            except ValueError as exc:
                detail = str(exc).strip()
                msg = (
                    f"{_INVALID_SELECTOR}: {detail}"
                    if detail in _PUBLIC_SELECTOR_ERRORS
                    else _INVALID_SELECTOR
                )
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
        if not plans.put(context.run_id, selected):
            return ToolOutput("This run already has a different download plan", is_error=True)
        requests = selected.plan()
        if isinstance(selected, TraversalCase):
            for request in requests:
                if selected.request_headers:
                    request["headers"] = dict(selected.request_headers)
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
                    "requests": requests,
                    "required_http_evidence_count": (
                        len(requests) + 1
                        if isinstance(selected, ObservedDownloadCase)
                        else len(requests)
                    ),
                    "instructions": (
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
        + (
            " A configured traversal target generates bounded probes; supply only the observed "
            "transaction ID and one candidate selector. Do not supply probe_values."
            if profile
            else ""
        ),
        parameters=(
            {"type": "object", "properties": {}, "additionalProperties": False}
            if case is not None
            else {
                "type": "object",
                "oneOf": [
                    {
                        "properties": {
                            "baseline_transaction_id": {"type": "string"},
                            "mutation_location": {"const": "query"},
                            "parameter": {"type": "string"},
                            **(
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
                            ),
                        },
                        "required": [
                            "baseline_transaction_id",
                            "mutation_location",
                            "parameter",
                            *([] if profile else ["probe_values"]),
                        ],
                        "additionalProperties": False,
                    },
                    {
                        "properties": {
                            "baseline_transaction_id": {"type": "string"},
                            "mutation_location": {"const": "path_segment"},
                            "path_segment_index": {"type": "integer", "minimum": 0},
                            **(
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
                            ),
                        },
                        "required": [
                            "baseline_transaction_id",
                            "mutation_location",
                            "path_segment_index",
                            *([] if profile else ["probe_values"]),
                        ],
                        "additionalProperties": False,
                    },
                ],
            }
        ),
        handler=handler,
        compaction=CompactionPolicy(
            mode="structured",
            preserve_paths=(
                "/profile",
                "/case_id",
                "/target",
                "/requests",
                "/required_http_evidence_count",
            ),
            max_preserved_chars=8192,
        ),
    )
