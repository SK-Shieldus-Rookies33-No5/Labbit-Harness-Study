"""Code-owned recipes of the machine oracle kinds, and how the host re-checks each one.

The model chooses a kind name only. What is sent, which `ptai` recipe runs and how the recorded
exchanges are read again are data and pure functions of this module. Nothing here touches the
network or the file system.

The payload constants are those of `ptai` 1.6.2 (`engine/oracles.py`): the three boolean-blind
quote contexts, the reflection token, the inert control string and the open-redirect canary. The
host reads the target parameter value of each recorded request and compares it with these
constants to tell an attack request from a control request, so the table is pinned to that
version: a run configured for another version must not start (`require_pinned_version`).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qsl, quote

if TYPE_CHECKING:
    from .baseline import BaselineRequest

Record = Mapping[str, Any]  # one stored HTTP transaction (tools.transactions.Record)

PTAI_PINNED_VERSION = "1.6.2"
# The child gets this fixed install ID, so the open-redirect canary below is a constant.
PTAI_INSTALL_ID = "000000000000"
# Replay count N per intensity (`engine.verifier.REPLAY_N_BY_INTENSITY`); stealth and aggressive
# are not offered.
REPLAY_N: Mapping[str, int] = MappingProxyType({"safe": 2, "normal": 3})

# engine/oracles.py:440-442, (true, false) per string-quote context.
SQLI_CONTEXTS: tuple[tuple[str, str], ...] = (
    ("ptaiZ%' OR '1'='1' -- ", "ptaiZ%' OR '1'='2' -- "),  # LIKE '%...%'
    ("ptaiZ' OR '1'='1' -- ", "ptaiZ' OR '1'='2' -- "),  # = '...'
    ("ptaiZ') OR ('1'='1' -- ", "ptaiZ') OR ('1'='2' -- "),  # ('...')
)
REFLECT_TOKEN = "<ptaiRX9173>"  # engine/oracles.py:54
CONTROL_VALUE = "ptaictlZ9173"  # engine/oracles.py:566
# engine/http_identity.py: canary host, and the per-install mark the Location must carry.
REDIRECT_CANARY_HOST = "r.pentestai.xyz"
REDIRECT_CANARY_MARK = (
    f"{REDIRECT_CANARY_HOST}/static/7a3f9c21-4b08-4e11-9c02-{PTAI_INSTALL_ID}.js"
)
REDIRECT_CANARY_VALUE = f"http://{REDIRECT_CANARY_MARK}/"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Host-owned SSTI constants. The marker is the product of two large primes, which a page does
# not hold by chance and which is not part of the payload text itself.
SSTI_POLYGLOT = "${{104729*1299709}}"
SSTI_MARKER = "136117223861"

# Where the target parameter of a baseline lies, and the one recorded method each location is
# replayed with (recorded strings). A GET carries it in the query; a POST in a flat JSON
# object or in a form body. No other pairing is replayed.
LOCATION_METHODS: Mapping[str, str] = MappingProxyType({
    "query": "GET", "json_body": "POST", "form_body": "POST",
})
BODY_MEDIA_TYPES: Mapping[str, str] = MappingProxyType({
    "json_body": "application/json", "form_body": "application/x-www-form-urlencoded",
})
LOCATIONS: tuple[str, ...] = tuple(LOCATION_METHODS)
METHODS: tuple[str, ...] = tuple(dict.fromkeys(LOCATION_METHODS.values()))

# Statuses read as an intermediary refusing the request, and as a response that was not the
# target's own answer (verdict table rows 3, 12 and 13).
BLOCK_STATUSES = frozenset({403, 406, 429})
GATEWAY_FAILURE_STATUSES = frozenset({502, 503, 504})


# --------------------------------------------------------------------------- record readers


def _body_value(request: Mapping[str, Any], text: str, param: str) -> str | None:
    """The string value of `param` in a recorded JSON object or form body, when it occurs once."""
    headers = request.get("headers")
    content_type = next(
        (
            str(item.get("value", "")) for item in headers
            if isinstance(item, Mapping) and str(item.get("name", "")).lower() == "content-type"
        ),
        "",
    ) if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes)) else ""
    media = content_type.split(";")[0].strip().lower()
    if media == BODY_MEDIA_TYPES["json_body"]:
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            return None
        value = document.get(param) if isinstance(document, dict) else None
        return value if isinstance(value, str) else None
    if media == BODY_MEDIA_TYPES["form_body"]:
        try:
            pairs = parse_qsl(text, keep_blank_values=True, errors="strict")
        except ValueError:
            return None
        values = [value for name, value in pairs if name == param]
        return values[0] if len(values) == 1 else None
    return None


def param_value(record: Record, param: str) -> str | None:
    """The decoded value of `param` in a recorded request when it occurs exactly once.

    A request recorded with a body (a POST the host rebuilt) carries the parameter in that
    body and nowhere else; a request without one carries it in the query."""
    request = record.get("request")
    body = request.get("body") if isinstance(request, Mapping) else None
    if isinstance(request, Mapping) and isinstance(body, Mapping) and (
        body.get("state") == "captured"
    ):
        text = body.get("text")
        return _body_value(request, text, param) if isinstance(text, str) else None
    query = request.get("query") if isinstance(request, Mapping) else None
    if not isinstance(query, Sequence) or isinstance(query, (str, bytes)):
        return None
    values = [
        item.get("value") for item in query
        if isinstance(item, Mapping) and item.get("name") == param
    ]
    return values[0] if len(values) == 1 and isinstance(values[0], str) else None


def response_status(record: Record) -> int:
    """The response status, or 0 when no response was read."""
    response = record.get("response")
    status = response.get("status") if isinstance(response, Mapping) else None
    return status if type(status) is int else 0


def response_header(record: Record, name: str) -> str:
    """The first response header of that name (case-insensitive), or ""."""
    response = record.get("response")
    headers = response.get("headers") if isinstance(response, Mapping) else None
    if not isinstance(headers, Sequence) or isinstance(headers, (str, bytes)):
        return ""
    for item in headers:
        if isinstance(item, Mapping) and str(item.get("name", "")).lower() == name.lower():
            return str(item.get("value", ""))
    return ""


def response_body(record: Record) -> str:
    response = record.get("response")
    body = response.get("body") if isinstance(response, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else None
    return text if isinstance(text, str) else ""


def is_observed(record: Record | None) -> bool:
    """A complete exchange: a response was read, without error, timeout or a cut body.

    Only such a record can confirm or deny a signal. A truncated body would distort a length
    comparison and hide a token, so it never counts for either."""
    if not isinstance(record, Mapping):
        return False
    response, execution = record.get("response"), record.get("execution")
    body = response.get("body") if isinstance(response, Mapping) else None
    return (
        isinstance(response, Mapping)
        and response_status(record) > 0
        and isinstance(execution, Mapping)
        and execution.get("error") is None
        and execution.get("timeout") is False
        and isinstance(body, Mapping)
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
    )


def transaction_id(record: Record) -> str:
    return str(record.get("transaction_id", ""))


def _with_value(records: Sequence[Record], param: str, value: str) -> list[Record]:
    return [record for record in records if param_value(record, param) == value]


# --------------------------------------------------------------------------- witnesses


@dataclass(frozen=True, slots=True)
class WitnessResult:
    """What the host itself saw in the recorded exchanges of one oracle call.

    `confirmations` counts the attempts whose signal is present in the records. The evidence
    IDs are the decisive attack and control records of the first N confirmed attempts, in
    arrival order. `detail` is a short statement without any response text."""

    confirmations: int
    evidence_call_ids: tuple[str, ...]
    detail: str


# (child records in arrival order, baseline replay record, target parameter, N)
Witness = Callable[[Sequence[Record], "Record | None", str, int], WitnessResult]


def _none(detail: str) -> WitnessResult:
    return WitnessResult(0, (), detail)


def witness_sqli(
    records: Sequence[Record], replay: Record | None, param: str, n: int
) -> WitnessResult:
    """True/false pairs of one quote context: both 200, bodies differ, the true one is longer.

    The i-th true request of a context is paired with its i-th false request. The context with
    the most confirmed pairs decides; the oracle itself needs N of N in one context."""
    del replay  # the false twin of each pair is the control
    best: list[tuple[Record, Record]] = []
    for true_value, false_value in SQLI_CONTEXTS:
        pairs = [
            (true, false)
            for true, false in zip(
                _with_value(records, param, true_value),
                _with_value(records, param, false_value),
                strict=False,
            )
            if is_observed(true) and is_observed(false)
            and response_status(true) == 200 and response_status(false) == 200
            and response_body(true) != response_body(false)
            and len(response_body(true)) > len(response_body(false))
        ]
        if len(pairs) > len(best):
            best = pairs
    return WitnessResult(
        len(best),
        tuple(transaction_id(record) for pair in best[:n] for record in pair),
        f"{len(best)} true/false pair(s) of one quote context differ with a longer true response",
    )


def witness_reflection(
    records: Sequence[Record], replay: Record | None, param: str, n: int
) -> WitnessResult:
    """The raw token in a 200 HTML body, and not in the replayed baseline response."""
    if not is_observed(replay):
        return _none("the baseline replay was not observed")
    if REFLECT_TOKEN in response_body(replay):
        return _none("the baseline replay response already holds the token")
    hits = [
        record for record in _with_value(records, param, REFLECT_TOKEN)
        if is_observed(record) and response_status(record) == 200
        and _is_html(response_header(record, "content-type"))
        and REFLECT_TOKEN in response_body(record)
    ]
    return WitnessResult(
        len(hits), tuple(transaction_id(record) for record in hits[:n]),
        f"{len(hits)} response(s) hold the token unescaped in an HTML body",
    )


def _is_html(content_type: str) -> bool:
    return not content_type or "html" in content_type.lower()


def witness_open_redirect(
    records: Sequence[Record], replay: Record | None, param: str, n: int
) -> WitnessResult:
    """A 3xx whose Location carries the canary mark that request sent; the baseline does not."""
    if not is_observed(replay):
        return _none("the baseline replay was not observed")
    if REDIRECT_CANARY_MARK in response_header(replay, "location"):
        return _none("the baseline replay response already redirects to the canary")
    hits = [
        record for record in _with_value(records, param, REDIRECT_CANARY_VALUE)
        if is_observed(record) and response_status(record) in REDIRECT_STATUSES
        and REDIRECT_CANARY_MARK in response_header(record, "location")
    ]
    return WitnessResult(
        len(hits), tuple(transaction_id(record) for record in hits[:n]),
        f"{len(hits)} redirect response(s) carry the canary in Location",
    )


def witness_ssti(
    records: Sequence[Record], replay: Record | None, param: str, n: int
) -> WitnessResult:
    """Attack/control pairs: the marker is in the attack response only; not in the baseline.

    A 4xx or 5xx attack response counts when it was really read: an error page that renders
    the marker is the signal of error-based template injection."""
    if not is_observed(replay):
        return _none("the baseline replay was not observed")
    if SSTI_MARKER in response_body(replay):
        return _none("the baseline replay response already holds the marker")
    pairs = [
        (attack, control)
        for attack, control in zip(
            _with_value(records, param, SSTI_POLYGLOT),
            _with_value(records, param, CONTROL_VALUE),
            strict=False,
        )
        if is_observed(attack) and is_observed(control)
        and SSTI_MARKER in response_body(attack)
        and SSTI_MARKER not in response_body(control)
    ]
    return WitnessResult(
        len(pairs),
        tuple(transaction_id(record) for pair in pairs[:n] for record in pair),
        f"{len(pairs)} attack/control pair(s) hold the marker in the attack response only",
    )


# --------------------------------------------------------------------------- recipes


def gateway_endpoint(baseline: BaselineRequest, gateway_url: str) -> str:
    """The gateway URL of the baseline path, without a query."""
    return gateway_url.rstrip("/") + (baseline.path or "/")


def _recipe_sqli(baseline: BaselineRequest, gateway_url: str, param: str) -> dict[str, Any]:
    endpoint = gateway_endpoint(baseline, gateway_url)
    return {
        "oracle": "sqli_boolean_blind",
        "url_template": f"{endpoint}?{quote(param, safe='')}={{payload}}",
    }


def _recipe_reflection(baseline: BaselineRequest, gateway_url: str, param: str) -> dict[str, Any]:
    del baseline, gateway_url  # the request is built from the finding target
    return {"oracle": "http_reflect", "param": param}


def _recipe_open_redirect(
    baseline: BaselineRequest, gateway_url: str, param: str
) -> dict[str, Any]:
    del baseline, gateway_url
    return {"oracle": "open_redirect", "param": param}


def _recipe_ssti(baseline: BaselineRequest, gateway_url: str, param: str) -> dict[str, Any]:
    return {
        "oracle": "ssti",
        "url": gateway_endpoint(baseline, gateway_url),
        "param": param,
        "polyglot": SSTI_POLYGLOT,
        "marker": SSTI_MARKER,
    }


# --------------------------------------------------------------------------- catalog


@dataclass(frozen=True, slots=True)
class OracleKindSpec:
    """One oracle kind. `kind`, `bundle` and `check` are recorded strings (compatibility)."""

    kind: str  # the harness enum value the model may choose
    bundle: str  # capability bundle an operator enables
    ptai_oracle: str  # verification_recipe["oracle"]
    receipt_kind: str  # Receipt.oracle_kind expected of a verified receipt
    check: str  # the Finding.check this kind decides
    locations: tuple[str, ...]
    methods: tuple[str, ...]
    attack_requests_per_attempt: int
    control_requests_per_attempt: int
    # N -> the requests of a run that ends without a signal (the most the oracle sends).
    max_requests: Callable[[int], int]
    # The target parameter values such a run sends; each must be recorded at least N times.
    expected_values: tuple[str, ...]
    build_recipe: Callable[[BaselineRequest, str, str], dict[str, Any]]
    witness: Witness
    negative: Literal["scoped_pass", "review"]  # verdict of a clean negative
    title: str
    # Scope sentence every PASS and FAIL carries; `{param}` and `{n}` are filled in.
    limitation: str
    confirmed_impact: str  # what a FAIL observed, and nothing more
    potential_impact: str  # what may follow; never stated as observed
    remediation: str

    def limitation_for(self, param: str, n: int) -> str:
        return self.limitation.format(param=param, n=n)

    def missing_values(self, records: Sequence[Record], param: str, n: int) -> tuple[str, ...]:
        """Expected values that were recorded fewer than N times (row 14)."""
        return tuple(
            value for value in self.expected_values
            if len(_with_value(records, param, value)) < n
        )


ORACLE_KINDS: Mapping[str, OracleKindSpec] = MappingProxyType({
    spec.kind: spec
    for spec in (
        OracleKindSpec(
            kind="sqli",
            bundle="sqli",
            ptai_oracle="sqli_boolean_blind",
            receipt_kind="idempotent_replay",
            check="sqli",
            locations=LOCATIONS,
            methods=METHODS,
            attack_requests_per_attempt=2,
            control_requests_per_attempt=0,
            max_requests=lambda n: 2 * n * len(SQLI_CONTEXTS),
            expected_values=tuple(value for pair in SQLI_CONTEXTS for value in pair),
            build_recipe=_recipe_sqli,
            witness=witness_sqli,
            negative="review",
            title="Boolean-blind SQL injection oracle",
            limitation=(
                "이 요청의 `{param}` 파라미터에 문자열 따옴표 문맥 3종의 참/거짓 쌍을 각 {n}회 "
                "보낸 결과에 한정됩니다. 숫자 문맥, 오류·시간 기반 기법과 다른 파라미터는 확인하지 "
                "않았습니다."
            ),
            confirmed_impact=(
                "A true boolean condition injected into the parameter returned more data than "
                "its false twin in every attempt."
            ),
            potential_impact=(
                "The parameter may be evaluated as SQL, which could allow reading or changing "
                "database content. No data extraction was attempted."
            ),
            remediation=(
                "Bind all SQL values with parameterized queries and validate request structure."
            ),
        ),
        OracleKindSpec(
            kind="reflection",
            bundle="xss",
            ptai_oracle="http_reflect",
            receipt_kind="unescaped_reflection",
            check="unescaped_reflection",
            locations=LOCATIONS,
            methods=METHODS,
            attack_requests_per_attempt=1,
            control_requests_per_attempt=0,
            max_requests=lambda n: n,
            expected_values=(REFLECT_TOKEN,),
            build_recipe=_recipe_reflection,
            witness=witness_reflection,
            negative="scoped_pass",
            title="Unescaped reflection oracle",
            limitation=(
                "이 요청의 `{param}` 파라미터에 HTML 태그 토큰 1종을 {n}회 보낸 결과에 한정됩니다. "
                "속성·스크립트 문맥과 다른 파라미터는 확인하지 않았습니다. 스크립트 실행(XSS)은 "
                "이 오라클로 증명되지 않습니다."
            ),
            confirmed_impact=(
                "The parameter value was reflected unescaped in an HTML response body in every "
                "attempt."
            ),
            potential_impact=(
                "Unescaped reflection may allow script execution in a browser (XSS). Execution "
                "was not observed; browser evidence is required to confirm it."
            ),
            remediation="Encode reflected input for the HTML context it is written into.",
        ),
        OracleKindSpec(
            kind="open_redirect",
            bundle="redirect",
            ptai_oracle="open_redirect",
            receipt_kind="idempotent_replay",
            check="open_redirect",
            locations=LOCATIONS,
            methods=METHODS,
            attack_requests_per_attempt=1,
            control_requests_per_attempt=0,
            max_requests=lambda n: n,
            expected_values=(REDIRECT_CANARY_VALUE,),
            build_recipe=_recipe_open_redirect,
            witness=witness_open_redirect,
            negative="scoped_pass",
            title="Open redirect oracle",
            limitation=(
                "이 요청의 `{param}` 파라미터에 절대 URL 카나리 1종을 {n}회 보낸 결과에 "
                "한정됩니다. 스킴 없는 URL·경로 우회 형태, 클라이언트 측 리다이렉트와 다른 "
                "파라미터는 확인하지 않았습니다."
            ),
            confirmed_impact=(
                "A redirect response carried the supplied external URL in its Location header "
                "in every attempt."
            ),
            potential_impact=(
                "A link to this endpoint may send a user to an attacker-chosen site. No request "
                "was made to the external host."
            ),
            remediation="Redirect only to an allowlist of destinations or to relative paths.",
        ),
        OracleKindSpec(
            kind="ssti",
            bundle="injection",
            ptai_oracle="ssti",
            receipt_kind="idempotent_replay",
            check="ssti",
            locations=LOCATIONS,
            methods=METHODS,
            attack_requests_per_attempt=1,
            control_requests_per_attempt=1,
            max_requests=lambda n: 2 * n,
            expected_values=(SSTI_POLYGLOT, CONTROL_VALUE),
            build_recipe=_recipe_ssti,
            witness=witness_ssti,
            negative="scoped_pass",
            title="Server-side template injection oracle",
            limitation=(
                "이 요청의 `{param}` 파라미터에 산술 폴리글랏 1종과 대조 문자열을 각 {n}회 보낸 "
                "결과에 한정됩니다. 다른 템플릿 문법, 저장형 주입과 다른 파라미터는 확인하지 "
                "않았습니다."
            ),
            confirmed_impact=(
                "The response rendered the result of an arithmetic template expression sent in "
                "the parameter, and did not for an inert control value, in every attempt."
            ),
            potential_impact=(
                "Template evaluation of input may lead to reading server data or code "
                "execution. Only an arithmetic expression was sent."
            ),
            remediation=(
                "Never build templates from request input; pass input as template data only."
            ),
        ),
    )
})

ORACLE_BUNDLES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "sqli": ("sqli",),
    "xss": ("reflection",),
    "redirect": ("open_redirect",),
    "injection": ("ssti",),
})


def kinds_for_bundles(bundles: Sequence[str]) -> tuple[OracleKindSpec, ...]:
    """The kinds of the enabled bundles, in catalog order. Unknown or repeated names raise."""
    names = tuple(bundles)
    if not names or len(set(names)) != len(names):
        raise ValueError("bundles must be a nonempty list without duplicates")
    unknown = [name for name in names if name not in ORACLE_BUNDLES]
    if unknown:
        raise ValueError(f"unknown oracle bundle: {unknown[0]!r}")
    enabled = {kind for name in names for kind in ORACLE_BUNDLES[name]}
    return tuple(spec for spec in ORACLE_KINDS.values() if spec.kind in enabled)


def replay_count(intensity: str) -> int:
    """N of an offered intensity. Any other value raises."""
    try:
        return REPLAY_N[intensity]
    except (KeyError, TypeError):
        raise ValueError(f"unsupported oracle intensity: {intensity!r}") from None


def require_pinned_version(version: str) -> None:
    """Refuse a configured `ptai` version the constant table was not taken from."""
    if version != PTAI_PINNED_VERSION:
        raise ValueError(
            f"ptai version {version!r} is not the pinned {PTAI_PINNED_VERSION!r}; "
            "the oracle constants are valid for the pinned version only"
        )
