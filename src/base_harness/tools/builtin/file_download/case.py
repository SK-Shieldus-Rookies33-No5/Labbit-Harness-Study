"""Operator-supplied scope and controlled-file evidence; never model-supplied verdicts."""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from .surface import validate_download_url

_PUBLIC_FILENAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}\Z")
_PUBLIC_PROBE = re.compile(r"[A-Za-z0-9_./\\%-]{1,2048}\Z")


def decoded_input(value: str) -> str:
    """Inspect bounded encoded reflection, not filesystem normalization on the target."""
    for _ in range(8):
        decoded = unquote(value)
        if decoded == value:
            return value
        value = decoded
    if unquote(value) != value:
        raise ValueError("Nested encoding exceeds the controlled-file profile")
    return value


def endpoint(url):
    p = urlsplit(url)
    port = p.port if p.port is not None else (443 if p.scheme == "https" else 80)
    if port == 0:
        raise ValueError("Use a nonzero HTTP port")
    return p.scheme.lower(), p.hostname, port, p.path


def url_key(url):
    p = urlsplit(url)
    return endpoint(url), tuple(parse_qsl(p.query, keep_blank_values=True))


@dataclass(frozen=True)
class TraversalCase:
    case_id: str
    baseline_url: str
    parameter: str
    probe_values: tuple[str, ...]
    normal_marker: str
    outside_marker: str
    mutation_location: str = "query"
    denial_marker: str = "PATH_OUTSIDE_ALLOWED_ROOT"
    outside_confirmed: bool | None = None
    canary_exists: bool | None = None
    canary_readable: bool | None = None
    authentication_confirmed: bool | None = None
    request_headers: tuple[tuple[str, str], ...] = field(
        default=(("Cache-Control", "no-cache"),), repr=False
    )

    def __post_init__(self):
        for value in (
            self.case_id,
            self.baseline_url,
            self.parameter,
            self.normal_marker,
            self.outside_marker,
            self.denial_marker,
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    "Case identifiers, URL, parameter and markers must be nonempty strings"
                )
        validate_download_url(self.baseline_url)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", self.case_id):
            raise ValueError("Use a short public case identifier")
        p = urlsplit(self.baseline_url)
        query = parse_qsl(p.query, keep_blank_values=True)
        if any(self.mutation_location != "query" or k != self.parameter for k, _ in query):
            raise ValueError("Model-visible URLs must omit unrelated query values")
        if self.mutation_location == "query":
            values = [v for k, v in query if k == self.parameter]
            if len(values) != 1 or not values[0]:
                raise ValueError("Exactly one nonempty baseline query parameter is required")
            baseline_value = values[0]
        elif self.mutation_location == "path_segment":
            segments = p.path.split("/")
            if (
                segments.count(self.parameter) != 1
                or sum(unquote(s) == unquote(self.parameter) for s in segments) != 1
            ):
                raise ValueError("Exactly one matching baseline path segment is required")
            baseline_value = self.parameter
        else:
            raise ValueError("mutation_location must be query or path_segment")
        if (
            not isinstance(self.probe_values, tuple)
            or not self.probe_values
            or len(self.probe_values) > 8
            or any(not isinstance(v, str) or not v for v in self.probe_values)
            or any(len(v) > 2048 for v in self.probe_values)
            or len(set(self.probe_values)) != len(self.probe_values)
            or baseline_value in self.probe_values
        ):
            raise ValueError("Use 1..8 distinct, nonempty probe values different from baseline")
        if not _PUBLIC_FILENAME.fullmatch(baseline_value):
            raise ValueError("The baseline requires a public, single-segment file name")
        if any(
            not _PUBLIC_PROBE.fullmatch(value)
            or re.search(r"%(?![0-9A-Fa-f]{2})", value)
            or not _PUBLIC_PROBE.fullmatch(decoded_input(value))
            or "%" in decoded_input(value)
            or (self.mutation_location == "path_segment" and value in {".", ".."})
            for value in self.probe_values
        ):
            raise ValueError("Use bounded, public ASCII file-path probes")
        markers = (self.normal_marker, self.outside_marker)
        if any(not isinstance(m, str) or len(m) < 16 for m in markers):
            raise ValueError("Use unique controlled-file markers of at least 16 characters")
        if any(a in b for a, b in ((markers[0], markers[1]), (markers[1], markers[0]))):
            raise ValueError("Normal and outside-file markers must not overlap")
        if not self.denial_marker or any(
            m in self.denial_marker or self.denial_marker in m for m in markers
        ):
            raise ValueError("Use a separate nonempty denial marker")
        for value in (
            self.outside_confirmed,
            self.canary_exists,
            self.canary_readable,
            self.authentication_confirmed,
        ):
            if value is not None and type(value) is not bool:
                raise ValueError("Trusted facts must be boolean or unknown (None)")
        if not isinstance(self.request_headers, tuple) or any(
            not isinstance(pair, tuple)
            or len(pair) != 2
            or any(not isinstance(value, str) for value in pair)
            for pair in self.request_headers
        ):
            raise ValueError("Use header name/value string tuples")
        if self.request_headers and not (
            len(self.request_headers) == 1
            and self.request_headers[0][0].lower() == "cache-control"
            and self.request_headers[0][1] == "no-cache"
        ):
            raise ValueError("Only the public Cache-Control: no-cache header is supported")
        inputs = [
            self.case_id,
            self.parameter,
            self.baseline_url,
            *self.probe_values,
            *(v for _, v in self.request_headers),
        ]
        if any(
            m in decoded_input(value) for m in (*markers, self.denial_marker) for value in inputs
        ):
            raise ValueError("Controlled-file markers must not appear in request inputs")
        # Probe URLs are generated solely from this validated operator case.
        # The observed-URL validator intentionally rejects traversal syntax.

    def probe_url(self, value):
        if value not in self.probe_values:
            raise ValueError("Unknown case file name")
        p = urlsplit(self.baseline_url)
        if self.mutation_location == "path_segment":
            segments = p.path.split("/")
            segments[segments.index(self.parameter)] = quote(value, safe="")
            return urlunsplit(p._replace(path="/".join(segments)))
        pairs = [
            (k, value if k == self.parameter else v)
            for k, v in parse_qsl(p.query, keep_blank_values=True)
        ]
        return urlunsplit(p._replace(query=urlencode(pairs)))

    def plan(self):
        requests = [{"role": "baseline", "url": self.baseline_url, "method": "GET"}]
        requests.extend(
            {"role": "probe", "url": self.probe_url(value), "method": "GET"}
            for value in self.probe_values
        )
        requests.append({"role": "restoration", "url": self.baseline_url, "method": "GET"})
        return requests

    @property
    def allowed_urls(self):
        return tuple(dict.fromkeys(item["url"] for item in self.plan()))
