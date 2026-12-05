"""The recorded request a machine oracle call is rebuilt from."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BaselineRequest:
    """One recorded normal request, reduced to what the host may replay.

    It holds no credential: `headers` is the fixed allowlist of non-secret request headers,
    and authentication enters only through an auth context the gateway injects in process."""

    call_id: str
    owned: bool  # False: a read-only reference copy of another worker's record
    method: str
    scheme: str
    host: str
    port: int
    path: str  # as it appears in the recorded URL (still percent-encoded)
    query: tuple[tuple[str, str], ...]  # decoded name/value pairs, in recorded order
    headers: tuple[tuple[str, str], ...]  # allowlisted names only
    status: int  # the recorded response status
    content_type: str

    @property
    def origin(self) -> str:
        """Scheme and authority of the real target, with the port only when it is not default."""
        default = {"http": 80, "https": 443}.get(self.scheme)
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def url_without_query(self) -> str:
        return f"{self.origin}{self.path or '/'}"

    def value_of(self, name: str) -> str | None:
        """The recorded value of a query parameter that occurs exactly once, else None."""
        values = [value for key, value in self.query if key == name]
        return values[0] if len(values) == 1 else None
