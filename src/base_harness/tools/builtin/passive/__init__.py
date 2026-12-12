"""ENH-10 `passive_http_verify`: one host-sent read, graded by the host (Coverage Unlock).

Slice 0 (seam) fixes the factory signature; Slice 1 owns this package's bodies.
"""

from .verify import passive_http_verify_tool

__all__ = ["passive_http_verify_tool"]
