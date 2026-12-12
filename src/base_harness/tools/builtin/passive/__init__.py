"""ENH-10 `passive_http_verify`: one host-sent read, graded by the host (Coverage Unlock).

Slice 0 (seam) fixed the factory signature; Slice 1 owns this package's bodies: `checks`
holds the pure graders, `verify` the tool.
"""

from .checks import PassiveReason
from .verify import passive_http_verify_tool

__all__ = ["PassiveReason", "passive_http_verify_tool"]
