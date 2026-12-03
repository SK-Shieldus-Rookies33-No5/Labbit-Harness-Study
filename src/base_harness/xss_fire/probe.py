"""Generate a self-contained browser probe for one managed XSS attempt."""

from __future__ import annotations

import json
from pathlib import Path

from base_harness.xss_workflow import XSS_FIRE_PROBE_RE as _PROBE_RE
from base_harness.xss_workflow import XssFireError
from base_harness.xss_workflow import public_xss_fire_base_url as _public_base_url

_HERE = Path(__file__).parent


def build_probe_script(probe_id: str, public_base_url: str) -> bytes:
    """Include html2canvas locally; first callback precedes heavy screenshot work."""
    if not isinstance(probe_id, str) or _PROBE_RE.fullmatch(probe_id) is None:
        raise XssFireError("invalid_probe_id", "invalid probe ID")
    base = _public_base_url(public_base_url)
    vendor = (_HERE / "third_party" / "html2canvas.min.js").read_bytes()
    template = (_HERE / "probe_template.js").read_text(encoding="utf-8")
    script = template.replace("__PROBE_ID_JSON__", json.dumps(probe_id)).replace(
        "__COLLECTOR_BASE_JSON__", json.dumps(base)
    )
    return vendor + b"\n;\n" + script.encode("utf-8")
