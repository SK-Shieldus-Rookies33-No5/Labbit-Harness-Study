"""Bounded structural observations from public HTML; no fetching or script execution."""

from html.parser import HTMLParser


class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.nodes = []

    def handle_starttag(self, tag, attrs):
        if tag == "script" and len(self.nodes) < 64:
            line, column = self.getpos()
            kind = "external" if any(k == "src" for k, _ in attrs) else "inline"
            self.nodes.append({"kind": kind, "line": line, "column": column})


def script_elements(response):
    """Locations are in the persisted text, not in the original network bytes."""
    if not isinstance(response, dict) or response.get("status") != 200:
        return []
    headers = response.get("headers")
    if not isinstance(headers, list):
        return []
    types = [
        str(h.get("value")).partition(";")[0].strip().lower()
        for h in headers
        if isinstance(h, dict) and str(h.get("name")).lower() == "content-type"
    ]
    body = response.get("body")
    if types != ["text/html"] or not isinstance(body, dict) or body.get("state") != "captured":
        return []
    text = body.get("text")
    if not isinstance(text, str):
        return []
    parser = _Scripts()
    try:
        parser.feed(text[:65536])
    except (ValueError, AssertionError):
        pass  # Malformed markup must not prevent the original transaction from being saved.
    return parser.nodes
