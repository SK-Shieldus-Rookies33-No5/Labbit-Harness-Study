"""Reviewed close-tag execution probes for HTML textarea and title text.

These fixed templates are only planning inputs. A finding still requires the
same-run HTTP reflection and browser execution evidence from the XSS verifier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_SIGNAL = "__HARNESS_SIGNAL__"
_PROBE_ID = re.compile(r"__xss_probe_[A-Za-z0-9_]{12,48}\Z")
_ENCLOSING_TAGS = frozenset({"textarea", "title"})
_INJECTED_TAGS = frozenset({"script", "img", "svg"})
_INJECTED_BODIES = {
    "script": "<script>__HARNESS_SIGNAL__</script>",
    "img": '<img src="data:image/png;base64,AA" onerror="__HARNESS_SIGNAL__">',
    "svg": '<svg onload="__HARNESS_SIGNAL__"></svg>',
}
_MIXED_CLOSERS = {"textarea": "</TeXtArEa>", "title": "</TiTlE>"}
_ALLOWED_MARKUP = {
    f"raw_text_{enclosing_tag}_{tag}_variable_v1": f"</{enclosing_tag}>" + body
    for enclosing_tag in _ENCLOSING_TAGS
    for tag, body in _INJECTED_BODIES.items()
}
_ALLOWED_MARKUP.update(
    {
        f"raw_text_{enclosing_tag}_img_mixed_close_variable_v1": mixed_close
        + _INJECTED_BODIES["img"]
        for enclosing_tag, mixed_close in _MIXED_CLOSERS.items()
    }
)


@dataclass(frozen=True, slots=True)
class RawTextTemplate:
    """One exact HTML parser breakout with a local, unique execution signal."""

    template_id: str
    enclosing_tag: str
    tag: str
    markup: str = field(repr=False)

    def __post_init__(self) -> None:
        if (
            self.enclosing_tag not in _ENCLOSING_TAGS
            or self.tag not in _INJECTED_TAGS
            or self.markup != _ALLOWED_MARKUP.get(self.template_id)
            or not self.template_id.startswith(f"raw_text_{self.enclosing_tag}_{self.tag}_")
            or self.markup.count(_SIGNAL) != 1
            or len(self.markup) > 200
            or any(
                forbidden in self.markup.lower()
                for forbidden in ("http://", "https://", "document.cookie", "fetch(")
            )
        ):
            raise ValueError("invalid raw-text XSS template")

    def render(self, probe_id: str) -> str:
        if not isinstance(probe_id, str) or _PROBE_ID.fullmatch(probe_id) is None:
            raise ValueError("invalid unique probe ID")
        return self.markup.replace(_SIGNAL, f"window.{probe_id}=1")


def _templates(enclosing_tag: str) -> tuple[RawTextTemplate, ...]:
    return (
        RawTextTemplate(
            f"raw_text_{enclosing_tag}_script_variable_v1",
            enclosing_tag,
            "script",
            _ALLOWED_MARKUP[f"raw_text_{enclosing_tag}_script_variable_v1"],
        ),
        RawTextTemplate(
            f"raw_text_{enclosing_tag}_img_variable_v1",
            enclosing_tag,
            "img",
            _ALLOWED_MARKUP[f"raw_text_{enclosing_tag}_img_variable_v1"],
        ),
        RawTextTemplate(
            f"raw_text_{enclosing_tag}_svg_variable_v1",
            enclosing_tag,
            "svg",
            _ALLOWED_MARKUP[f"raw_text_{enclosing_tag}_svg_variable_v1"],
        ),
        RawTextTemplate(
            f"raw_text_{enclosing_tag}_img_mixed_close_variable_v1",
            enclosing_tag,
            "img",
            _ALLOWED_MARKUP[f"raw_text_{enclosing_tag}_img_mixed_close_variable_v1"],
        ),
    )


_CATALOG = {
    enclosing_tag: _templates(enclosing_tag) for enclosing_tag in ("textarea", "title")
}


def candidate_raw_text_templates(enclosing_tag: str) -> tuple[RawTextTemplate, ...]:
    """Return only fixed probes for an observed textarea/title text context."""
    if enclosing_tag not in _CATALOG:
        raise ValueError("unsupported raw-text enclosing tag")
    return _CATALOG[enclosing_tag]
