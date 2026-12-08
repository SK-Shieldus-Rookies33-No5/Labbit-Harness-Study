"""Tell an attack refusal from the application's own rejection of the input.

A 403 or 406 on an attack request is read as a WAF block only when it is about the attack. When
a benign value in the same parameter, with no attack syntax at all, is refused with the same
status and the same body, the application rejects that form of input (validation, type
conversion or binding) and the payload never reached a sink. A 429 is rate limiting, not a
property of the input, so it is never read as an input rejection. A refusal whose body names a
WAF stays a WAF block whatever the control got. Pure functions; no network, no files.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Statuses a benign control can share with an attack request when the input form is rejected.
INPUT_REJECTION_STATUSES = frozenset({403, 406})

# Generic words an intermediary or a security filter puts in a refusal page. Product names
# and phrases only; nothing about one target.
_WAF_MARKERS = re.compile(
    r"(?<![a-z])waf(?![a-z])|web application firewall|firewall|mod_?security|cloudflare"
    r"|incapsula|imperva|akamai|sucuri|barracuda|fortiweb|naxsi|coraza"
    r"|request (?:was )?(?:blocked|rejected|denied) by|blocked by (?:the )?security"
    r"|security polic|attack detected|malicious (?:request|input|payload)|차단",
    re.IGNORECASE,
)


def names_a_waf(body: str) -> bool:
    """Whether a refusal body carries a generic WAF or security-filter marker."""
    return bool(body) and bool(_WAF_MARKERS.search(body))


def rejected_like_control(
    refused: Iterable[tuple[int, str]], controls: Iterable[tuple[int, str]]
) -> bool:
    """True when every refused (status, body) is answered exactly as a benign control was.

    `refused` are the attack requests answered with a refusal status; `controls` the benign
    requests to the same parameter. False when there is no control, no refusal, a refusal
    status other than 403 or 406, a refusal the controls did not get, a WAF marker, or a
    control that was accepted (benign input that passes makes the refusal about the attack)."""
    refused, controls = list(refused), list(controls)
    if not controls or any(status not in INPUT_REJECTION_STATUSES for status, _ in controls):
        return False
    rejections = set(controls)
    return bool(refused) and all(
        status in INPUT_REJECTION_STATUSES
        and (status, body) in rejections
        and not names_a_waf(body)
        for status, body in refused
    )


__all__ = ["INPUT_REJECTION_STATUSES", "names_a_waf", "rejected_like_control"]
