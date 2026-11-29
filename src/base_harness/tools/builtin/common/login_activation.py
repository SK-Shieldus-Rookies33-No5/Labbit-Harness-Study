"""Validate an observed sequence of controls used to reveal a login form."""

from __future__ import annotations

import json
import re
from typing import Any


def activation_selectors(args: dict[str, Any]) -> tuple[str, ...]:
    single = args.get("form_activation_selector")
    alias = args.get("pre_click_selector")
    sequence = args.get("form_activation_selectors")
    if sum(value is not None for value in (single, alias, sequence)) > 1:
        raise ValueError("use only one activation selector form")
    if sequence is None:
        chosen = single if single is not None else alias
        sequence = [chosen] if chosen is not None else []
    if not isinstance(sequence, list) or len(sequence) > 3:
        raise ValueError("expected at most three activation selectors")
    if any(not isinstance(item, str) or not item.strip() or len(item) > 200 for item in sequence):
        raise ValueError("invalid activation selector")
    return tuple(sequence)


def unique_exact_password_tab(page: Any, selector: str, matches: int) -> Any | None:
    """Narrow an ambiguous plain-text locator to one observed password tab.

    The live DOM, rather than a guessed position, must identify exactly one
    visible and enabled button with the exact tab label. Other selectors keep
    their original strict matching behavior.
    """
    if matches <= 1 or not selector.startswith("text="):
        return None
    label = selector[5:].strip()
    if not label or len(label) > 80 or re.fullmatch(r"[\w ·-]+", label) is None:
        return None
    exact = f'button[role="tab"]:text-is({json.dumps(label, ensure_ascii=False)})'
    locator = page.locator(exact)
    if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
        return None
    return locator
