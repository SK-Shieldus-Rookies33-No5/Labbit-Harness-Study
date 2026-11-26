"""Validate an observed sequence of controls used to reveal a login form."""

from __future__ import annotations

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
