"""Lossless change list between two planner state payloads.

The iterative planner sends its whole state as one JSON object per round. When a round
continues the previous round's conversation (`round_session`), only what changed is sent:
`state_delta(old, new)` is the ordered change list and `apply_state_delta(old, changes)`
rebuilds `new` from it exactly. The second function is the contract of the first: a change
list that does not rebuild the new payload is never sent (the caller falls back to the whole
payload), so the state the model reads is always the state the host validates against.

A change is one JSON object:

* `{"op": "set", "path": [...], "value": V}`: the value at `path` is now `V` (a new or
  replaced object field, a replaced list, or a replaced list item).
* `{"op": "remove", "path": [...]}`: the object field or list item at `path` is gone.
* `{"op": "append", "path": [...], "items": [...]}`: `items` were added, in order, at the
  end of the list at `path`.
* `{"op": "splice", "path": [...], "at": N, "removed": K, "items": [...]}`: in the list at
  `path`, the `K` items starting at 0-based position `N` were replaced by `items`.

A path segment is an object key (a string) or, for an item of a list of records, a one-entry
object naming the item by its identity field, for example `{"intent_id": "I-7"}`. A record
that has an identity is always addressed by it. `splice` is used only for lists whose items
have none (or were reordered); its changes for one list are emitted from the highest position
down, so each position still counts from the list as it was before the update.
"""

from __future__ import annotations

import copy
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from difflib import SequenceMatcher
from typing import Any

Change = dict[str, Any]
_Path = tuple[Any, ...]
_MAX_IDENTITY_CHARS = 120


class DeltaError(ValueError):
    """A change list does not apply to the payload it was given."""


def state_delta(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[Change]:
    """Changes that turn `old` into `new`; empty when they are equal.

    Lists change only by appended items, by per-record changes when every item carries a
    unique identity field (`id` or `*_id`) and the surviving items keep their order, or as a
    whole. A subtree whose changes would be longer than the subtree is replaced as a whole.
    """
    changes: list[Change] = []
    _diff_object(old, new, (), changes)
    return changes


def apply_state_delta(old: Mapping[str, Any], changes: Sequence[Mapping[str, Any]]) -> Any:
    """A copy of `old` with `changes` applied in order. Raises DeltaError on a bad change."""
    state = copy.deepcopy(dict(old))
    for change in changes:
        path = change.get("path")
        if not isinstance(path, list) or not path:
            raise DeltaError("a change needs a non-empty path")
        op = change.get("op")
        if op in ("append", "splice"):
            target = _resolve(state, path)
            items = change.get("items")
            if not isinstance(target, list) or not isinstance(items, list):
                raise DeltaError(f"{op} needs a list target and a list of items")
            at, removed = (
                (change.get("at"), change.get("removed")) if op == "splice"
                else (len(target), 0)
            )
            if type(at) is not int or type(removed) is not int or not (
                0 <= at <= at + removed <= len(target)
            ):
                raise DeltaError("splice is outside the list")
            target[at : at + removed] = copy.deepcopy(items)
            continue
        parent, last = _resolve(state, path[:-1]), path[-1]
        if isinstance(last, str) and isinstance(parent, dict):
            if op == "set":
                parent[last] = copy.deepcopy(change.get("value"))
            elif op == "remove" and last in parent:
                del parent[last]
            else:
                raise DeltaError(f"cannot {op!r} field {last!r}")
        elif isinstance(last, dict) and isinstance(parent, list):
            index = _item_index(parent, last)
            if op == "set":
                parent[index] = copy.deepcopy(change.get("value"))
            elif op == "remove":
                del parent[index]
            else:
                raise DeltaError(f"cannot {op!r} a list item")
        else:
            raise DeltaError("path does not match the payload shape")
    return state


def marked_values(value: Any, marker: str) -> Counter[str]:
    """How often each value of a field whose name contains `marker` occurs in `value`.

    A field is found at any depth, through objects and lists. Its value counts as one entry,
    or, when it is a list, as one entry per item, so adding an item removes nothing. Entries
    are compared by content and field name, never by position: an item that another item
    replaced in the same list slot is missing from the result for the new payload.
    `old - new` of two results is what the new payload no longer carries.
    """
    found: Counter[str] = Counter()
    if isinstance(value, dict):
        for key, item in value.items():
            if marker in key:
                units = item if isinstance(item, list) else [item]
                found.update(
                    json.dumps([key, unit], ensure_ascii=False, sort_keys=True) for unit in units
                )
            found.update(marked_values(item, marker))
    elif isinstance(value, list):
        for item in value:
            found.update(marked_values(item, marker))
    return found


def _resolve(state: Any, path: Sequence[Any]) -> Any:
    for segment in path:
        if isinstance(segment, str) and isinstance(state, dict) and segment in state:
            state = state[segment]
        elif isinstance(segment, dict) and isinstance(state, list):
            state = state[_item_index(state, segment)]
        else:
            raise DeltaError("path does not match the payload shape")
    return state


def _item_index(items: list[Any], selector: Mapping[str, Any]) -> int:
    if len(selector) != 1:
        raise DeltaError("a list item selector names exactly one identity field")
    ((key, value),) = selector.items()
    found = [
        index for index, item in enumerate(items)
        if isinstance(item, dict) and key in item and same_json(item[key], value)
    ]
    if len(found) != 1:
        raise DeltaError(f"no single list item has {key}={value!r}")
    return found[0]


def same_json(left: Any, right: Any) -> bool:
    """JSON equality: `1`, `1.0` and `True` differ, object key order does not matter."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_json(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(map(same_json, left, right))
    return bool(left == right)


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _diff(old: Any, new: Any, path: _Path, out: list[Change]) -> None:
    """Append the changes for one non-root value, or one `set` when that is shorter."""
    if same_json(old, new):
        return
    changes: list[Change] | None = None
    if isinstance(old, dict) and isinstance(new, dict):
        changes = []
        _diff_object(old, new, path, changes)
    elif isinstance(old, list) and isinstance(new, list):
        changes = _diff_list(old, new, path)
    whole: Change = {"op": "set", "path": list(path), "value": new}
    if changes is None or _size(changes) >= _size(whole):
        out.append(whole)
    else:
        out.extend(changes)


def _diff_object(
    old: Mapping[str, Any], new: Mapping[str, Any], path: _Path, out: list[Change]
) -> None:
    out.extend({"op": "remove", "path": [*path, key]} for key in old if key not in new)
    for key, value in new.items():
        if key not in old:
            out.append({"op": "set", "path": [*path, key], "value": value})
        else:
            _diff(old[key], value, (*path, key), out)


def _diff_list(old: list[Any], new: list[Any], path: _Path) -> list[Change] | None:
    """Changes for a list: appended items, per-record changes, or positional splices."""
    if len(new) > len(old) and all(map(same_json, old, new)):
        return [{"op": "append", "path": list(path), "items": new[len(old):]}]
    key = _identity_key(old, new)
    records = None if key is None else _diff_records(old, new, key, path)
    return records if records is not None else _diff_sequence(old, new, path)


def _diff_sequence(old: list[Any], new: list[Any], path: _Path) -> list[Change]:
    def canonical(item: Any) -> str:
        return json.dumps(item, ensure_ascii=False, sort_keys=True)

    matcher = SequenceMatcher(None, [*map(canonical, old)], [*map(canonical, new)], False)
    edits = [code for code in matcher.get_opcodes() if code[0] != "equal"]
    changes: list[Change] = []
    tail = None
    if edits and edits[-1][0] == "insert" and edits[-1][1] == len(old):
        tail = edits.pop()
    for _tag, start, end, new_start, new_end in reversed(edits):
        changes.append({
            "op": "splice", "path": list(path), "at": start, "removed": end - start,
            "items": new[new_start:new_end],
        })
    if tail is not None:
        changes.append({"op": "append", "path": list(path), "items": new[tail[3]:tail[4]]})
    return changes


def _diff_records(
    old: list[Any], new: list[Any], key: str, path: _Path
) -> list[Change] | None:
    """Per-record changes when the surviving records keep their order, else None."""
    before = {_identity(item[key]): item for item in old}
    after = [_identity(item[key]) for item in new]
    kept = [identity for identity in after if identity in before]
    present = set(after)
    if kept != [identity for identity in before if identity in present]:
        return None  # surviving records were reordered
    if any(identity in before for identity in after[len(kept):]):
        return None  # a new record sits before a surviving one
    changes: list[Change] = [
        {"op": "remove", "path": [*path, {key: item[key]}]}
        for identity, item in before.items() if identity not in present
    ]
    for item in new[: len(kept)]:
        _diff(before[_identity(item[key])], item, (*path, {key: item[key]}), changes)
    if len(new) > len(kept):
        changes.append({"op": "append", "path": list(path), "items": new[len(kept):]})
    return changes


def _identity(value: Any) -> tuple[type, Any]:
    return type(value), value


def _identity_key(old: list[Any], new: list[Any]) -> str | None:
    """The field that names each record of both lists uniquely, if there is one.

    An `id` / `*_id` field is preferred; otherwise the first field whose values are short
    scalars and unique (for example `round_index`).
    """
    items = [*old, *new]
    if not old or not all(isinstance(item, dict) for item in items):
        return None

    def names_records(key: str) -> bool:
        return all(
            key in item
            and type(item[key]) in (str, int)
            and len(str(item[key])) <= _MAX_IDENTITY_CHARS
            for item in items
        ) and all(
            len({_identity(item[key]) for item in side}) == len(side) for side in (old, new)
        )

    keys = sorted(items[0], key=lambda key: not (key == "id" or key.endswith("_id")))
    return next((key for key in keys if names_records(key)), None)
