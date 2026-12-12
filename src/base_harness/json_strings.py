"""String traversal for already decoded JSON documents."""

from collections.abc import Iterator, Mapping


def iter_json_strings(document: object) -> Iterator[str]:
    """Yield each string, including object keys and a string at the root."""
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, Mapping):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
