"""Ordered JSON object construction with caller-defined duplicate errors."""

from collections.abc import Callable, Iterable


def unique_object[T](
    pairs: Iterable[tuple[str, T]], duplicate_error: Callable[[str], Exception]
) -> dict[str, T]:
    result: dict[str, T] = {}
    for key, value in pairs:
        if key in result:
            raise duplicate_error(key)
        result[key] = value
    return result
