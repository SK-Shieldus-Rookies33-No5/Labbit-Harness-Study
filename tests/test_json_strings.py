"""Fixed examples for traversal after JSON decoding."""

import json

from base_harness.json_strings import iter_json_strings


def test_root_string_is_one_value() -> None:
    assert list(iter_json_strings(json.loads(r'"one \"quoted\" value"'))) == ['one "quoted" value']


def test_nested_keys_and_values_are_separate_and_repeats_survive() -> None:
    document = json.loads(r'{"\u006bey": ["same", {"inner": "same"}, "", 1, null, false]}')
    assert sorted(iter_json_strings(document)) == ["", "inner", "key", "same", "same"]
