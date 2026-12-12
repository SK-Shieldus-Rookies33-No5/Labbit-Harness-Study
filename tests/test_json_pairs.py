import json

import pytest

from base_harness.config import _invalid_json_constant, _StrictJSONError, _unique_object
from base_harness.json_pairs import unique_object
from base_harness.run_plan import _no_duplicates, _reject_constant
from base_harness.server.api import _HttpApiError, _parse_json_object

NESTED = '{"outer":{"z":null,"a":2,"z":3,"a":4},"outer":0}'


def test_unique_object_keeps_order_and_raises_at_first_duplicate():
    assert list(unique_object([("z", 1), ("a", 2)], KeyError).items()) == [("z", 1), ("a", 2)]
    with pytest.raises(KeyError) as error:
        json.loads(NESTED, object_pairs_hook=lambda pairs: unique_object(pairs, KeyError))
    assert error.value.args == ("z",)


@pytest.mark.parametrize(
    "hook, constant, exception, duplicate, nonfinite",
    [
        (
            _unique_object,
            _invalid_json_constant,
            _StrictJSONError,
            "duplicate field 'z'",
            "non-finite number 'NaN' is not valid",
        ),
        (
            _no_duplicates,
            _reject_constant,
            ValueError,
            "duplicate key 'z'",
            "non-finite number NaN is not allowed",
        ),
    ],
)
def test_loader_errors(hook, constant, exception, duplicate, nonfinite):
    for raw, message in [(NESTED, duplicate), ('{"z":1,"z":NaN}', nonfinite)]:
        with pytest.raises(exception) as error:
            json.loads(raw, object_pairs_hook=hook, parse_constant=constant)
        assert type(error.value) is exception
        assert str(error.value) == message


def test_api_nested_duplicate_error():
    with pytest.raises(_HttpApiError) as error:
        _parse_json_object(NESTED.encode())
    assert (error.value.status, error.value.code, str(error.value)) == (
        400,
        "duplicate_json_key",
        "duplicate key: 'z'",
    )
