import importlib.util
from pathlib import Path


def _module():
    path = Path(__file__).parents[1] / "examples" / "start_labbit_certificate_helper.py"
    spec = importlib.util.spec_from_file_location("certificate_helper", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_status_response_requires_matching_nonce_and_service():
    helper = _module()
    document = {
        "service": "LabbitSign",
        "protocol": 1,
        "running": True,
        "nonce": "expected",
        "version": "1.0.0",
    }

    assert helper._ready(document, "expected") is True
    assert helper._ready(document, "different") is False
    assert helper._ready({**document, "service": "other"}, "expected") is False


def test_status_url_uses_loopback_and_nonce():
    helper = _module()
    assert helper._status_url("abc") == "http://127.0.0.1:18443/status?nonce=abc"
