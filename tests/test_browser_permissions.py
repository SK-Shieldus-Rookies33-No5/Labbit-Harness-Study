"""Loopback permission is scoped to runs that explicitly allow a local companion."""

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.browser_permissions import grant_scoped_loopback_access


class Context:
    def __init__(self):
        self.grants = []

    def grant_permissions(self, permissions, *, origin):
        self.grants.append((permissions, origin))


def test_grant_only_when_loopback_is_in_scope():
    context = Context()
    origin = "https://bank.test"
    grant_scoped_loopback_access(context, PolicyConfig(allowed_hosts=("bank.test",)), origin)
    assert context.grants == []
    grant_scoped_loopback_access(
        context, PolicyConfig(allowed_hosts=("bank.test", "127.0.0.1")), origin
    )
    assert context.grants == [(["local-network-access"], origin)]
