from base_harness.config import ToolLimits
from base_harness.model import ScriptedClient
from base_harness.tools import (
    BrowserCredentialStore,
    BrowserObservationError,
    BrowserObservationStore,
)
from base_harness.tools.browser_agent import _click, _Element, _reveal_password_login
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore


class _Locator:
    def __init__(self):
        self.clicks = 0

    def click(self):
        self.clicks += 1


class _Page:
    url = "https://app.example/items"


class _DynamicLocator:
    def __init__(self, page, kind):
        self.page = page
        self.kind = kind

    @property
    def first(self):
        return self

    def count(self):
        if self.kind == "password":
            return int(self.page.password_mode)
        return 1

    def click(self):
        self.page.password_mode = True


class _TabbedLoginPage:
    def __init__(self):
        self.password_mode = False
        self.waited = 0

    def locator(self, selector):
        kind = "password" if selector == 'input[type="password"]:visible' else "mode"
        return _DynamicLocator(self, kind)

    def wait_for_timeout(self, milliseconds):
        self.waited = milliseconds


def _element(text, *, method="", action="", href=""):
    locator = _Locator()
    return (
        _Element(0, locator, "button", text, href, method, action),
        locator,
    )


def test_autonomous_browser_tool_is_opt_in_and_uses_credential_reference():
    observations = BrowserObservationStore()
    credentials = BrowserCredentialStore()
    tools = default_tools(
        TransactionStore(),
        ToolLimits(),
        browser_store=observations,
        browser_credentials=credentials,
        browser_model=ScriptedClient([]),
    )

    tool = next(item for item in tools if item.name == "browser_autonomous_observe")
    assert tool.url_params == ("origin", "start_url")
    assert tool.path_params == ("output_path",)
    assert "credential_id" in tool.parameters["properties"]
    assert "allow_local_network" in tool.parameters["properties"]
    assert "password" not in tool.parameters["properties"]


def test_browser_credential_store_clears_secrets():
    store = BrowserCredentialStore()
    store.register("owner", login_id="alice", password="secret")
    credential = store.get("owner")

    store.clear()

    assert (credential.login_id, credential.password) == ("", "")
    try:
        store.get("owner")
    except BrowserObservationError as exc:
        assert "unknown browser credential id" in str(exc)
    else:
        raise AssertionError("cleared credential remained addressable")


def test_password_login_tab_is_selected_before_form_detection():
    page = _TabbedLoginPage()

    password = _reveal_password_login(page)

    assert page.password_mode is True
    assert page.waited == 300
    assert password.count() == 1


def test_read_click_does_not_need_approval():
    element, locator = _element("상세 조회", href="https://app.example/items/1")

    outcome = _click(_Page(), element, "https://app.example", None, set())

    assert outcome.startswith("clicked")
    assert locator.clicks == 1


def test_potential_write_requires_exact_user_approval():
    element, locator = _element(
        "프로필 저장",
        method="PATCH",
        action="https://app.example/api/profile/1",
    )
    requests = []
    reviews = []

    denied = _click(
        _Page(),
        element,
        "https://app.example",
        lambda request: requests.append(request) or False,
        set(),
        reviews,
    )
    allowed = _click(
        _Page(),
        element,
        "https://app.example",
        lambda request: requests.append(request) or True,
        set(),
    )

    assert "declined" in denied
    assert "사용자가 쓰기 실행을 거부함" in reviews[0]
    assert locator.clicks == 1
    assert requests[0].method == "PATCH"
    assert requests[0].url == "https://app.example/api/profile/1"
    assert requests[0].max_calls == 1
    assert allowed.startswith("clicked")


def test_high_risk_action_is_blocked_even_without_prompt():
    element, locator = _element(
        "주문 삭제",
        method="DELETE",
        action="https://app.example/api/orders/1",
    )

    reviews = []
    outcome = _click(
        _Page(), element, "https://app.example", lambda request: True, set(), reviews
    )

    assert "never automated" in outcome
    assert locator.clicks == 0
    assert "복구 불명확" in reviews[0]
