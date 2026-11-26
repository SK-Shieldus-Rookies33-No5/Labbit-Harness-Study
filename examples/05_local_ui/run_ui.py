"""Start the single-user, loopback-only Harness control page.

Run from the repository root::

    PYTHONPATH=src .venv/bin/python examples/05_local_ui/run_ui.py \
        --allowed-host lab.eqst.co.kr:8083

The selected provider can change for each run. The OpenAI key can be provided
through the local UI and remains in server memory only.
Target hosts must be explicitly added with ``--allowed-host`` when they are not local.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import threading
import webbrowser
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

from base_harness.app import Harness
from base_harness.config import HarnessConfig, load_model_config
from base_harness.errors import ConfigError
from base_harness.model import OpenAICompatClient
from base_harness.server import LocalApprovalBroker, LocalRunServer, ProviderChoice, ServerConfig
from base_harness.server.session_capture import LocalSessionCaptureBroker
from base_harness.tools.builtin.xss.browser_runtime import playwright_browser_observer

_LOCAL_HOSTS = ("127.0.0.1", "localhost")
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_PROVIDER_ID = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
_ROOT = Path(__file__).resolve().parents[2]
_BUILTIN_PROVIDERS = (
    (
        "openai", "OpenAI API · GPT-6 Luna",
        "Responses API. OPENAI_API_KEY가 설정되면 사용 가능합니다.", "openai",
        _ROOT / "providers/openai-gpt-6-luna.json",
    ),
    (
        "local", "로컬 API · LM Studio",
        "모델 ID는 provider 파일에서 설정하세요. 서버 연결 상태는 실행 시 확인합니다.", "local",
        _ROOT / "providers/local-openai-compatible.json",
    ),
    (
        "basalt", "Basalt API",
        "BASALT_API_KEY가 설정되면 사용 가능합니다.", "remote",
        _ROOT / "providers/basalt.json",
    ),
    (
        "spark", "Spark vLLM API",
        "기존 사내 OpenAI 호환 서버 설정을 사용합니다.", "remote",
        _ROOT / "providers/spark-vllm-27b.json",
    ),
)


def _observe_xss_browser(request):
    """Opt-in only; the Harness supplies this run's confined browser policy."""
    return playwright_browser_observer(request)


def _model_client(config: HarnessConfig) -> OpenAICompatClient:
    """Keep the UI provider compatible with the Harness model audit setting."""
    return OpenAICompatClient(
        config.model, capture_transport=config.capture_model_exchanges
    )


def _allowed_host(value: str) -> str:
    """Accept one exact host with an optional port, never a pattern or URL."""
    if (
        not value
        or value != value.strip()
        or any(
            char in value for char in ("*", "/", "?", "#", "@", "\\", " ", "\t", "\n")
        )
        or "://" in value
        or value.endswith(":")
    ):
        raise argparse.ArgumentTypeError("호스트는 HOST 또는 HOST:PORT 형식이어야 합니다")
    try:
        parsed = urlsplit(f"//{value}")
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("호스트 또는 포트 형식이 올바르지 않습니다") from exc
    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or port == 0
    ):
        raise argparse.ArgumentTypeError("호스트는 HOST 또는 HOST:PORT 형식이어야 합니다")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(not _DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise argparse.ArgumentTypeError("호스트 이름이 올바르지 않습니다") from None
    normalized_host = f"[{host.lower()}]" if ":" in host else host.lower()
    return f"{normalized_host}:{port}" if port is not None else normalized_host


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("포트는 0~65535 사이의 정수여야 합니다") from exc
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("포트는 0~65535 사이의 정수여야 합니다")
    return port


def _provider_entry(value: str) -> tuple[str, Path]:
    provider_id, separator, path = value.partition("=")
    if not separator or not _PROVIDER_ID.fullmatch(provider_id) or not path.strip():
        raise argparse.ArgumentTypeError("추가 API는 ID=FILE 형식이어야 합니다")
    return provider_id, Path(path)


def _configured_providers(
    selected_file: str | None,
    additional: list[tuple[str, Path]],
    env: dict[str, str],
) -> tuple[tuple[ProviderChoice, ...], dict[str, HarnessConfig], str]:
    entries = list(_BUILTIN_PROVIDERS)
    selected_path = Path(selected_file).resolve() if selected_file else None
    builtin_paths = {path.resolve(): provider_id for provider_id, *_, path in entries}
    selected_id = builtin_paths.get(selected_path) if selected_path else None
    if selected_path is not None and selected_id is None:
        selected_id = "custom"
        entries.append(
            (
                "custom", "추가 API", "선택한 provider 파일의 OpenAI 호환 API",
                "custom", selected_path,
            )
        )
    for provider_id, path in additional:
        if provider_id in {entry[0] for entry in entries}:
            raise ConfigError(f"duplicate provider ID: {provider_id}")
        entries.append((provider_id, provider_id, "추가한 OpenAI 호환 API", "custom", path))

    choices: list[ProviderChoice] = []
    configs: dict[str, HarnessConfig] = {}
    for provider_id, label, description, kind, path in entries:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            key_env = document["api_key_env"]
            if not isinstance(key_env, str):
                raise ValueError("invalid api_key_env")
            validation_env = dict(env)
            validation_env[key_env] = validation_env.get(key_env) or "validation-only"
            validated = load_model_config(path, validation_env)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
            raise ConfigError(f"provider {provider_id!r} configuration is invalid") from exc
        effective_env = dict(env)
        if provider_id == "local" and not effective_env.get(key_env):
            # The bundled loopback sample is for keyless OpenAI-compatible servers.
            effective_env[key_env] = "local"
        available = bool(effective_env.get(key_env, "").strip())
        if available:
            configs[provider_id] = HarnessConfig.from_env(
                env=effective_env, provider_file=path
            )
        choices.append(
            ProviderChoice(
                id=provider_id, label=label, description=description,
                available=available, model=validated.model, kind=kind,
            )
        )
    default_id = selected_id if selected_id in configs else next(iter(configs), "")
    if not default_id:
        raise ConfigError("no configured provider is available")
    return tuple(choices), configs, default_id


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LABBIT 점검 화면을 로컬에서 시작합니다")
    parser.add_argument(
        "--provider-file",
        help="처음 선택할 provider-1 JSON 파일 (화면에서 실행마다 변경 가능)",
    )
    parser.add_argument(
        "--provider", action="append", type=_provider_entry, default=[], metavar="ID=FILE",
        help="추가 OpenAI 호환 API provider 파일 (반복 가능)",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        type=_allowed_host,
        default=[],
        metavar="HOST[:PORT]",
        help="점검할 정확한 호스트를 추가합니다 (반복 가능)",
    )
    parser.add_argument("--port", type=_port, default=0, help="로컬 화면 포트 (기본: 자동)")
    parser.add_argument(
        "--use-proxy",
        action="store_true",
        help="각 실행의 HTTP 도구 트래픽을 하네스 프록시로 기록 (로그인 쿠키 수집은 별도)",
    )
    parser.add_argument(
        "--out-dir", type=Path, default=Path("runs/local-ui"), help="실행 기록 폴더"
    )
    parser.add_argument("--no-open", action="store_true", help="브라우저를 자동으로 열지 않음")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    manager = None
    server = None
    approval_broker = None
    session_capture_broker = None
    try:
        load_dotenv()
        selected_file = args.provider_file or os.environ.get("LLM_PROVIDER_FILE")
        choices, configs, default_id = _configured_providers(
            selected_file, args.provider, dict(os.environ)
        )
        config = configs[default_id]
        models = {
            provider_id: _model_client(item)
            for provider_id, item in configs.items()
        }
        allowed_hosts = tuple(dict.fromkeys((*_LOCAL_HOSTS, *args.allowed_host)))
        config = replace(config, policy=replace(config.policy, allowed_hosts=allowed_hosts))

        def model_resolver(spec):
            provider_id = spec.metadata.get("_ui_provider_id", default_id)
            try:
                return models[provider_id]
            except KeyError:
                raise ConfigError("selected provider is unavailable") from None

        def configure_openai_key(api_key: str | None) -> None:
            if api_key is None:
                models.pop("openai", None)
                return
            openai_config = HarnessConfig.from_env(
                env={"OPENAI_API_KEY": api_key},
                provider_file=_ROOT / "providers/openai-gpt-6-luna.json",
            )
            models["openai"] = _model_client(openai_config)

        approval_broker = LocalApprovalBroker()
        session_capture_broker = LocalSessionCaptureBroker()
        manager = Harness(
            config,
            model=models[default_id],
            use_http_proxy=args.use_proxy,
            xss_browser_observer=_observe_xss_browser,
        ).create_manager(
            out_dir=args.out_dir,
            max_concurrent_runs=1,
            permission_reviewer=approval_broker.review,
            permission_approval_mode="interactive",
            model_resolver=model_resolver,
        )
        server = LocalRunServer(
            manager,
            ServerConfig(host="127.0.0.1", port=args.port),
            approval_broker=approval_broker,
            providers=choices,
            default_provider_id=default_id,
            provider_key_configurer=configure_openai_key,
            session_capture_broker=session_capture_broker,
            session_capture_policy=config.policy,
        ).start()
        ui_url = f"{server.url}/ui"
        print(f"LABBIT 점검 화면: {ui_url}", flush=True)
        default_label = next(item.label for item in choices if item.id == default_id)
        print(f"기본 API: {default_label}", flush=True)
        print("점검 대상은 실행 전 화면에서 다시 지정하세요. 종료: Ctrl-C", flush=True)
        if args.use_proxy:
            print(
                "하네스 HTTP 트래픽 프록시가 실행별로 켜집니다. "
                "로그인 세션 연결은 화면의 전용 로그인 창에서 진행합니다.",
                flush=True,
            )
        print("HTTP 요청은 화면에서 범위를 확인하고 승인하면 실행됩니다.", flush=True)
        if not args.no_open:
            try:
                opened = webbrowser.open(ui_url)
            except OSError:
                opened = False
            if not opened:
                print("브라우저를 자동으로 열지 못했습니다. 위 주소를 직접 여세요.", flush=True)
        threading.Event().wait()
    except ConfigError as exc:
        missing_key = re.search(
            r"environment variable '([A-Z_][A-Z0-9_]*)' named by api_key_env "
            r"is missing or empty\Z",
            str(exc),
        )
        if missing_key:
            print(
                f"설정 오류: {missing_key.group(1)} 환경 변수가 비어 있습니다. "
                "키 값을 현재 터미널 환경에 설정한 뒤 다시 실행하세요."
            )
        else:
            print("설정 오류: provider 파일과 환경 변수 설정을 확인하세요. 값은 출력하지 않습니다.")
        return 2
    except OSError as exc:
        print(f"로컬 화면을 시작하지 못했습니다: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\nLABBIT 점검 화면을 종료합니다.", flush=True)
    finally:
        if approval_broker is not None:
            approval_broker.close()
        if server is not None:
            server.close()
        elif session_capture_broker is not None:
            session_capture_broker.close()
        if manager is not None:
            manager.shutdown(wait=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
