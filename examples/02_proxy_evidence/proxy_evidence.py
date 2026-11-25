"""예제 2 — 포워드 프록시 캡처 → 영구 저장소 검색 → 불변 증거 스냅샷.

`HttpForwardProxy` 를 직접 띄우고(이 예제의 주제), 사용자가 준 `--target` 으로 요청을 프록시
경유로 보낸 뒤, 마스킹되어 저장된 트래픽을 `TrafficStore` 에서 검색하고 `TrafficReporter` 로
증거 스냅샷을 만든다.

준비: **권한이 있는 평문 http:// 대상**. 이 예제는 평문 HTTP 캡처를 다룬다.
실행:  uv run python examples/02_proxy_evidence/proxy_evidence.py \
           --target http://127.0.0.1:8000/path \
           [--header "Authorization: Bearer ..."] [--out-dir DIR]
"""

from __future__ import annotations

import argparse
import socket
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.traffic import HttpForwardProxy, ProxyConfig, TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    ScopeSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

INTENT_ID, WORKER_ID, TX_ID = "probe", "worker-1", "tx-1"


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--target", required=True, help="요청할 평문 http:// URL (권한 있는 대상)")
    p.add_argument(
        "--allowed-host", action="append", help="프록시 허용 호스트[:포트] (기본: --target)"
    )
    p.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'Name: value'",
        help="요청 헤더(반복 가능). 민감 헤더는 저장 시 마스킹된다",
    )
    p.add_argument("--timeout", type=float, default=10.0, help="업스트림·클라이언트 타임아웃(초)")
    p.add_argument("--out-dir", type=Path, default=Path("runs/examples/proxy_evidence"))
    args = p.parse_args(argv)
    if urlsplit(args.target).scheme != "http" or not urlsplit(args.target).hostname:
        p.error("--target must be a plain http:// URL for this example")
    if args.timeout <= 0:
        p.error("--timeout must be > 0")
    if any(":" not in h for h in args.header):
        p.error("--header must look like 'Name: value'")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    run_id = f"proxy-evidence-{uuid4().hex[:8]}"  # 같은 --out-dir 로 다시 실행해도 충돌하지 않는다
    parts = urlsplit(args.target)
    authority = parts.netloc
    headers = {k.strip(): v.strip() for k, v in (h.split(":", 1) for h in args.header)}
    headers["X-Harness-Transaction-Id"] = TX_ID  # 프록시가 이 값을 transaction_id 로 쓴다
    args.out_dir.mkdir(parents=True, exist_ok=True)
    cfg = ProxyConfig(
        upstream_timeout_s=args.timeout,
        client_timeout_s=args.timeout,
        max_request_duration_s=args.timeout * 2,
        max_total_requests=20,
    )

    with (
        TrafficStore(args.out_dir / "report" / run_id / "run.sqlite3") as store,
        HttpForwardProxy(
            store,
            allowed_hosts=args.allowed_host or [authority],
            run_id=run_id,
            intent_id=INTENT_ID,
            worker_run_id=WORKER_ID,
            config=cfg,
        ) as proxy,
    ):
        print(f"proxy: {proxy.proxy_url} (loopback bind, allowed: {proxy.allowed_hosts})")
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=args.timeout) as client:
            response = client.get(args.target, headers=headers)
        print(f"client -> proxy -> target: HTTP {response.status_code}")

        # 영구 검색: 저장된 것은 마스킹된 사본이고, source 가 출처(provenance)를 말해 준다.
        entries = store.search(run_id=run_id, source="proxy")
        print(f"captured entries: {len(entries)}")
        for e in entries:
            masked = [(h["name"], h["value"]) for h in e.masked_record["request"]["headers"]]
            print(
                f"  seq={e.seq} tx={e.transaction_id} source={e.source} {e.method} {e.url} "
                f"-> {e.status_code}\n  stored request headers: {masked}"
            )
        if not entries:
            print("nothing captured (request blocked or upstream failed)")
            return 1

        # 불변 증거 스냅샷. 최소 EngineRunResult 는 리포터 API 를 부르려고 손으로 만든 컨테이너다.
        finding = Finding(
            check="example-evidence",
            verdict=Verdict.REVIEW,
            title="Captured via proxy",
            target=args.target,
            rationale="Observed through the capturing proxy.",
        )
        vuln = VulnerabilityRecord(
            "vuln-1", run_id, INTENT_ID, WORKER_ID, finding, VulnerabilityStatus.REVIEW
        )
        scope = ScopeSpec(allowed_hosts=(authority,), target_urls=(args.target,))
        result = EngineRunResult(
            run_id=run_id,
            objective=ObjectiveSpec("proxy evidence example", scope=scope),
            status=RunLifecycleStatus.COMPLETED,
            stop_reason=EngineStopReason.PLANNER_COMPLETED,
            state=ExplorationState(run_id=run_id),
            vulnerabilities=(vuln,),
        )
        spec = EvidenceBindingSpec(
            TX_ID, WORKER_ID, INTENT_ID, field="/response/status", quote=str(response.status_code)
        )
        revision = TrafficReporter(store).verify_and_bind(
            result,
            bindings_by_vulnerability={"vuln-1": [spec]},
            auto_discover=False,
            out_dir=args.out_dir / "report" / run_id,
            note="proxy evidence example",
        )
        for b in revision.binding_outcomes:
            print(f"binding: accepted={b.accepted} {b.reason_code} snapshot={b.snapshot_id}")
        snap = revision.result.evidence_snapshots[0]
        print(f"snapshot {snap.snapshot_id}: frozen dataclass, read-only masked_transaction")
        print(f"report revision {revision.revision}: {revision.result.reports['run_db']}")

        # 범위 밖 HTTPS CONNECT 확인: 허용 호스트 검사에서 거절되어 외부로 나가지 않는다.
        with socket.create_connection(proxy.address, timeout=args.timeout) as sock:
            sock.sendall(
                b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"
            )
            print("CONNECT ->", sock.recv(4096).decode("latin-1").splitlines()[0])
    print(f"traffic db: {args.out_dir / 'report' / run_id / 'run.sqlite3'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
