# 문서 안내
작성 일시: 2026-11-23 14:22 KST (UTC+09:00)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 이 저장소의 문서를 찾는 기여자와 운영자를 위한 안내입니다. 핵심은 "지금 하려는 일"에서 출발해 알맞은 문서로 바로 가는 것입니다.

처음 저장소에 들어왔다면 [현재 동작과 API](#현재-동작과-api) 표에서 시작합니다. 실행을 직접 돌려 보려면 [서버 API](api/server.md)와 [백엔드 예제](api/backend-example.md)를 먼저 읽습니다. 문서를 쓰거나 고칠 사람은 [문서 작성 규칙](AGENTS.md)을 먼저 확인합니다.

## 이 문서에서 쓰는 말

- **마스킹**: 비밀번호·토큰·쿠키 같은 비밀값을 `[masked]` 같은 표시로 바꾸는 일입니다.
- **리비전**: `run.sqlite3`에 번호를 붙여 게시한 보고서 버전입니다. 번호는 `0`부터 올라갑니다.
- **보관본**: 실행이 끝난 뒤 `run.sqlite3`에 남은 공개 기록, 또는 그 사본입니다.
- **인텐트 그래프**: 목표, 인텐트(플래너가 맡긴 작업 주문), 워커(그 일을 실제로 실행하는 주체)와 그 관계를 그린 그림입니다.
- **워커 프로필**: 워커에게 어떤 도구와 스킬을, 어떤 한도로 허용할지 정한 JSON 설정입니다.

## 현재 동작과 API

| 알고 싶은 내용 | 먼저 읽을 문서 |
|---|---|
| 실행을 시작하고 결과를 조회하는 방법 | [서버 API](api/server.md) · [백엔드 예제](api/backend-example.md) |
| 브라우저에서 보고서·활동·마스킹된 트래픽·인텐트 그래프를 조회하는 방법 | [Artex 실행 조회 UI 사용법](artex-ui.md) |
| 플래너가 작업을 배정하고 실행을 멈추는 조건 | [플래너](runtime/planner.md) · [실행 한도](runtime/execution-limits.md) · [워커 프로필](runtime/general-worker-profile.md) |
| 거래를 기록하고 보고서에서 검증하는 주체 | [트래픽 저장소](api/traffic.md) · [보고서](api/reporter.md) |
| 플래너가 문서 요약과 비교를 워커에게 맡기는 방법, JSON으로 그 워커만 쓰는 도구를 추가하는 방법 | [프로필 선택과 실행 권한](runtime/general-worker-profile.md#플래너의-선택과-워커의-실행-권한) |
| `run.sqlite3`를 다른 위치로 복사해 게시된 보고서와 이벤트를 조회하는 방법 | [보관·백업 계약](engineering/portable-run-storage.md) · [읽기 전용 CLI](api/run-db-cli.md) |
| 외부 구성요소를 연결하는 방법 | [어댑터](runtime/adapters.md) · [후처리](runtime/postprocess.md) |
| 테스트를 추가·통합·제거할지 판단하는 기준 | [현행 테스트 전략](engineering/test-strategy.md) |
| macOS·Windows에서 실행할 수 있는 범위와 Mac UI 로딩 문제 확인 | [macOS·Windows 호환성 조사](engineering/macos-windows-compatibility.md) |

## XSS 문서

- 판정 결과를 해석할 때: [판정 근거 기준](xss/xss-verdict-criteria.md) · [스캐너 변경 기록](xss/xss-scanner-upgrades.md)
- 실행 흐름을 확인할 때: [반복 실행 목표](xss/xss-iterative-objectives.md) · [연결 탐색](xss/xss-linked-exploration.md) · [프록시 세션](xss/xss-proxy-session.md) · [성능 측정](xss/xss-performance.md)

## 증거 관리

| 찾는 내용 | 시작 문서 |
|---|---|
| 구현 순서·API·UML·인수 기준 | [종합 로드맵](evidence-management/evidence-improvement-roadmap.md) |
| 2B 단계에서 만든 보고서 리비전(번호가 붙은 판)을 직접 조회 | [2B 구현 기록](evidence-management/verification/evidence-stage2b-revision-read-results.md) |
| 단계 3에서 리비전을 지정해 JSON·ZIP으로 내보내기 | [구현·인수 시험 결과](evidence-management/verification/evidence-stage3-revision-export-results.md) · [입력 상한·게시 복구 시험](evidence-management/verification/evidence-stage3-export-limits-results.md) |
| 사용자가 명시적으로 제출한 원본을 따로 보관하고 검토자가 조회 | [사용법·권한 경계·검증 결과](evidence-management/verification/original-preservation-results.md) |
| 설계 배경 | [플래너 목표와 증거 추적](evidence-management/background/planner-objective-and-session-goals.md) |
| 에이전트별 독립안과 상호 평가 | [proposals/](evidence-management/proposals/) |
| 단계별 구현 검토·수정 결과 | [verification/](evidence-management/verification/) |
| 병합·배포를 보류한 사유 | [종합 결정](evidence-management/release-decisions/evidence-blocker-decision.md) |
| SQLite I/O·사본 공유·보관 | [I/O 분석 보고서](evidence-management/sqlite-io/sqlite-audit-io-report.md) |

기여자는 새 증거 관리 초안과 검토 기록을 같은 주제의 하위 폴더에 둡니다. API나 동작 계약을 바꾸면 해당 가이드와 로드맵이 최신 기록을 가리키도록 연결합니다.

## 설계 이력과 검토 자료

- [문서 보관함](archive/README.md): 특정 리비전의 테스트 조사표, 완료된 개선 계획, 이전 전략과 검증 결과를 찾는다.

- [설계 결함과 버그 기록](reviews/defect-register.md): 실행 종료, 입력 계약, 증거 연결, 정보 공개, 저장소, 테스트 문제를 주제별로 찾고 각 주제 안에서 수정 경과를 확인한다.

- [공통 통합 계약](engineering/day4-integration-contract.md) · [반복 엔진 구현 기록](reviews/iterative-engine-report.md) · [백엔드 구현 검토](reviews/backend-implementation-review.md)
- [에이전트 런타임 비교](reviews/agent-runtime-comparison.md)의 관찰 자료는 [evidence/agent-runtime/](reviews/evidence/agent-runtime/)에 있다. 증거 관리 기능 자체의 설계·검증 기록은 [evidence-management/](evidence-management/)에 있다.
- [diagrams/](evidence-management/diagrams/)에는 설계도 원본과 렌더링 결과를, [patches/](evidence-management/patches/)에는 검토 당시의 패치 사본을 보관한다.
