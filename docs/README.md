# 문서 안내
작성 일시: 2026-11-23 14:22 KST (UTC+09:00)
수정 일시: 2026-11-30 17:13 KST (UTC+09:00)

## 현재 동작과 API

| 알고 싶은 내용 | 먼저 읽을 문서 |
|---|---|
| 실행을 시작하고 결과를 조회하는 방법 | [서버 API](api/server.md) · [백엔드 예제](api/backend-example.md) |
| 브라우저에서 보고서·활동·마스킹 트래픽·인텐트 그래프 조회 | [Artex 실행 조회 UI 사용법](artex-ui.md) |
| 플래너가 작업을 배정하고 실행을 멈추는 조건 | [플래너](runtime/planner.md) · [실행 한도](runtime/execution-limits.md) · [워커 프로필](runtime/general-worker-profile.md) |
| 거래를 기록하고 보고서에서 검증하는 주체 | [트래픽 저장소](api/traffic.md) · [보고서](api/reporter.md) |
| 플래너가 문서 요약·비교를 위임하는 방법, JSON으로 워커 전용 도구 추가 | [프로필 선택과 실행 권한](runtime/general-worker-profile.md#플래너의-선택과-워커의-실행-권한) |
| `run.sqlite3`를 다른 위치로 복사해 게시된 보고서·이벤트 조회 | [보관·백업 계약](engineering/portable-run-storage.md) · [읽기 전용 CLI](api/run-db-cli.md) |
| 외부 구성요소 연결 | [어댑터](runtime/adapters.md) · [후처리](runtime/postprocess.md) |
| 테스트 추가·통합·제거를 판단하는 기준 | [현행 테스트 전략](engineering/test-strategy.md) |
| macOS·Windows에서 실행 가능한 범위와 Mac UI 로딩 문제 확인 | [macOS·Windows 호환성 조사](engineering/macos-windows-compatibility.md) |

## XSS 문서

- 판정 결과를 해석할 때: [판정 근거 기준](xss/xss-verdict-criteria.md) · [스캐너 변경 기록](xss/xss-scanner-upgrades.md)
- 실행 흐름을 확인할 때: [반복 실행 목표](xss/xss-iterative-objectives.md) · [연결 탐색](xss/xss-linked-exploration.md) · [프록시 세션](xss/xss-proxy-session.md) · [성능 측정](xss/xss-performance.md)

## 증거 관리

| 찾는 내용 | 시작 문서 |
|---|---|
| 구현 순서·API·UML·인수 기준 | [종합 로드맵](evidence-management/evidence-improvement-roadmap.md) |
| 2B 리비전 직접 조회 | [2B 구현 기록](evidence-management/verification/evidence-stage2b-revision-read-results.md) |
| 단계 3 리비전 지정 JSON·ZIP | [구현·인수 시험 결과](evidence-management/verification/evidence-stage3-revision-export-results.md) · [입력 상한·게시 복구 시험](evidence-management/verification/evidence-stage3-export-limits-results.md) |
| 명시 제출 원본의 별도 보관·검토자 조회 | [사용법·권한 경계·검증 결과](evidence-management/verification/original-preservation-results.md) |
| 설계 배경 | [플래너 목표와 증거 추적](evidence-management/background/planner-objective-and-session-goals.md) |
| 에이전트별 독립안과 상호 평가 | [proposals/](evidence-management/proposals/) |
| 단계별 구현 검토·수정 결과 | [verification/](evidence-management/verification/) |
| 병합·배포 보류 사유 | [종합 결정](evidence-management/release-decisions/evidence-blocker-decision.md) |
| SQLite I/O·사본 공유·보관 | [I/O 분석 보고서](evidence-management/sqlite-io/sqlite-audit-io-report.md) |

새 증거 관리 초안·검토 기록은 같은 주제의 하위 폴더에 둔다. API나 동작 계약을 바꾸면 해당 가이드와 로드맵에서 최신 기록으로 연결한다.

## 설계 이력과 검토 자료

- [문서 보관함](archive/README.md): 특정 리비전의 테스트 조사표, 완료된 개선 계획, 이전 전략과 검증 결과를 찾는다.

- [설계 결함과 버그 기록](reviews/defect-register.md): 실행 종료, 입력 계약, 증거 연결, 정보 공개, 저장소, 테스트 문제를 주제별로 찾고 각 주제 안에서 수정 경과를 확인한다.

- [공통 통합 계약](engineering/day4-integration-contract.md) · [반복 엔진 구현 기록](reviews/iterative-engine-report.md) · [백엔드 구현 검토](reviews/backend-implementation-review.md)
- [에이전트 런타임 비교](reviews/agent-runtime-comparison.md)의 관찰 자료는 [evidence/agent-runtime/](reviews/evidence/agent-runtime/)에 있다. 증거 관리 기능 자체의 설계·검증 기록은 [evidence-management/](evidence-management/)에 있다.
- [diagrams/](evidence-management/diagrams/)에는 설계도 원본과 렌더링 결과를, [patches/](evidence-management/patches/)에는 검토 당시의 패치 사본을 보관한다.
