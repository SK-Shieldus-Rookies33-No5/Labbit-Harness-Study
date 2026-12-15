# Labbit Loop (`base-harness`) 프로젝트 최종 산출물

> **기준 저장소**: `base-harness` (`main` 브랜치)  
> **작성일**: 2026-12-15 (KST)

---

## 1. 프로젝트 한눈에 보기

**Labbit Loop (`base-harness`)** 는 LLM 에이전트와 호스트 기반 결정론적 검증기를 결합한 **자동화 웹·API 보안 점검 하네스**입니다.

기존 LLM 기반 보안 스캐너는 에이전트가 취약점을 환각(False Positive)으로 보고하거나, 대화가 길어지면 앞선 맥락을 잊고 중복 탐색·비용 폭증을 겪는 한계가 있습니다. Labbit Loop는 이를 세 가지 설계 원칙으로 해결합니다.

1. **계획과 실행의 분리 (Planner → Isolated Workers)**: 반복 계획기(Planner)가 라운드별 점검 작업을 배정하고, 격리된 워커(Worker)가 프로필별 허용 도구만 사용해 탐색·검증을 수행합니다.
2. **증거 기반 다계층 판정 (Deterministic Verifier + Layer 3 Judge)**: SQLi·XSS·BOLA/IDOR·파일 다운로드 등 핵심 취약점은 호스트 측 전용 검증기가 실제 HTTP 트랜잭션·브라우저 실행 증거를 검증해 확정(`specialist_verifier`)하고, 패시브·설정 항목은 사후 Layer 3 LLM Judge가 원시 트래픽 근거로 보완 평가(`llm_assessed`)합니다.
3. **장기 탐색 컨텍스트 관리 (`intent-lineage v0.8.1`)**: 15~73라운드에 이르는 장기 점검에서도 작업 기록을 구조화해 유지하고 매 라운드 바뀐 내용만 전달함으로써 프롬프트 캐시 적중률(65~79%)을 유지하고 비밀번호·토큰 유출을 차단합니다.

---

## 2. 산출물 구성

처음 프로젝트를 접하는 분은 아래 순서대로 읽으시면 전체 구조와 사용법, 실험 결과를 빠르게 파악할 수 있습니다.

| 순서 | 문서 | 주요 독자 | 핵심 내용 |
| :---: | :--- | :--- | :--- |
| 1 | **[사용자 및 운영 설명서](USER_MANUAL.md)** | 처음 설치·실행하는 사용자, 보안 점검 운영자 | 사전 요구사항, 설치 및 `.env` 설정, 웹 UI(`start-server.sh`) 기동, CLI 점검 실행, 보고서/UI 해석, **HTML·DOCX 보고서 생성**, 트러블슈팅 |
| 2 | **[개발 보고서](DEVELOPMENT_REPORT.md)** | 개발자, 아키텍트, 프로젝트 평가자 | 전체 아키텍처와 모듈 구조, 4대 검증기·E2E 브라우저·Layer 3 Judge·`intent-lineage v0.8.1` 설계, Phase 1~8 개발 연대기, ARTEX(NORMA v0.4.3)·Strix(`e458d8a`) 비교 분석, 4개 모델 조합 실측 비교 |
| 3 | **[Phase 1~8 개발 회고 및 트러블슈팅 기록](DEVELOPMENT_RETROSPECTIVE.md)** | 개발자, 발표·보고서 작성자 | 각 Phase별로 실제로 부딪힌 장애·병목·시행착오와 해결 과정 정리 (차후 워드 보고서 통합용 별도 초안) |
| 4 | **[Mythos 5.2(계획기) + Opus 5.5(워커) 역할 분리 실행 평가 보고서](MYTHOS_OPUS_RUN_REPORT.md)** | 의사결정자, 보안 담당자, 모델 운영자 | Mythos 5.2 API(계획기)와 Opus 5.5 CLI(워커·심사자) 역할 분리 실행(`9862463f`, 36R · 본문 FAIL 17건 + Judge 추가 1건)의 발견 유형별 분석, 토큰·캐시·비용 효율 및 타 모델 조합 비교 |

---

## 3. 3분 빠른 시작 (Quick Start)

```bash
# 1) Python 의존성 설치 (Python 3.12+ / uv)
cd base-harness
uv sync --locked --extra browser

# 2) 환경 변수 설정 (사용할 LLM 프로바이더 API 키 입력)
cp .env.example .env
# .env 파일에 ANTHROPIC_API_KEY 또는 OPENAI_API_KEY 등 설정

# 3) 웹 UI + 백엔드 서버 일괄 기동 (Node.js 22+ 필요)
./start-server.sh
# → 브라우저에서 http://127.0.0.1:3000/ 접속
```

자세한 설치·실행·보고서 출력 절차는 **[사용자 및 운영 설명서](USER_MANUAL.md)** 를 참고하세요.
