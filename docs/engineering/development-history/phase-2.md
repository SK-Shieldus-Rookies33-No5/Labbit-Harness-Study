# Phase 2. 4대 결정적 검증기 & 증거·감사 파이프라인 (11/18 ~ 11/27)

- **기간**: 2026-11-18 ~ 2026-11-27
- **커밋 범위**: `a55c7ac..c615f9c` (전체 330 commits / First-Parent 204 commits · 808 files, +213,002 / -2,697)
- **Notion 원본**: [Phase 2 페이지](https://app.notion.com/p/4331fd9f0c668144be90f7b94a32e0fe)
- **핵심 목표**: SQLi·XSS·BOLA·파일 다운로드 4대 결정적 호스트 검증기를 완성하고, 감사 볼트·정산·WAL 보호 및 Artex Web UI 기반을 구축

---

## 1. 4대 결정적 검증기 구축 (`11/18 ~ 11/26`)

### 1) XSS 검증 파이프라인 (PR #9 `a411533`)
- `c2c6e17`, `6610994`, `e614c1c`, `88193fe`: 저장된 HTML/JS 응답에서 마커 반사 분류 및 XSS 입력 후보 자동 탐색.
- `b854274`, `5730f8f`, `9abd0e4`, `55ae4a7`, `5659ea2`: 오프라인 XSS 픽스처(합성 관측 증거 제외), Stored/Reflected/DOM XSS 검증기 및 브라우저 프로브 수집기 통합.
- `e857c4f`, `9a272bd`, `513a422`: 스코프 제한 탐색, 실행 프로브 포트폴리오, 브라우저 증거와 목표 정산(settlement) 바인딩.

### 2) BOLA / IDOR 검증 파이프라인 (PR #6 `6eaf114`)
- `f7fc4bc`, `8c78233`, `5caed9e`, `69b52e3`: 저장 HTTP 레코드에서 객체 ID 후보 탐색, 운영자 확인 객체 인벤토리, 신중 BOLA 검증기.
- `136e7c4`, `903cfb2`, `8893114`, `8c26046`: HTTP 인증 컨텍스트 바인딩·쿠키 세션 하드닝, 2-주체(owner A vs requester B) 교차 접근 계획 및 `REVIEW` 가드.

### 3) 파일 다운로드 / 경로 탐색 (PR #7 `9eff037`)
- `68ace52`, `e3b515a`, `0336a6f`, `9cb197c`, `c0d6403`: 다운로드 요청 셀렉터 분석, 제어된 경로 탐색 프로브, 결정적 파일 다운로드 검증기 가드.

### 4) SQLi Private Tool & DBMS 핑거프린트 (PR #13 `df45262`, PR #15 `4411565`)
- `1d6a3c7`, `c6fd1c8`, `4690c78`, `48c4dd2`: Boolean Blind SQLi 워커 프롬프트 통합, `sqlmap` private tool 연동 및 백엔드 DBMS 핑거프린트(Oracle 파서 에러 등) 기반 에러 모드 판정.

---

## 2. 감사 볼트 · 정산(Settlement) · SQLite WAL 보호 (`11/24 ~ 11/27`)
- `51cfc01`, `2c7a991`, `2ed829f`: 필수 작업(`required_work`) 검증, 실증된 영향(demonstrated impact)과 잠재 위험 분리, 검증된 정산(settlement) 없이는 목표 달성(`achieved`) 판정 불가.
- `6e9ad45`, `53eace5`: 격리된 리뷰어 볼트(reviewer vault)와 서명된 원본 증거 영수증(receipt), 바운드된 private SQLite 스냅샷 조회.
- `fc5b7bc`, `338813a`, `b6dc871`, `a044d01`, `bfbbc60`, `1650b9e`, `9d98ec6`: 오프라인 평가 설계, SQLite WAL last-close 보호, 실행 취소(cancellation) 레이스·복구·출처(provenance) 보장.
- `386057e`~`871effe`: 독립 Claude 설계·구현 승인 게이트를 통한 스키마·WAL·감사 조건 해소.

---

## 3. Artex Web UI 통합 착수 (`11/27`)
- `0236cf3`, `7e122e7` (PR #19 `feat/artex-full-ui`): Artex Web UI를 하네스 레포에 통합.
- `c615f9c`: 로컬 UI 서버 런처(`start-server.sh`) 최초 추가.
