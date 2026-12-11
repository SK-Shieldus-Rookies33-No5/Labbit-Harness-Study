# base-harness 개발 연대기 (Phase 1~7)

`2026-11-13` 최초 커밋(`f98aff3`)부터 `2026-12-11` 최신 커밋(`f661ccd`)까지 **총 834개 커밋(4주)**의 전체 개발 과정을 7개 Phase별 세부 문서로 정리한 연대기 허브입니다.

- **기준 브랜치**: `main` / `ctype-lab/intent-context-lineage` (`f661ccd`)
- **Notion 원본**: [base-harness 개발 연대기 (Phase 1~7)](https://app.notion.com/p/4331fd9f0c66817489a8e633fa3ff2e3)
- **관련 문서**: [known-issues.md](../known-issues.md) · [Notion 버그 · 이슈 트래커](https://app.notion.com/p/4331fd9f0c6681378addf14559329e70)

---

## 전체 Phase 요약표

| Phase | 기간 | 커밋 수 (전체 / First-Parent) | 커밋 범위 | 세부 문서 | 핵심 마일스톤 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Phase 1** | 11/13 ~ 11/17 | 32 / 31 | `f98aff3..a55c7ac` | [phase-1.md](phase-1.md) | 최소 웹/API 에이전트 하네스, 반복 플래너, 영속 트래픽·HTTPS 검사 프록시, `experiment-1` 예산 |
| **Phase 2** | 11/18 ~ 11/27 | 330 / 204 | `a55c7ac..c615f9c` | [phase-2.md](phase-2.md) | SQLi·XSS·BOLA·파일 다운로드 4대 결정적 검증기, 감사 볼트·정산·WAL 보호, Artex UI 통합 착수 |
| **Phase 3** | 11/28 ~ 12/03 | 209 / 127 | `c615f9c..22baa3d` | [phase-3.md](phase-3.md) | `run-jobs-server`·Artex Web UI, 결정론적 컨텍스트 압축, 워커 프로필·모델 라우팅·`credential_id` |
| **Phase 4** | 12/04 ~ 12/07 | 144 / 96 | `22baa3d..82f6280` | [phase-4.md](phase-4.md) | Detached Layer 3 LLM Judge, 체크리스트 PDF 바인딩 v2, `pentest_oracle`·`sqlmap` 원콜·4대 작업 그룹 |
| **Phase 5** | 12/08 ~ 12/09 | 70 / 66 | `82f6280..b970f30` | [phase-5.md](phase-5.md) | 브라우저 E2E·암호화 필드 프로브, RFC v6 `intent_context_lineage` (Wave 1~3 + Iter1~25), Anthropic 네이티브 캐시 |
| **Phase 6** | 12/10 | 38 / 38 | `b970f30..3941924` | [phase-6.md](phase-6.md) | Claude CLI·ChatGPT OAuth 연동, Iter32 도구·Judge 대수술, Iter33 워커 `--resume` 캐시, Iter34 그래프·리포트 UX |
| **Phase 7** | 12/10 ~ 12/11 | 11 / 8 | `3941924..f661ccd` | [phase-7.md](phase-7.md) | Mythos·Qwen4·Opus 하이브리드, Iter35-A UI 로그인 자격증명 수정, Iter35-B 플래너 크로스-라운드 캐시, 이슈 트래커 |
