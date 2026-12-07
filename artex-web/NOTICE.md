# Artex 프런트엔드 출처와 고지

이 애플리케이션은 Artex KO Plus(AegisLoop)의 `web/` 프런트엔드를 리비전 `556495c52ce724f02858b02d0efd61af93dcac1b`에서 가져와 2026-11-27에 수정했다. 상류 프로젝트는 Autumn-27의 ARTEX와 jiwoochris의 한국어판 artex-ko를 바탕으로 한다. 가져온 UI와 로컬 통합의 대응 소스는 이 저장소의 `artex-web/`과 `web/`에 있다. [고정 원본과 라이선스 고지](https://github.com/bdg9412/artex-ko-plus/blob/556495c52ce724f02858b02d0efd61af93dcac1b/README.md#라이선스와-면책)

이 통합은 로컬 기동, 브라우저 시뮬레이션, 로컬 작업·프로필 관리와 하네스 보관본 조회를 제공하도록 화면과 데이터 연결을 수정했다. 프런트엔드에는 [Artex AGPL-3.0 전문](LICENSE-ARTEX), [Studio Admin 템플릿의 MIT 고지](LICENSE), [shadcn/ui MIT 고지](licenses/shadcn-ui-MIT.txt)를 보존한다.

## 하네스 실행 보관본 조회 화면

2026-12-07에 별도 Next 앱이던 `web/` 실행 조회 뷰어를 이 앱의 `/function/archive/` 화면으로 통합했다. 뷰어는 2026-11-26에 Artex KO Plus `556495c52ce724f02858b02d0efd61af93dcac1b`의 화면을 가져와 수정한 것이며 AGPL-3.0([LICENSE-ARTEX](LICENSE-ARTEX), 옛 `web/LICENSE`와 바이트 동일)을 따른다. 옛 `web/licenses/studio-admin-MIT.txt`는 이 앱의 [LICENSE](LICENSE)와 바이트가 같아 하나만 둔다.

| Artex 원본과 Git blob | 옛 뷰어 경로 | 통합 경로와 변경 |
| --- | --- | --- |
| `web/src/app/(main)/function/tasks/page.tsx`, `2c2de6cb9be04d4257cb38d9e832920370f14a66` | `web/app/page.js` | `src/app/(main)/function/archive/page.tsx`. 실행 목록 표·직접 ID 입력을 이 앱의 Card·Table로 다시 구성했다. |
| `web/src/app/(main)/function/tasks/detail/page.tsx`, `fbf837062c1d285b561fb2267189475658cabb6f` | `web/app/runs/detail/page.js` | `src/app/(main)/function/archive/detail/page.tsx`. 현재 상태와 게시 판정을 분리하고 보고서·활동·트래픽·인텐트 그래프 탭을 이 앱의 Tabs로 구성했다. |
| `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx`, `81f0e61ef1047bc9ad62176e7047782c7cfaa849` | `web/components/report-tab.js` | `src/components/harness-archive/report-tab.tsx`. 리비전 선택과 두 게시 형식 조회를 유지하고 본문을 통합 게시 보고서 화면(`src/components/harness-report/`)으로 표시한다. |
| `web/src/components/markdown.tsx`, `cdf20b64448cc61a4c79680d86948f8fc7e1a529` | `web/components/markdown.js` | `src/components/harness-report/report-markdown.tsx`. 원시 HTML을 건너뛰고 링크·이미지가 URL 속성을 만들지 않는 제한을 유지했다. |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx`, `1bd0353ae2871a18638e885b625cc485f3ec73f5` | `web/components/activity-tab.js` | `src/components/harness-archive/activity-tab.tsx`. 공개 이벤트 순서·종류·ID만 표시한다. |
| `web/src/app/(main)/function/traffic/page.tsx`, `164f3e3b9e29dbca3f16669045d50ccb3c95e904` | `web/components/traffic-tab.js` | `src/components/harness-archive/traffic-tab.tsx`. 고정 스냅샷 페이지와 마스킹된 텍스트 메시지만 표시한다. |
| `web/src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx`, `538baf5f9a3bb659476e6f9f441a6494ad76b97c`; `web/src/components/exploration-graph.tsx`, `326edc9ece7963b1a2f7d44e45b4472d80361a58` | `web/components/intent-graph.js`, `web/lib/intent-graph.mjs` | `src/components/harness-archive/intent-graph.tsx`, `src/lib/harness-read/intent-graph.mjs`. CSS를 Tailwind 클래스로 옮겼다. |

하네스 고유의 조회 변환(`src/lib/harness-read/*.mjs`)과 읽기 게이트웨이(`read-gateway.mjs`, 옛 `web/server.mjs`)는 이 저장소에서 새로 작성한 코드다.
