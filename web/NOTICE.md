# Artex UI 출처와 고지

이 Next 앱의 화면은 Artex KO Plus(AegisLoop)의 `556495c52ce724f02858b02d0efd61af93dcac1b`에서 복사해 2026-11-26에 수정했다. Artex KO Plus의 README가 밝힌 원본 ARTEX, 한국어판 artex-ko, AegisLoop 기여자 고지를 유지한다. 수정 화면과 해당 소스는 저장소의 `web/`에 있고 [Artex AGPL-3.0 전문](LICENSE)을 포함한다. [고정 원본과 라이선스 고지](https://github.com/bdg9412/artex-ko-plus/blob/556495c52ce724f02858b02d0efd61af93dcac1b/README.md#라이선스와-면책)

| Artex 원본과 Git blob | 수정 경로 | 재사용한 부분과 변경 |
| --- | --- | --- |
| `web/src/app/(main)/dashboard/page.tsx`, `b82fd8a7912c4d19944216f4539a6494244aceb5` | `web/app/page.js` | 1단계에서 가져온 헤더, 새로 고침, 카드 구조가 실행 목록에도 남아 있다. Aegis·헌팅 Go 조회와 기능 링크는 하네스의 `/api/runs` 조회로 대체했다. Artex 계열의 AGPL-3.0 고지를 보존한다. |
| `web/src/components/ui/card.tsx`, `4458dae19f243f9fd6f8ccd60c52033d241a5f60` | `web/components/card.js` | Card 표현의 `data-slot`과 props 전달을 유지한다. 사용 슬롯만 남기고 Tailwind 및 `cn` 결합을 CSS로 대체했다. Studio Admin 원본과의 차이는 `cn` import 경로였으며 Studio Admin과 shadcn/ui의 MIT 고지를 보존한다. |
| `web/src/app/globals.css`, `618ddbb14cd70f27e329e1df534edf835e23c677` | `web/app/style.css` | Studio Admin과 일치하는 기본 명암·카드·테두리·강조 색 토큰을 남겼다. import, 별도 테마 프리셋, 외부 폰트 및 전체 앱 규칙을 걷어내고 카드 슬롯과 헤더 간격을 일반 CSS로 적용했다. Studio Admin MIT 고지를 보존한다. |
| `web/src/app/(main)/function/tasks/page.tsx`, `2c2de6cb9be04d4257cb38d9e832920370f14a66` | `web/app/page.js` | `TasksPage`의 목록 표와 `TaskRow`의 ID·상세 링크·상태 표시를 이식했다. 하네스 공개 스냅샷, 읽기 새로 고침, 직접 ID 입력을 연결했다. Artex AGPL-3.0 고지를 보존한다. |
| `web/src/app/(main)/function/tasks/detail/page.tsx`, `fbf837062c1d285b561fb2267189475658cabb6f` | `web/app/runs/detail/page.js` | `TaskDetailInner` 및 `TaskDetailPage`의 URL ID, 목록으로 돌아가기, 제목·ID·상태와 로딩·찾을 수 없음 표현을 이식했다. 실행 제어·탭은 제거하고 현재 스냅샷의 종료 사유와 판정을 분리했다. Artex AGPL-3.0 고지를 보존한다. |
| `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx`, `81f0e61ef1047bc9ad62176e7047782c7cfaa849` | `web/components/report-tab.js` | `ReportTab`의 카드·로딩·본문 구성을 이식했다. Go 작업 보고서와 복사 기능을 하네스 리비전 선택 및 두 게시 형식의 조회로 대체했다. Artex AGPL-3.0 고지를 보존한다. |
| `web/src/components/markdown.tsx`, `cdf20b64448cc61a4c79680d86948f8fc7e1a529` | `web/components/markdown.js`, `web/app/style.css` | `Markdown`의 GFM·표·코드 표시와 표 스크롤 구성을 가져왔다. 원시 HTML을 건너뛰고 링크와 이미지가 URL 속성을 생성하지 않게 수정했다. Artex AGPL-3.0 고지를 보존한다. |

Artex의 `web/LICENSE`는 Studio Admin의 `3f5d2e46aede9e5e60a1e4660c7c87c870dc0687`에 있는 MIT 고지와 바이트가 같다. 저작권자는 Mohammed Arham Khan이다. 카드와 기본 팔레트의 위 일치 범위는 그 커밋에서 대조했다. [보존한 MIT 고지](licenses/studio-admin-MIT.txt) · [템플릿 카드](https://github.com/arhamkhnz/next-shadcn-admin-dashboard/blob/3f5d2e46aede9e5e60a1e4660c7c87c870dc0687/src/components/ui/card.tsx) · [템플릿 스타일](https://github.com/arhamkhnz/next-shadcn-admin-dashboard/blob/3f5d2e46aede9e5e60a1e4660c7c87c870dc0687/src/app/globals.css)

Artex의 shadcn 설정은 `radix-nova`이고, 공식 레지스트리에도 해당 카드가 있다. shadcn/ui의 2023 MIT 고지를 함께 보존했다. [공식 카드 레지스트리](https://ui.shadcn.com/r/styles/radix-nova/card.json) · [보존한 shadcn/ui 고지](licenses/shadcn-ui-MIT.txt) · [원본 shadcn/ui 고지](https://github.com/shadcn-ui/ui/blob/0e5b2e621a9ee4cf6a604bbe6c5c0d5b70561eb4/LICENSE.md)
