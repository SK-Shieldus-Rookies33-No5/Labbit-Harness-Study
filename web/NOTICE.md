# Artex UI 출처와 고지

이 Next 앱의 화면은 Artex KO Plus(AegisLoop)의 `556495c52ce724f02858b02d0efd61af93dcac1b`에서 복사해 2026-11-26에 수정했다. Artex KO Plus의 README가 밝힌 원본 ARTEX, 한국어판 artex-ko, AegisLoop 기여자 고지를 유지한다. 수정 화면과 해당 소스는 저장소의 `web/`에 있고 [Artex AGPL-3.0 전문](LICENSE)을 포함한다. [고정 원본과 라이선스 고지](https://github.com/bdg9412/artex-ko-plus/blob/556495c52ce724f02858b02d0efd61af93dcac1b/README.md#라이선스와-면책)

| Artex 원본과 Git blob | 수정 경로 | 재사용한 부분과 변경 |
| --- | --- | --- |
| `web/src/app/(main)/dashboard/page.tsx`, `b82fd8a7912c4d19944216f4539a6494244aceb5` | `web/app/page.js` | `DashboardPage`의 헤더, 새로 고침, 요약 카드 구조를 유지했다. Aegis·헌팅 Go 조회와 기능 링크를 덜어내고, `/api/runs`의 등록·마운트 수 및 오류 상태를 표시한다. Artex 계열의 AGPL-3.0 고지를 보존한다. |
| `web/src/components/ui/card.tsx`, `4458dae19f243f9fd6f8ccd60c52033d241a5f60` | `web/components/card.js` | Card 표현의 `data-slot`과 props 전달을 유지한다. 사용 슬롯만 남기고 Tailwind 및 `cn` 결합을 CSS로 대체했다. Studio Admin 원본과의 차이는 `cn` import 경로였으며 Studio Admin과 shadcn/ui의 MIT 고지를 보존한다. |
| `web/src/app/globals.css`, `618ddbb14cd70f27e329e1df534edf835e23c677` | `web/app/style.css` | Studio Admin과 일치하는 기본 명암·카드·테두리·강조 색 토큰을 남겼다. import, 별도 테마 프리셋, 외부 폰트 및 전체 앱 규칙을 걷어내고 카드 슬롯과 헤더 간격을 일반 CSS로 적용했다. Studio Admin MIT 고지를 보존한다. |

Artex의 `web/LICENSE`는 Studio Admin의 `3f5d2e46aede9e5e60a1e4660c7c87c870dc0687`에 있는 MIT 고지와 바이트가 같다. 저작권자는 Mohammed Arham Khan이다. 카드와 기본 팔레트의 위 일치 범위는 그 커밋에서 대조했다. [보존한 MIT 고지](licenses/studio-admin-MIT.txt) · [템플릿 카드](https://github.com/arhamkhnz/next-shadcn-admin-dashboard/blob/3f5d2e46aede9e5e60a1e4660c7c87c870dc0687/src/components/ui/card.tsx) · [템플릿 스타일](https://github.com/arhamkhnz/next-shadcn-admin-dashboard/blob/3f5d2e46aede9e5e60a1e4660c7c87c870dc0687/src/app/globals.css)

Artex의 shadcn 설정은 `radix-nova`이고, 공식 레지스트리에도 해당 카드가 있다. shadcn/ui의 2023 MIT 고지를 함께 보존했다. [공식 카드 레지스트리](https://ui.shadcn.com/r/styles/radix-nova/card.json) · [보존한 shadcn/ui 고지](licenses/shadcn-ui-MIT.txt) · [원본 shadcn/ui 고지](https://github.com/shadcn-ui/ui/blob/0e5b2e621a9ee4cf6a604bbe6c5c0d5b70561eb4/LICENSE.md)
