import { resolveLocale } from "@/i18n/config";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

// 브라우저 탭 제목·검색엔진 메타 설명. layout.tsx 의 정적 metadata 로 들어가 모든
// 페이지의 <title>·<meta name="description"> 에 렌더되므로, 활성 locale 에 맞춰
// 한국어(ko)·중국어(zh)를 분기한다. zh 는 상류 대조를 위해 원문을 그대로 보존한다.
// ko 제목은 엠대시 대신 콜론을 써서 "제품명: 설명" 형태로 둔다.
const META_BY_LOCALE = {
  ko: {
    title: "AegisLoop 로컬 UI",
    description: "ARTEX 기반 로컬 작업 추적, 시뮬레이션 대시보드, 하네스 보관본 조회",
  },
  zh: {
    title: "AegisLoop 本地界面",
    description: "基于 ARTEX 的本地任务跟踪、模拟仪表盘和 Harness 存档查看",
  },
} as const;

export const APP_CONFIG = {
  name: "AegisLoop",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX.`,
  meta: META_BY_LOCALE[resolveLocale()],
};
