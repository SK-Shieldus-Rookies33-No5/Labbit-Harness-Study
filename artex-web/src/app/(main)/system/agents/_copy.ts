import { resolveLocale } from "@/i18n/config";

const copy = {
  ko: {
    listTitle: "에이전트",
    listUnavailable: "이 서버는 에이전트 목록을 제공하지 않습니다.",
    detailTitle: "에이전트 상세",
    detailUnavailable: "이 서버는 에이전트 상세 정보를 제공하지 않습니다.",
    returnToList: "에이전트 목록으로 돌아가기",
  },
  zh: {
    listTitle: "Agent",
    listUnavailable: "此服务器不提供 Agent 列表。",
    detailTitle: "Agent 详情",
    detailUnavailable: "此服务器不提供 Agent 详情。",
    returnToList: "返回 Agent 列表",
  },
};

export function agentCopy() {
  return copy[resolveLocale()];
}
