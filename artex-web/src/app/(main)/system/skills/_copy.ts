import { resolveLocale } from "@/i18n/config";

const copy = {
  ko: {
    listTitle: "스킬",
    listUnavailable: "이 서버는 스킬 목록을 제공하지 않습니다.",
  },
  zh: {
    listTitle: "Skill",
    listUnavailable: "此服务器不提供 Skill 列表。",
  },
};

export function skillCopy() {
  return copy[resolveLocale()];
}
