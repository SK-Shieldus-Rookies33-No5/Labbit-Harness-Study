import { resolveLocale } from "@/i18n/config";

const copy = {
  ko: {
    listTitle: "스킬",
    loading: "스킬 목록을 불러오는 중입니다.",
    empty: "등록된 스킬이 없습니다.",
    contentUnavailable: "이 스킬의 본문을 불러올 수 없습니다.",
    contentEmpty: "본문이 비어 있습니다.",
    unavailable: "스킬 목록을 불러올 수 없습니다.",
  },
};

export function skillCopy() {
  return copy[resolveLocale()];
}
