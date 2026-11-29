import { HarnessArchiveLink } from "@/components/harness-archive-link";
import { resolveLocale } from "@/i18n/config";

const messages = {
  ko: {
    title: "전역 트래픽 이력 미제공",
    description:
      "보관본에서 실행을 선택한 뒤 ‘트래픽’ 탭을 여세요. 선택한 실행의 스냅샷에 한해 마스킹된 트래픽을 읽기 전용으로 볼 수 있습니다.",
  },
  zh: {
    title: "未提供跨运行的流量历史",
    description:
      "请在归档中选择一次运行，然后打开「트래픽」（流量）标签页。该页面仅供查看所选运行快照中已脱敏的流量记录。",
  },
};

export default function TrafficPage() {
  const copy = messages[resolveLocale()];

  return (
    <section
      aria-labelledby="traffic-archive-title"
      className="mx-4 rounded-lg border bg-card p-6 text-card-foreground lg:mx-6"
    >
      <h1 id="traffic-archive-title" className="font-semibold text-xl">
        {copy.title}
      </h1>
      <p className="mt-2 text-muted-foreground text-sm">{copy.description}</p>
      <div className="mt-4">
        <HarnessArchiveLink />
      </div>
    </section>
  );
}
