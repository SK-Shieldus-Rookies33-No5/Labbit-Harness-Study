import { resolveLocale } from "@/i18n/config";

const messages = {
  ko: {
    title: "자산 인벤토리 미제공",
    description: "작업 설정에 명시된 대상은 파일 작업 탭에서 확인할 수 있습니다.",
    filesLink: "파일 작업 탭에서 설정 대상 보기",
  },
  zh: {
    title: "未提供权威资产清单",
    description: "可在文件任务标签页查看任务配置中指定的目标。",
    filesLink: "前往文件任务查看配置目标",
  },
};

export default function AssetsPage() {
  const copy = messages[resolveLocale()];

  return (
    <section
      aria-labelledby="inventory-title"
      className="mx-4 rounded-lg border bg-card p-6 text-card-foreground lg:mx-6"
    >
      <h1 id="inventory-title" className="font-semibold text-xl">
        {copy.title}
      </h1>
      <p className="mt-2 text-muted-foreground text-sm">{copy.description}</p>
      <a
        className="mt-4 inline-block rounded-sm font-medium text-primary text-sm underline underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring"
        href="/function/tasks/?tab=files"
      >
        {copy.filesLink}
      </a>
    </section>
  );
}
