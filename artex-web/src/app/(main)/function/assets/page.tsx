"use client";

import { useEffect, useState } from "react";

import { resolveLocale } from "@/i18n/config";
import { parseJobs, parseObservations, parseRuns } from "@/lib/asset-observations";

const copy = {
  ko: {
    title: "자산",
    configured: "작업 설정 범위",
    archive: "실행에서 관측된 HTTP 기록",
    job: "작업",
    run: "실행",
    choose: "선택하세요",
    loading: "불러오는 중…",
    emptyJobs: "등록된 작업이 없습니다.",
    emptyRuns: "조회할 실행이 없습니다.",
    unavailable: "데이터를 확인할 수 없습니다.",
    active: "실행이 끝난 후 다시 조회하세요.",
    busy: "보관본을 잠시 후 다시 조회하세요.",
    denied: "조회 권한이 없습니다.",
    auth: "인증이 필요합니다.",
    missing: "자료를 찾을 수 없습니다.",
    retry: "다시 조회",
    origin: "설정 기준 주소",
    allowed: "허용 호스트",
    withheld: "표시할 수 없음",
    config: "현재 작업 설정",
    detail: "실행 상세",
    hosts: "호스트",
    services: "HTTP 서비스",
    scheme: "스킴",
    port: "포트",
    count: "기록 수",
    first: "첫 순번",
    status: "첫 응답 상태",
    absent: "이 보관본에는 공개 트래픽이 기록되지 않았습니다.",
    zero: "이 스냅샷에 저장된 공개 트래픽 0건",
    partial: "일부 기록만 반영한 집계",
    complete: "공개 기록 확인 완료",
    inspected: "확인한 기록 / 전체",
    copies: "제외한 사본",
    omitted: "분류할 수 없는 기록",
    none: "확인한 범위에 표시할 관측 없음",
    prev: "이전",
    next: "다음",
    readError: "실행 요약 조회 오류",
  },
  zh: {
    title: "资产",
    configured: "任务配置范围",
    archive: "运行中观测到的 HTTP 记录",
    job: "任务",
    run: "运行",
    choose: "请选择",
    loading: "正在加载…",
    emptyJobs: "没有列出的任务。",
    emptyRuns: "没有可查看的运行。",
    unavailable: "无法验证数据。",
    active: "请在运行结束后重试。",
    busy: "请稍后重新读取归档。",
    denied: "无权查看。",
    auth: "需要身份验证。",
    missing: "找不到数据。",
    retry: "重新读取",
    origin: "配置的源地址",
    allowed: "允许的主机",
    withheld: "无法显示",
    config: "当前任务配置",
    detail: "运行详情",
    hosts: "主机",
    services: "HTTP 服务",
    scheme: "协议",
    port: "端口",
    count: "记录数",
    first: "首条序号",
    status: "首条响应状态",
    absent: "此归档未记录公开流量。",
    zero: "此快照保存了 0 条公开流量记录",
    partial: "部分记录的统计",
    complete: "已检查全部公开记录",
    inspected: "已检查 / 总数",
    copies: "已排除副本",
    omitted: "无法分类的记录",
    none: "已检查范围内无可显示的观测",
    prev: "上一页",
    next: "下一页",
    readError: "运行摘要读取失败",
  },
}[resolveLocale()];

const control = "rounded-md border bg-background px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-ring";
const panel = "min-w-0 space-y-4 rounded-lg border bg-card p-5 text-card-foreground";
type Read<T> = { data: T } | { message: string };

function useRead<T>(path: string, parse: (value: unknown) => T) {
  const [read, setRead] = useState<Read<T>>({ message: copy.loading });
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      let result: Read<T>;
      try {
        const response = await fetch(path, { cache: "no-store", redirect: "error", signal: controller.signal });
        if (response.ok) result = { data: parse(await response.json()) };
        else {
          const code = response.status === 503 && (await response.json()).error?.code;
          const message = {
            401: copy.auth,
            403: copy.denied,
            404: copy.missing,
            503: code === "run_active" ? copy.active : copy.busy,
          }[response.status];
          result = { message: message ?? copy.unavailable };
        }
      } catch {
        result = { message: copy.unavailable };
      }
      if (!controller.signal.aborted) setRead(result);
    }
    void load();
    return () => controller.abort();
  }, [path, parse]);
  return read;
}

function Configured() {
  const read = useRead("/api/harness/jobs", parseJobs);
  const [id, select] = useState("");
  if ("message" in read) return <p role="status">{read.message}</p>;
  if (!read.data.length) return <p>{copy.emptyJobs}</p>;
  const job = read.data.find((row) => row.id === id);
  return (
    <>
      <label>
        {copy.job}{" "}
        <select className={control} value={id} onChange={(e) => select(e.target.value)}>
          <option value="">{copy.choose}</option>
          {read.data.map((row) => (
            <option key={row.id}>{row.id}</option>
          ))}
        </select>
      </label>
      {job && (
        <div className="space-y-2 break-all">
          <dl>
            <dt className="text-muted-foreground">{copy.origin}</dt>
            <dd>{job.origin ?? copy.withheld}</dd>
            <dt className="mt-2 text-muted-foreground">{copy.allowed}</dt>
            <dd>{job.hosts.map((host) => host ?? copy.withheld).join(", ") || "—"}</dd>
          </dl>
          <a className="text-primary underline" href={`/function/tasks/?job=${job.id}`}>
            {copy.config} · {job.id}
          </a>
        </div>
      )}
    </>
  );
}

function Observation({ run, job }: { run: string; job: string }) {
  const [parse] = useState(() => (value: unknown) => parseObservations(value, run, job));
  const read = useRead(`/api/harness/runs/${run}/asset-observations`, parse);
  const [tab, setTab] = useState<"hosts" | "services">("hosts");
  const [page, setPage] = useState(0);
  if ("message" in read) return <p role="status">{read.message}</p>;
  const data = read.data;
  if (data.coverage === "not_captured") return <p>{copy.absent}</p>;
  const rows = data[tab];
  const coverageLabel = data.coverage === "partial" ? copy.partial : copy.complete;
  return (
    <div className="space-y-3">
      <p role="status" className="font-medium">
        {data.total === 0 ? copy.zero : coverageLabel}
      </p>
      <p className="text-muted-foreground text-sm">
        {copy.inspected} {data.inspected} / {data.total} · #{data.pin} · {copy.copies} {data.copies} · {copy.omitted}{" "}
        {data.omitted}
      </p>
      <div className="flex gap-1 overflow-x-auto border-b">
        {(["hosts", "services"] as const).map((key) => (
          <button
            type="button"
            className="px-3 py-2 aria-pressed:border-primary aria-pressed:border-b-2"
            key={key}
            aria-pressed={tab === key}
            onClick={() => {
              setTab(key);
              setPage(0);
            }}
          >
            {copy[key]} {data[key].length}
            {data.coverage === "partial" && "+"}
          </button>
        ))}
      </div>
      {rows.length ? (
        <div className="overflow-auto rounded-md border">
          <table className="w-full whitespace-nowrap text-left text-sm [&_td]:px-3 [&_td]:py-2 [&_th]:px-3 [&_th]:py-2">
            <thead className="sticky top-0 bg-muted">
              <tr>
                <th>{copy.hosts}</th>
                {tab === "services" && (
                  <>
                    <th>{copy.scheme}</th>
                    <th>{copy.port}</th>
                  </>
                )}
                <th>{copy.count}</th>
                <th>{copy.first}</th>
                <th>{copy.status}</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(page * 20, (page + 1) * 20).map((row) => (
                <tr className="border-t" key={row.first_seq}>
                  <td>{row.host}</td>
                  {tab === "services" && (
                    <>
                      <td>{row.scheme}</td>
                      <td>{row.port}</td>
                    </>
                  )}
                  <td>{row.count}</td>
                  <td>{row.first_seq}</td>
                  <td>{row.status ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p>{copy.none}</p>
      )}
      {rows.length > 20 && (
        <div className="flex items-center gap-3">
          <button type="button" className={control} disabled={!page} onClick={() => setPage(page - 1)}>
            {copy.prev}
          </button>
          {page + 1} / {Math.ceil(rows.length / 20)}
          <button
            type="button"
            className={control}
            disabled={(page + 1) * 20 >= rows.length}
            onClick={() => setPage(page + 1)}
          >
            {copy.next}
          </button>
        </div>
      )}
    </div>
  );
}

function Archive() {
  const read = useRead("/api/harness/runs", parseRuns);
  const [id, select] = useState("");
  const [generation, retry] = useState(0);
  if ("message" in read) return <p role="status">{read.message}</p>;
  if (!read.data.length) return <p>{copy.emptyRuns}</p>;
  const run = read.data.find((row) => row.id === id);
  return (
    <>
      <label>
        {copy.run}{" "}
        <select value={id} className={control} onChange={(e) => select(e.target.value)}>
          <option value="">{copy.choose}</option>
          {read.data.map((row) => (
            <option key={row.id} value={row.id}>
              {row.id} · {row.job}
              {row.readError && ` · ${copy.readError}`}
            </option>
          ))}
        </select>
      </label>
      {run && (
        <>
          <div className="flex flex-wrap items-center gap-4">
            <a className="text-primary underline" href={`/function/tasks/detail?run_id=${run.id}`}>
              {copy.detail}
            </a>
            <button type="button" className={control} onClick={() => retry(generation + 1)}>
              {copy.retry}
            </button>
          </div>
          <Observation key={`${id}/${generation}`} run={id} job={run.job} />
        </>
      )}
    </>
  );
}

export default function AssetsPage() {
  const [generation, reset] = useState(0);
  useEffect(() => {
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted) reset((current) => current + 1);
    };
    window.addEventListener("pageshow", restore);
    return () => window.removeEventListener("pageshow", restore);
  }, []);
  return (
    <div key={generation} className="mx-4 space-y-5 lg:mx-6">
      <h1 className="font-semibold text-2xl">{copy.title}</h1>
      <section className={panel}>
        <h2 className="font-semibold text-lg">{copy.configured}</h2>
        <Configured />
      </section>
      <section className={panel}>
        <h2 className="font-semibold text-lg">{copy.archive}</h2>
        <Archive />
      </section>
    </div>
  );
}
