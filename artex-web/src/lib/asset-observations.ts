import { isHarnessJobSummary, isHarnessRunSnapshot, isSafeId } from "./harness-jobs";

type ObjectValue = Record<string, unknown>;
function object(value: unknown): ObjectValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("invalid object");
  return value as ObjectValue;
}

function integer(value: unknown, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
}

function list(value: unknown, key: string) {
  const envelope = object(value);
  const rows = envelope[key];
  if (!Array.isArray(rows) || rows.length !== envelope.total) throw Error("invalid list");
  const ids = new Set<string>();
  for (const row of rows) {
    const id = object(row)[key === "jobs" ? "job_id" : "run_id"];
    if (!isSafeId(id) || ids.has(id)) throw Error("invalid list id");
    ids.add(id);
  }
  return rows;
}

function validHost(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 253) return false;
  if (/^\[[a-f\d:.]+\]$/i.test(value)) {
    try {
      return new URL(`http://${value}`).hostname === value.toLowerCase();
    } catch {
      return false;
    }
  }
  if (/^[\d.]+$/.test(value)) {
    return value.split(".").length === 4 && value.split(".").every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255);
  }
  return value.split(".").every((label) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label));
}

function authority(raw: unknown) {
  if (typeof raw !== "string" || raw.length > 260) return null;
  const match = /^(\[[\da-f:.]+\]|[a-z\d.-]+)(?::(\d{1,5}))?$/i.exec(raw);
  return match && match[0] === raw && validHost(match[1]) && (!match[2] || (+match[2] > 0 && +match[2] <= 65535))
    ? raw
    : null;
}

export function parseJobs(value: unknown) {
  return list(value, "jobs").map((job) => {
    if (!isHarnessJobSummary(job)) throw Error("invalid job");
    const target = job.target;
    const base =
      typeof target.base_url === "string" && /^(https?):\/\/([^/?#\\\s]+)(?:\/[^?#\\\s]*)?$/i.exec(target.base_url);
    return {
      id: job.job_id,
      origin: base && authority(base[2]) ? `${base[1]}://${base[2]}` : null,
      hosts: Array.isArray(target.allowed_hosts) ? target.allowed_hosts.map(authority) : [null],
    };
  });
}

export function parseRuns(value: unknown) {
  return list(value, "runs").map((run) => {
    if (!isHarnessRunSnapshot(run) || !isSafeId(run.job_id)) throw Error("invalid run");
    return { id: run.run_id, job: run.job_id, readError: run.status === "read_error" };
  });
}

export interface Group {
  host: string;
  count: number;
  first_seq: number;
  status: number | null;
  scheme?: string;
  port?: number;
}

export function parseObservations(value: unknown, run: string, job: string) {
  const data = object(value);
  const { coverage, inspected, matched_total: total, as_of_seq: pin, omitted, excluded_copies: copies } = data;
  if (
    data.run_id !== run ||
    data.job_id !== job ||
    !integer(inspected, 100) ||
    !integer(copies, inspected) ||
    !integer(omitted, inspected - copies) ||
    data.eligible !== inspected - copies - omitted ||
    data.storage !== (coverage === "not_captured" ? "not_configured" : "available")
  )
    throw Error("invalid scope");
  if (coverage === "not_captured") {
    if (total !== null || pin !== null || inspected !== 0) throw Error("invalid absent component");
  } else if (
    !integer(total) ||
    !integer(pin) ||
    total > pin ||
    (!total && pin !== 0) ||
    inspected !== Math.min(100, total) ||
    coverage !== (total > inspected || omitted ? "partial" : "complete")
  ) {
    throw Error("invalid coverage");
  }
  function groups(key: "hosts" | "services"): Group[] {
    const rows = data[key];
    if (!Array.isArray(rows) || rows.length > 100) throw Error("invalid groups");
    let count = 0;
    let previous = 0;
    const keys = new Set<string>();
    const result = rows.map((item) => {
      const { host, count: n, first_seq, status, scheme, port } = object(item);
      if (
        !validHost(host) ||
        !integer(n, 100) ||
        n === 0 ||
        !integer(first_seq) ||
        !integer(pin) ||
        first_seq <= previous ||
        first_seq > pin ||
        (status !== null && (!integer(status, 599) || status < 100))
      )
        throw Error("invalid group");
      const group: Group = { host, first_seq, status, count: n };
      if (key === "services") {
        if ((scheme !== "http" && scheme !== "https") || !integer(port, 65535) || !port) throw Error("invalid service");
        Object.assign(group, { scheme, port });
      }
      const id = JSON.stringify([host, group.scheme, group.port]);
      if (keys.has(id)) throw Error("duplicate group");
      keys.add(id);
      count += n;
      previous = first_seq;
      return group;
    });
    if (count !== Number(inspected) - Number(copies) - Number(omitted)) throw Error("invalid count");
    return result;
  }
  const hosts = groups("hosts"),
    services = groups("services");
  for (const host of hosts) {
    const members = services.filter((service) => service.host === host.host);
    if (
      members[0]?.first_seq !== host.first_seq ||
      members[0]?.status !== host.status ||
      members.reduce((sum, row) => sum + row.count, 0) !== host.count
    )
      throw Error("inconsistent host");
  }
  return {
    coverage,
    inspected,
    total: total as number | null,
    pin: pin as number | null,
    omitted,
    copies,
    hosts,
    services,
  };
}
