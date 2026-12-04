"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";

type CredentialStatus = {
  credential_id: string; origin: string; configured: true;
  kind?: "admin_cookie" | "customer_bearer";
};

function isCredentialStatus(value: unknown): value is CredentialStatus {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  return typeof row.credential_id === "string" && typeof row.origin === "string" && row.configured === true
    && (row.kind === undefined || row.kind === "admin_cookie" || row.kind === "customer_bearer");
}

export function XssCredentialSheet({ jobId }: { jobId: string }) {
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [credentials, setCredentials] = React.useState<CredentialStatus[]>([]);
  const idInput = React.useRef<HTMLInputElement>(null);
  const kindInput = React.useRef<HTMLSelectElement>(null);
  const originInput = React.useRef<HTMLInputElement>(null);
  const userInput = React.useRef<HTMLInputElement>(null);
  const passwordInput = React.useRef<HTMLInputElement>(null);
  const collection = `/api/harness/jobs/${encodeURIComponent(jobId)}/xss-credentials`;

  const clearSecrets = () => {
    if (userInput.current) userInput.current.value = "";
    if (passwordInput.current) passwordInput.current.value = "";
  };

  async function refresh() {
    const response = await fetch(collection, { credentials: "omit", cache: "no-store" });
    if (!response.ok) throw new Error("status_failed");
    const data = (await response.json()) as { credentials?: unknown };
    if (!Array.isArray(data.credentials) || !data.credentials.every(isCredentialStatus)) {
      throw new Error("invalid_status");
    }
    setCredentials(data.credentials);
  }

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const credentialId = idInput.current?.value.trim() ?? "";
    const kind = kindInput.current?.value ?? "admin_cookie";
    const origin = originInput.current?.value.trim() ?? "";
    const userId = userInput.current?.value ?? "";
    const password = passwordInput.current?.value ?? "";
    if (!credentialId || !origin || !userId || !password) return;
    setBusy(true);
    setError(null);
    try {
      const response = await fetch(`${collection}/${encodeURIComponent(credentialId)}`, {
        method: "PUT",
        credentials: "omit",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, origin, user_id: userId, password }),
      });
      if (!response.ok) {
        const data = (await response.json().catch(() => null)) as { error?: { code?: string } } | null;
        setError(data?.error?.code === "invalid_xss_origin"
          ? "경로·쿼리 없이 정확한 HTTPS 출처를 입력하세요."
          : data?.error?.code === "xss_origin_out_of_scope"
            ? "이 출처가 점검 설정의 허용 호스트에 없습니다."
            : data?.error?.code === "invalid_xss_credential"
              ? "계정 입력을 확인하세요. 비밀번호는 공백만 입력하거나 4096바이트를 넘을 수 없습니다."
              : data?.error?.code === "xss_credential_id_conflict"
                ? "참조 ID가 다른 로그인 용도로 이미 사용 중입니다. 별도 ID를 입력하세요."
              : `자격증명을 보관하지 못했습니다 (HTTP ${response.status}).`);
        return;
      }
      clearSecrets();
      await refresh();
    } catch {
      setError("작업 서버에 연결할 수 없습니다.");
    } finally {
      setBusy(false);
    }
  }

  async function remove(credentialId: string) {
    setBusy(true);
    setError(null);
    try {
      const response = await fetch(`${collection}/${encodeURIComponent(credentialId)}`, {
        method: "DELETE", credentials: "omit", cache: "no-store",
      });
      if (!response.ok) throw new Error("clear_failed");
      await refresh();
    } catch {
      setError("작업 서버에서 자격증명을 지우지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={(next) => {
      if (busy) return;
      if (!next) clearSecrets();
      setError(null);
      setOpen(next);
      if (next) void refresh().catch(() => setError("자격증명 상태를 확인하지 못했습니다."));
    }}>
      <SheetTrigger asChild>
        <Button type="button" size="sm" variant="outline">XSS 점검 계정 입력</Button>
      </SheetTrigger>
      <SheetContent className="w-full sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>XSS 점검 계정</SheetTitle>
          <SheetDescription>
            계정 정보는 작업 서버 메모리에만 보관되며 재시작하면 사라집니다.
            고객 계정과 관리자 계정을 별도로 등록하고 각 로그인 POST 승인을 받아야 합니다.
          </SheetDescription>
        </SheetHeader>
        <div className="grid gap-4 px-4 py-2">
          <form onSubmit={save} className="grid gap-3" autoComplete="off">
            <label className="grid gap-1 text-sm">로그인 용도
              <select ref={kindInput} name="kind" defaultValue="admin_cookie" className="h-9 rounded-md border bg-background px-3 text-sm">
                <option value="admin_cookie">관리자 쿠키 로그인</option>
                <option value="customer_bearer">고객 Bearer 로그인</option>
              </select>
            </label>
            <label className="grid gap-1 text-sm">참조 ID
              <Input ref={idInput} name="credential_id" required pattern="[a-z][a-z0-9_-]{0,31}" maxLength={32} placeholder="admin 또는 customer" autoComplete="off" />
            </label>
            <label className="grid gap-1 text-sm">정확한 출처
              <Input ref={originInput} name="origin" required type="url" placeholder="https://example.com:8443" autoComplete="off" />
            </label>
            <label className="grid gap-1 text-sm">아이디
              <Input ref={userInput} name="user_id" required maxLength={128} autoComplete="off" />
            </label>
            <label className="grid gap-1 text-sm">비밀번호
              <Input ref={passwordInput} name="password" required type="password" autoComplete="off" />
            </label>
            <Button type="submit" disabled={busy}>{busy ? "처리 중…" : "메모리에 보관"}</Button>
          </form>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <div className="grid gap-2">
            <p className="text-sm font-medium">보관 상태</p>
            {credentials.length === 0 && <p className="text-sm text-muted-foreground">보관된 계정 없음</p>}
            {credentials.map((item) => (
              <div key={item.credential_id} className="flex items-center justify-between gap-2 rounded-md border p-2 text-sm">
                <span className="min-w-0 break-all">{item.credential_id} · {item.kind === "customer_bearer" ? "고객 Bearer" : "관리자 쿠키"} · {item.origin}</span>
                <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void remove(item.credential_id)}>지우기</Button>
              </div>
            ))}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
