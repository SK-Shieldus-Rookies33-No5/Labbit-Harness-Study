"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { submitRunId } from "@/lib/harness-read/run-id-submit.mjs";

export function RunIdForm({ initialId = "", onOpen }: { initialId?: string; onOpen?: (runId: string) => void }) {
  const [value, setValue] = React.useState(initialId);
  const [error, setError] = React.useState(false);
  const inputId = React.useId();
  const errorId = React.useId();
  const router = useRouter();

  // No native submission: the CSP sets form-action 'none'.
  function submit(event: React.FormEvent<HTMLFormElement>) {
    const outcome = submitRunId(event, value, { onOpen, navigate: (href: string) => router.push(href) });
    setError(outcome === "invalid");
  }

  return (
    <form className="grid gap-1.5" onSubmit={submit}>
      <label htmlFor={inputId} className="font-medium text-sm">
        실행 ID로 직접 열기
      </label>
      <div className="flex max-w-xl gap-2">
        <Input
          id={inputId}
          name="id"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-invalid={error}
          aria-describedby={error ? errorId : undefined}
          value={value}
          onChange={(event) => {
            setValue(event.target.value);
            setError(false);
          }}
        />
        <Button type="submit" variant="outline">
          열기
        </Button>
      </div>
      {error && (
        <p id={errorId} className="text-destructive text-xs" role="alert">
          실행 ID는 영숫자로 시작하며 영숫자, 점, 밑줄, 하이픈으로 64자까지 입력할 수 있습니다. 연속된 점은 사용할 수
          없습니다.
        </p>
      )}
    </form>
  );
}
