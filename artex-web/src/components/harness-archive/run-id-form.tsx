"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { isRunId, RUN_DETAIL_PAGE } from "@/lib/harness-read/run-routes.mjs";

export function RunIdForm({ initialId = "", onOpen }: { initialId?: string; onOpen?: (runId: string) => void }) {
  const [value, setValue] = React.useState(initialId);
  const [error, setError] = React.useState(false);
  const inputId = React.useId();
  const errorId = React.useId();

  function submit(event: React.FormEvent<HTMLFormElement>) {
    if (!isRunId(value)) {
      event.preventDefault();
      setError(true);
      return;
    }
    if (onOpen) {
      event.preventDefault();
      onOpen(value);
    }
  }

  return (
    <form action={RUN_DETAIL_PAGE} method="get" className="grid gap-1.5" onSubmit={submit}>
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
