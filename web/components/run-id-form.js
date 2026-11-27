"use client";

import { useState } from "react";

import { isRunId, RUN_DETAIL_PAGE } from "../lib/run-routes.mjs";

export function RunIdForm({ initialId = "", onOpen }) {
  const [value, setValue] = useState(initialId);
  const [error, setError] = useState(false);

  function submit(event) {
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
    <form action={RUN_DETAIL_PAGE} method="get" className="run-id-form" onSubmit={submit}>
      <label htmlFor="run-id">실행 ID로 직접 열기</label>
      <div className="run-id-input">
        <input
          id="run-id"
          name="id"
          autoComplete="off"
          spellCheck={false}
          aria-invalid={error}
          aria-describedby={error ? "run-id-error" : undefined}
          value={value}
          onChange={(event) => {
            setValue(event.target.value);
            setError(false);
          }}
        />
        <button type="submit">열기</button>
      </div>
      {error && (
        <p id="run-id-error" className="run-error" role="alert">
          실행 ID는 영숫자로 시작하며 영숫자, 점, 밑줄, 하이픈으로 64자까지 입력할 수 있습니다. 연속된 점은 사용할 수 없습니다.
        </p>
      )}
    </form>
  );
}
