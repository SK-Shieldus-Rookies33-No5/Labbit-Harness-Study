"use client";

/*
 * Published report Markdown. Adapted from the archive viewer's Markdown (AGPL-3.0, see
 * LICENSE-ARTEX): raw HTML is skipped and links and images render without URL attributes.
 */

import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

const ELEMENTS = [
  "a",
  "blockquote",
  "br",
  "code",
  "del",
  "em",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hr",
  "img",
  "li",
  "ol",
  "p",
  "pre",
  "strong",
  "table",
  "tbody",
  "td",
  "th",
  "thead",
  "tr",
  "ul",
];

const components: Components = {
  // Keep the visible labels while avoiding URL-bearing DOM nodes.
  a: ({ children }) => <span className="underline decoration-dotted">{children}</span>,
  img: ({ alt }) => <span>{alt || "[이미지]"}</span>,
  h1: ({ children }) => <h2 className="mt-3 font-semibold text-base">{children}</h2>,
  h2: ({ children }) => <h3 className="mt-4 border-b pb-1 font-semibold text-sm">{children}</h3>,
  h3: ({ children }) => <h4 className="mt-3 font-medium text-sm">{children}</h4>,
  p: ({ children }) => <p className="leading-relaxed">{children}</p>,
  ul: ({ children }) => <ul className="my-1 list-disc space-y-0.5 pl-5">{children}</ul>,
  ol: ({ children }) => <ol className="my-1 list-decimal space-y-0.5 pl-5">{children}</ol>,
  pre: ({ children }) => <pre className="my-1.5 overflow-auto rounded-md bg-muted/70 p-2.5 text-xs">{children}</pre>,
  code: ({ children }) => (
    <code className="break-all rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]">{children}</code>
  ),
  table: ({ children }) => (
    <div className="my-1.5 overflow-x-auto">
      <table className="w-full border-collapse text-xs">{children}</table>
    </div>
  ),
  th: ({ children }) => (
    <th className="border border-border bg-muted/60 px-2 py-1 text-left font-medium">{children}</th>
  ),
  td: ({ children }) => <td className="border border-border px-2 py-1 align-top">{children}</td>,
};

export function ReportMarkdown({ text }: { text: string }) {
  return (
    <div className="min-w-0 space-y-1.5 text-sm [&>*:first-child]:mt-0">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={components}
        allowedElements={ELEMENTS}
        urlTransform={() => ""}
        skipHtml
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
