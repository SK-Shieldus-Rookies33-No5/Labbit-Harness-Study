"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus web/src/components/markdown.tsx
 * at 556495c. AGPL-3.0, see web/LICENSE.
 */

import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

const elements = [
  "a", "blockquote", "br", "code", "del", "em", "h1", "h2", "h3", "h4", "h5", "h6",
  "hr", "img", "li", "ol", "p", "pre", "strong", "table", "tbody", "td", "th",
  "thead", "tr", "ul",
];

const components = {
  // Keep the visible labels while avoiding URL-bearing DOM nodes.
  a: ({ children }) => <span>{children}</span>,
  img: ({ alt }) => <span>{alt || "[이미지]"}</span>,
  code: ({ children }) => <code>{children}</code>,
  table: ({ children }) => (
    <div className="report-table-scroll">
      <table>{children}</table>
    </div>
  ),
  th: ({ children }) => <th>{children}</th>,
  td: ({ children }) => <td>{children}</td>,
};

export function Markdown({ text }) {
  return (
    <div className="report-markdown">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={components}
        allowedElements={elements}
        urlTransform={() => ""}
        skipHtml
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
