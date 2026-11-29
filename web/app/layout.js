import "./style.css";

import { VIEWER_BASE_PATH } from "../lib/run-routes.mjs";

export const metadata = { title: "하네스 실행 조회" };

export default function Layout({ children }) {
  return (
    <html lang="ko">
      <body>
        {children}
        {!VIEWER_BASE_PATH && (
          <footer className="dashboard source-credit">
            <a href="https://github.com/SK-Shieldus-Rookies33-No5/Labbit-Harness-Study/blob/main/web/NOTICE.md">
              라이선스
            </a>
          </footer>
        )}
      </body>
    </html>
  );
}
