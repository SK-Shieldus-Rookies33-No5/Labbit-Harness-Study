import "./style.css";

export const metadata = { title: "하네스 실행 조회" };

export default function Layout({ children }) {
  return (
    <html lang="ko">
      <body>{children}</body>
    </html>
  );
}
