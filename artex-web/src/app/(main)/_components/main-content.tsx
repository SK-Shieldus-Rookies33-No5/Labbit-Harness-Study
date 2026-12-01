"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { useTranslations } from "next-intl";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";

import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

const supportedPages = new Set([
  "/dashboard",
  "/offensive",
  "/function/tasks",
  "/function/tasks/detail",
  "/function/assets",
  "/function/findings",
  "/function/findings/detail",
  "/function/traffic",
  "/system/llm",
  "/system/agents",
  "/system/agents/detail",
  "/system/skills",
  "/system/worker-profiles",
]);

function DemoNotice() {
  const t = useTranslations("localMode");
  return (
    <p className="border-b bg-muted px-4 py-2 text-muted-foreground text-sm lg:px-6">
      <strong className="font-medium text-foreground">{t("label")}</strong>
      {" · "}
      {t("displayOnly")}
    </p>
  );
}

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，
  // 先去掉尾斜杠再判前缀，否则列表页会被误判成详情页而丢掉全局头部。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const displayOnly = !supportedPages.has(pathname.replace(/\/+$/, ""));
  const content = displayOnly ? <div inert>{children}</div> : children;

  if (isFullBleed(pathname)) {
    return (
      <>
        {displayOnly && <DemoNotice />}
        {content}
      </>
    );
  }

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex items-center gap-2">
            <LayoutControls />
            <ThemeSwitcher />
          </div>
        </div>
      </header>
      {displayOnly && <DemoNotice />}
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {content}
      </div>
    </>
  );
}
