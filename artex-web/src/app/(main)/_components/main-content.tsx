"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { useTranslations } from "next-intl";

import { SidebarTrigger } from "@/components/ui/sidebar";
import { isFullBleed, isInteractivePage } from "@/lib/page-modes";
import { cn } from "@/lib/utils";

import { LayoutControls } from "./sidebar/layout-controls";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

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

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const displayOnly = !isInteractivePage(pathname);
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
          <div className="flex items-center">
            <SidebarTrigger className="-ml-1" />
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
