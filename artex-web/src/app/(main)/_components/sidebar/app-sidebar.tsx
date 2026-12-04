"use client";

import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild size="lg" className="p-0! hover:bg-transparent active:bg-transparent group-data-[collapsible=icon]:p-0!">
              <Link prefetch={false} href="/dashboard/" aria-label="Labbit 대시보드">
                <span className="relative block h-12 w-[160px] shrink-0 overflow-hidden bg-sidebar group-data-[collapsible=icon]:size-8">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src="/labbit-logo.png"
                    alt=""
                    width={246}
                    height={96}
                    className="absolute -left-[22px] -top-[16px] h-20 w-[205px] max-w-none mix-blend-multiply dark:mix-blend-screen dark:invert dark:hue-rotate-180 group-data-[collapsible=icon]:-left-[21px] group-data-[collapsible=icon]:-top-[17px] group-data-[collapsible=icon]:h-16 group-data-[collapsible=icon]:w-[164px]"
                  />
                </span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={sidebarItems} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
    </Sidebar>
  );
}
