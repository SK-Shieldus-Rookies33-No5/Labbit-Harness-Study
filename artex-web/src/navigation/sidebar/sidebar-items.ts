import {
  Activity,
  Bot,
  Brain,
  Bug,
  IdCard,
  LayoutDashboard,
  type LucideIcon,
  Network,
  Sparkles,
  Target,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "AegisLoop",
    items: [
      { id: "dashboard", title: "Overview", url: "/dashboard/", icon: LayoutDashboard },
      {
        id: "offensive",
        title: "Offensive",
        icon: Target,
        subItems: [
          { id: "offensive-overview", title: "Offensive overview", url: "/offensive/", icon: LayoutDashboard },
          { id: "tasks", title: "Run harness task", url: "/function/tasks/", icon: Target },
          { id: "assets", title: "Assets", url: "/function/assets/", icon: Network },
          { id: "findings", title: "Findings", url: "/function/findings/", icon: Bug },
          { id: "traffic", title: "Traffic", url: "/function/traffic/", icon: Activity },
        ],
      },
    ],
  },
  {
    id: 2,
    label: "System",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm/", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents/", icon: Bot },
      { id: "worker-profiles", title: "Worker profiles", url: "/system/worker-profiles/", icon: IdCard },
      { id: "skills", title: "Skill", url: "/system/skills/", icon: Sparkles },
    ],
  },
];

export function getNavigationLinks(groups: readonly NavGroup[]) {
  return groups.flatMap((group) =>
    group.items.flatMap((item) => (item.subItems ?? [item]).map((link) => ({ groupId: group.id, link }))),
  );
}
