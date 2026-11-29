import { getNavigationLinks, sidebarItems } from "../navigation/sidebar/sidebar-items.ts";
import assert from "node:assert/strict";
import test from "node:test";

const dashboard = ["dashboard", "/dashboard/"];
const offensive = [
  ["offensive-overview", "/offensive/"],
  ["tasks", "/function/tasks/"],
  ["assets", "/function/assets/"],
  ["findings", "/function/findings/"],
  ["traffic", "/function/traffic/"],
];
const system = [
  ["llm", "/system/llm/"],
  ["agents", "/system/agents/"],
  ["skills", "/system/skills/"],
];

function destination(link) {
  assert.ok(!link.disabled, `${link.id} must be enabled`);
  return [link.id, link.url];
}

test("the sidebar exposes the dashboard, Offensive submenu and three System destinations", () => {
  const [workspaceGroup, systemGroup] = sidebarItems;
  assert.equal(sidebarItems.length, 2);
  const [dashboardItem, parent] = workspaceGroup.items;
  assert.equal(workspaceGroup.items.length, 2);
  assert.deepEqual(destination(dashboardItem), dashboard);
  assert.equal(parent.id, "offensive");
  assert.ok(!parent.disabled);
  assert.deepEqual(parent.subItems.map(destination), offensive);
  assert.deepEqual(systemGroup.items.map(destination), system);
});

test("the search link projection exposes the same nine destinations and omits the Offensive parent", () => {
  assert.deepEqual(
    getNavigationLinks(sidebarItems).map(({ groupId, link }) => [groupId, ...destination(link)]),
    [...[dashboard, ...offensive].map((item) => [1, ...item]), ...system.map((item) => [2, ...item])],
  );
});
