import { getNavigationLinks, sidebarItems } from "../navigation/sidebar/sidebar-items.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const dashboard = ["dashboard", "/dashboard/"];
const offensive = [
  ["offensive-overview", "/offensive/"],
  ["tasks", "/function/tasks/"],
  ["archive", "/function/archive/"],
];
const system = [
  ["llm", "/system/llm/"],
  ["agents", "/system/agents/"],
  ["worker-profiles", "/system/worker-profiles/"],
  ["skills", "/system/skills/"],
];

function destination(link) {
  assert.ok(!link.disabled, `${link.id} must be enabled`);
  return [link.id, link.url];
}

test("the sidebar exposes the dashboard, Offensive submenu and four System destinations", () => {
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

test("the navigation link projection exposes only the visible destinations", () => {
  assert.deepEqual(
    getNavigationLinks(sidebarItems).map(({ groupId, link }) => [groupId, ...destination(link)]),
    [...[dashboard, ...offensive].map((item) => [1, ...item]), ...system.map((item) => [2, ...item])],
  );
});

test("the Offensive task link opens the existing Tasks screen with a harness execution label", () => {
  const tasks = sidebarItems[0].items[1].subItems.find((item) => item.id === "tasks");
  assert.equal(tasks.url, "/function/tasks/");
  assert.equal(tasks.title, "Run harness task");
  const messages = JSON.parse(readFileSync(new URL("../../messages/ko.json", import.meta.url), "utf8"));
  assert.match(messages.nav.item.tasks, /하네스 작업 실행/);
});

test("the Offensive archive link opens the unified archive and report viewer", () => {
  const archive = sidebarItems[0].items[1].subItems.find((item) => item.id === "archive");
  assert.equal(archive.url, "/function/archive/");
  const messages = JSON.parse(readFileSync(new URL("../../messages/ko.json", import.meta.url), "utf8"));
  assert.match(messages.nav.item.archive, /보관본·보고서/);
});
