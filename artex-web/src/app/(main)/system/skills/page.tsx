"use client";

import { useEffect, useState } from "react";

import { skillCopy } from "./_copy";

export default function SkillsPage() {
  const copy = skillCopy();
  const [skills, setSkills] = useState<string[] | "loading" | "unavailable">("loading");

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch("/api/harness/skills", { credentials: "omit", signal: controller.signal });
        if (!response.ok) throw new Error("Skill list unavailable");
        const body = await response.json();
        if (!Array.isArray(body?.skills) || !body.skills.every((path: unknown) => typeof path === "string")) {
          throw new Error("Invalid skill list");
        }
        if (!controller.signal.aborted) setSkills(body.skills);
      } catch {
        if (!controller.signal.aborted) setSkills("unavailable");
      }
    }
    void load();
    return () => controller.abort();
  }, []);

  return (
    <div className="space-y-2">
      <h1 className="font-semibold text-xl tracking-tight">{copy.listTitle}</h1>
      {Array.isArray(skills) && skills.length > 0 ? (
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {skills.map((path) => (
            <li key={path}>{path}</li>
          ))}
        </ul>
      ) : (
        <p className="text-muted-foreground text-sm">{Array.isArray(skills) ? copy.empty : copy[skills]}</p>
      )}
    </div>
  );
}
