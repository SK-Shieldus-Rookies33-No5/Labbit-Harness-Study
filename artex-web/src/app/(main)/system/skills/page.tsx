import { skillCopy } from "./_copy";

export default function SkillsPage() {
  const { listTitle, listUnavailable } = skillCopy();

  return (
    <div className="space-y-2">
      <h1 className="font-semibold text-xl tracking-tight">{listTitle}</h1>
      <p className="text-muted-foreground text-sm">{listUnavailable}</p>
    </div>
  );
}
