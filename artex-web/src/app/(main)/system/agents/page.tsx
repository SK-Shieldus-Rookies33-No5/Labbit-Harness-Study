import { agentCopy } from "./_copy";

export default function AgentsPage() {
  const { listTitle, listUnavailable } = agentCopy();

  return (
    <div className="space-y-2">
      <h1 className="text-xl font-semibold tracking-tight">{listTitle}</h1>
      <p className="text-sm text-muted-foreground">{listUnavailable}</p>
    </div>
  );
}
