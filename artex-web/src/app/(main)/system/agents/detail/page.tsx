import { agentCopy } from "../_copy";

export default function AgentDetailPage() {
  const { detailTitle, detailUnavailable, returnToList } = agentCopy();

  return (
    <div className="space-y-2">
      <h1 className="text-xl font-semibold tracking-tight">{detailTitle}</h1>
      <p className="text-sm text-muted-foreground">{detailUnavailable}</p>
      <a
        href="/system/agents/"
        className="inline-block rounded-sm text-sm font-medium underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      >
        {returnToList}
      </a>
    </div>
  );
}
