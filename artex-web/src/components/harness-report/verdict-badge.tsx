import { Badge } from "@/components/ui/badge";
import { TIER_DESCRIPTIONS, TIER_LABELS, VERDICT_SHORT_LABELS, type VerdictClass } from "@/lib/harness-report";
import { cn } from "@/lib/utils";

const VERDICT_STYLES: Record<VerdictClass, string> = {
  FAIL: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300",
  AI_CANDIDATE: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200",
  REVIEW: "border-slate-400/50 bg-slate-500/10 text-slate-700 dark:text-slate-200",
  PASS: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  OTHER: "border-border text-muted-foreground",
};

const TIER_STYLES: Record<string, string> = {
  specialist_verifier: "border-sky-500/40 text-sky-700 dark:text-sky-300",
  host_contract: "border-indigo-500/40 text-indigo-700 dark:text-indigo-300",
  llm_assessed: "border-amber-500/40 text-amber-800 dark:text-amber-200",
};

/** Display badge of a published verdict. `verdict` is the raw PASS/FAIL/REVIEW the host issued. */
export function VerdictBadge({ cls, verdict, className }: { cls: VerdictClass; verdict: string; className?: string }) {
  const text = cls === "OTHER" ? verdict || "—" : VERDICT_SHORT_LABELS[cls];
  const raw = cls === "AI_CANDIDATE" ? "AI_CANDIDATE" : verdict;
  return (
    <Badge variant="outline" className={cn(VERDICT_STYLES[cls], className)} data-verdict={cls}>
      {text}
      {raw && raw !== text && <span className="font-mono opacity-70">{raw}</span>}
    </Badge>
  );
}

export function TierBadge({ tier }: { tier: string }) {
  if (!tier) return null;
  return (
    <Badge
      variant="outline"
      className={cn("font-normal", TIER_STYLES[tier] ?? "text-muted-foreground")}
      title={TIER_DESCRIPTIONS[tier] ?? tier}
      data-tier={tier}
    >
      {TIER_LABELS[tier] ?? tier}
      <span className="font-mono opacity-60">{tier}</span>
    </Badge>
  );
}
