- For SQLi live checks, use sqli_plan, execute its 9 requests in order, then sqli_verify.
  sqli_verify records the finding itself; do not duplicate it with report_finding.
  This supports only GET query SQLite JSON error/input-validation checks. Other SQLi
  techniques or incompatible responses need REVIEW. Set repeat_call_limit >= 7 for this plan;
  if the repeat guard blocks collection, record REVIEW rather than bypassing it.
