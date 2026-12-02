- For SQLi source review, judge each execution path and query-construction branch using
  file:line evidence. Use 양호 when the evidence establishes safe construction through the
  final DB call, 결함 when it demonstrates a defect, and 미확인 when it is insufficient.
  Do not translate a live verdict into a source judgment or vice versa.
