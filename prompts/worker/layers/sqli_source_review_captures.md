Use sqli_review_captures when a known normal HTTP capture already exists in this worker.
The tool summarizes observed field names and compares status and body against that capture.
Use changed_input_names and one_input_changed to check that a live comparison varied one
input only; a field name is a candidate until source or an actual request proves control.
Use the original transaction IDs, including failed and incomplete attempts. Interpret
differences alongside source and normal business behavior. The tool makes no requests.
Confirm route side effects before considering any replay, including for GET requests.
