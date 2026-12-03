Client-side transformation was observed for the request fields listed in e2e_observations: the value typed into the form was not sent as typed.
- Do not assign http_send with a hand-written body for those requests; a worker cannot produce the transformed value.
- Keep logging in with browser_login; this observation does not change the login procedure.
- If a check must change the value of a transformed field, record that candidate as REVIEW and name the transformed field as the reason. The observation covers only the listed requests and fields.
