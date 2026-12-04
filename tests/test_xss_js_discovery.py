"""저장된 HTML/JS만 분석하고 출력에는 후보 이름·원본 ID만 남긴다."""

import json

import pytest

from base_harness.tools.builtin.xss.js_discovery import (
    _spa_navigation_paths_for_source,
    xss_js_discover_inputs_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

BASE = "http://localhost:8080/app/page?session=SECRET"


def _record(
    call_id: str,
    *,
    url: str = BASE,
    media: str = "text/html",
    body: str = "",
    truncated: bool = False,
    status: int = 200,
) -> dict:
    return {
        "transaction_id": call_id,
        "request": {"method": "GET", "url": url},
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "truncated": truncated, "text": body},
        },
        "execution": {"error": None, "timeout": False},
    }


def _run(*records: dict, run_id: str = "run", evidence_ids: frozenset[str] | None = None):
    store = TransactionStore()
    for record in records:
        store.add("run", record)
    ids = [record["transaction_id"] for record in records]
    output = xss_js_discover_inputs_tool(store).handler(
        {"response_call_ids": ids},
        ToolContext(
            run_id,
            "discover",
            evidence_ids if evidence_ids is not None else frozenset(ids),
        ),
    )
    return output, json.loads(output.content) if not output.is_error else {}


def test_html_inline_sources_and_same_origin_script_refs() -> None:
    html = """
    <script src="/static/app.js?cache=VERSION"></script>
    <script src="https://outside.invalid/evil.js?secret=LEAK"></script>
    <script type="application/ld+json">{"url":"/fake?x=1"}</script>
    <script>
      const params = new URLSearchParams(window.location.search);
      const q = params.get('q');
      fetch('/api/search?term=' + q);
      // fetch('/comment?commented=1');
      fetch('https://outside.invalid/api?external=1');
    </script>
    """
    output, result = _run(_record("page", body=html))
    assert not output.is_error
    assert output.findings == ()
    assert result["analysis_status"] == "completed"
    assert result["candidate_count"] == 2
    assert {(x["url"], x["parameter"]) for x in result["candidates"]} == {
        ("http://localhost:8080/app/page", "q"),
        ("http://localhost:8080/api/search", "term"),
    }
    assert result["script_references"] == [
        {"url": "http://localhost:8080/static/app.js", "evidence_call_ids": ["page"]}
    ]
    assert result["xss_verdict"] == "REVIEW"
    assert "SECRET" not in output.content
    assert "VERSION" not in output.content
    assert "outside.invalid" not in output.content


def test_captured_js_response_extracts_query_without_claiming_method_or_page() -> None:
    script = """
    fetch('/api/items?item=42&csrfToken=SECRET');
    xhr.open('POST', '/api/update?mode=one');
    new URLSearchParams(location.search).get('sort');
    """
    output, result = _run(
        _record(
            "js",
            url="http://localhost:8080/static/app.js",
            media="application/javascript",
            body=script,
        )
    )
    assert not output.is_error
    assert result["candidate_count"] == 2
    assert {(x["method"], x["parameter"]) for x in result["candidates"]} == {
        ("UNKNOWN", "item"),
        ("POST", "mode"),
    }
    assert all(x["requires_approval"] for x in result["candidates"])
    assert result["skipped_sensitive_inputs"] == 1
    assert "SECRET" not in output.content


def test_spa_fetch_post_body_and_template_query_are_input_leads_only() -> None:
    script = """
    fetch('/api/inquiries', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({subject, content: editor.html, csrfToken: token})
    });
    fetch(`/api/search?keyword=${term}&page=1`);
    fetch('/api/items/' + itemId, {method: 'POST', body: JSON.stringify({wrong: 1})});
    """
    output, result = _run(
        _record(
            "js",
            url="http://localhost:8080/static/spa.js?session=SECRET",
            media="text/javascript",
            body=script,
        )
    )
    assert not output.is_error
    assert {
        (item["method"], item["url"], item["location"], item["parameter"])
        for item in result["candidates"]
    } == {
        ("POST", "http://localhost:8080/api/inquiries", "json_body", "subject"),
        ("POST", "http://localhost:8080/api/inquiries", "json_body", "content"),
        ("UNKNOWN", "http://localhost:8080/api/search", "query", "keyword"),
        ("UNKNOWN", "http://localhost:8080/api/search", "query", "page"),
    }
    assert result["skipped_sensitive_inputs"] == 1
    assert result["xss_verdict"] == "REVIEW" and output.findings == ()
    assert "csrfToken" not in output.content and "editor.html" not in output.content


def test_spa_axios_query_and_json_body_respect_static_same_origin_boundary() -> None:
    script = """
    axios.get('/api/notices', {params: {keyword, sort: 'recent', csrfToken: token}});
    axios.post('/api/messages', {title, content: editor.html, password: pw});
    axios({url: '/api/topics', method: 'PATCH', params: {mode: 'edit'},
           data: {summary}});
    axios.post('https://outside.invalid/api', {external: 1});
    axios.post(`/api/${dynamic}`, {dynamicPath: 1});
    const fake = "axios.post('/api/fake', {fakeField: 1})";
    """
    output, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert not output.is_error
    assert {
        (item["method"], item["url"], item["location"], item["parameter"])
        for item in result["candidates"]
    } == {
        ("GET", "http://localhost:8080/api/notices", "query", "keyword"),
        ("GET", "http://localhost:8080/api/notices", "query", "sort"),
        ("POST", "http://localhost:8080/api/messages", "json_body", "title"),
        ("POST", "http://localhost:8080/api/messages", "json_body", "content"),
        ("PATCH", "http://localhost:8080/api/topics", "query", "mode"),
        ("PATCH", "http://localhost:8080/api/topics", "json_body", "summary"),
    }
    assert result["skipped_sensitive_inputs"] == 2
    assert result["xss_verdict"] == "REVIEW" and output.findings == ()
    for private in ("csrfToken", "password", "outside.invalid", "fakeField", "editor.html"):
        assert private not in output.content


def test_spa_api_call_budget_reports_partial_analysis() -> None:
    script = "fetch('/api/items?item=1');" * 1024 + "fetch('/api/items?late=1');"
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidate_count"] == 1
    assert result["candidates"][0]["parameter"] == "item"
    assert result["analysis_status"] == "partial"
    assert result["issues"] == ["js: API call sites capped"]


def test_wrapper_definition_budget_reports_partial_analysis() -> None:
    script = "".join(f"const f{i}=(method,path)=>{{return 1}};" for i in range(1025))
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidate_count"] == 0
    assert result["endpoint_leads"] == []
    assert result["analysis_status"] == "partial"
    assert result["issues"] == ["js: wrapper definitions capped"]


def test_minified_http_wrapper_yields_only_explicit_query_names_and_endpoint_leads() -> None:
    script = """
    const send=(method,path,config)=>fetch(
      path+(config.query?'?'+new URLSearchParams(config.query):''),
      {...config,method}
    );
    const route=async(path,value,unused)=>{
      return send('GET',path,{query:{keyword:value},auth:false});
    };
    const api={
      list:opts=>opts?.sort?send('GET','/catalog',{query:opts}):null,
      opaque:opts=>send('GET','/opaque',{query:opts}),
      create:payload=>send('POST','/catalog',{body:payload}),
      search:opts=>route('/catalog/search',opts.keyword,false),
      private:()=>send('GET','/SECRET/private',{query:{hidden:1}}),
      external:()=>send('GET','https://outside.invalid/data',{query:{wrong:1}})
    };
    const fake="send('GET','/fake',{query:{fakeField:1}})";
    """
    output, result = _run(
        _record(
            "js",
            url="http://localhost:8080/static/spa.js?session=SECRET",
            media="text/javascript",
            body=script,
        )
    )
    assert not output.is_error
    assert {
        (row["method"], row["url"], row["location"], row["parameter"])
        for row in result["candidates"]
    } == {
        ("GET", "http://localhost:8080/catalog", "query", "sort"),
        ("GET", "http://localhost:8080/catalog/search", "query", "keyword"),
    }
    assert {(row["method"], row["url"]) for row in result["endpoint_leads"]} == {
        ("GET", "http://localhost:8080/catalog"),
        ("GET", "http://localhost:8080/opaque"),
        ("POST", "http://localhost:8080/catalog"),
        ("GET", "http://localhost:8080/catalog/search"),
    }
    assert [
        row["requires_approval"] for row in result["endpoint_leads"] if row["method"] == "POST"
    ] == [True]
    assert result["xss_verdict"] == "REVIEW" and output.findings == ()
    assert "fakeField" not in output.content and "outside.invalid" not in output.content
    assert "SECRET" not in output.content


def test_static_endpoint_leads_have_an_independent_output_limit() -> None:
    script = (
        "const send=(method,path,config)=>fetch(path,{...config,method});"
        + "".join(f"send('GET','/collection/{i}');" for i in range(51))
    )
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidate_count"] == 0
    assert len(result["endpoint_leads"]) == 50
    assert result["endpoint_leads_capped"]
    assert result["analysis_status"] == "completed"


def test_verbose_bundle_stays_parseable_and_prioritizes_named_input_lead() -> None:
    script = (
        "const current=location.hash.slice(1);const menu=['/screens/interesting'];"
        + "const send=(method,path,config)=>"
          "fetch(path+'?'+new URLSearchParams(config.query),{method});"
        + "".join(f"send('GET','/collection/{i:03d}/{'x' * 400}',{{}});" for i in range(180))
        + "send('GET','/interesting',{query:{keyword:term}});"
    )
    output, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert not output.is_error
    assert len(output.content) <= 16_000
    assert result["analysis_status"] == "partial", (
        len(output.content), result["endpoint_lead_count"], len(result["endpoint_leads"])
    )
    assert result["output_capped"]
    assert result["candidate_count"] == 1
    assert result["candidates"][0]["parameter"] == "keyword"
    assert result["spa_route_leads"][0]["route_path"] == "/screens/interesting"
    assert result["endpoint_leads"][0]["url"] == "http://localhost:8080/interesting"
    assert result["endpoint_leads_omitted_count"] == (
        result["endpoint_lead_count"] - len(result["endpoint_leads"])
    )
    assert result["endpoint_leads_omitted_count"] > 0
    assert result["xss_verdict"] == "REVIEW" and not output.findings


def test_auth_and_storage_leads_survive_verbose_bundle_output_cap() -> None:
    script = (
        "const send=(method,path,config)=>fetch(path,{...config,method});"
        + "".join(
            f"send('GET','/collection/{i:03d}/{'x' * 160}',{{}});"
            for i in range(180)
        )
        + "send('POST','/api/auth/login/password',{body:payload});"
        + 'const key="labbit.tokens",store={set(c){'
          'sessionStorage.setItem(key,JSON.stringify('
          '{accessToken:c.accessToken,refreshToken:c.refreshToken}))}};'
    )
    output, result = _run(_record(
        "js", url="http://localhost:8080/assets/app.js",
        media="application/javascript", body=script,
    ))
    assert not output.is_error
    assert len(output.content) <= 16_000 and result["output_capped"]
    assert result["auth_login_leads"] == [{
        "method": "POST", "url": "http://localhost:8080/api/auth/login/password",
        "observed_in": ["script_response"], "evidence_call_ids": ["js"],
        "requires_approval": True,
    }]
    assert result["session_storage_leads"] == [{
        "storage_kind": "sessionStorage", "storage_key": "labbit.tokens",
        "token_field": "accessToken",
        "value_shape": "JSON.stringify(object_literal)",
        "evidence_call_ids": ["js"], "requires_runtime_confirmation": True,
    }]
    assert result["xss_verdict"] == "REVIEW" and output.findings == ()


def test_session_storage_leads_reject_dynamic_ambiguous_and_quoted_calls() -> None:
    script = '''
      const decoy = "sessionStorage.setItem('fake',JSON.stringify({accessToken:x.accessToken}))";
      // sessionStorage.setItem('comment',JSON.stringify({accessToken:x.accessToken}));
      let changed = 'first'; changed = 'second';
      sessionStorage.setItem(changed, JSON.stringify({accessToken:x.accessToken}));
      sessionStorage.setItem(dynamicKey, JSON.stringify({accessToken:x.accessToken}));
      sessionStorage.setItem('static-token', JSON.stringify({accessToken:'STATIC_SECRET'}));
      sessionStorage.setItem('good-key', JSON.stringify({accessToken:x.accessToken}));
    '''
    output, result = _run(_record(
        "js", url="http://localhost:8080/assets/app.js",
        media="application/javascript", body=script,
    ))
    assert not output.is_error
    assert [(row["storage_key"], row["token_field"])
            for row in result["session_storage_leads"]] == [
                ("good-key", "accessToken"),
            ]
    assert "STATIC_SECRET" not in output.content


def test_long_auth_login_urls_cannot_break_complete_json_limit() -> None:
    script = (
        "const send=(method,path)=>fetch(path,{method});"
        + "".join(
            f"send('POST','/auth/login/{i}/{'x' * 1500}');"
            for i in range(12)
        )
    )
    output, result = _run(_record(
        "js", url="http://localhost:8080/assets/app.js",
        media="application/javascript", body=script,
    ))
    assert not output.is_error
    assert len(output.content) <= 16_000
    assert result["auth_login_lead_count"] == 12
    assert result["auth_login_leads_capped"]
    assert result["auth_login_leads_omitted_count"] == (
        12 - len(result["auth_login_leads"])
    )


def test_hash_router_surfaces_separate_static_route_literals_as_passive_leads() -> None:
    script = """
    const current = window.location.hash.replace(/^#/, '') || '/';
    const menu = [
      {label: 'Notices', path: '/support/notices'},
      {label: 'FAQ', path: '/support/faq'}
    ];
    fetch('/api/notices/search?keyword=hello');
    const quoted = "window.location.hash and '/quoted-decoy'";
    const asset = '/assets/app.js';
    const external = 'https://outside.invalid/support/elsewhere';
    // const commented = '/commented';
    """
    output, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert not output.is_error
    assert result["spa_route_lead_count"] == 2
    assert [row["route_path"] for row in result["spa_route_leads"]] == [
        "/support/notices",
        "/support/faq",
    ]
    assert result["spa_route_leads"][0]["evidence_call_ids"] == ["js"]
    assert result["spa_route_leads"][0]["route_usage"] == "navigation_literal"
    assert result["spa_route_leads"][0]["navigation_evidence"] == [
        "menu_link", "route_prop",
    ]
    assert all(row["requires_rendered_confirmation"] for row in result["spa_route_leads"])
    assert result["spa_route_leads_omitted_count"] == 0
    assert result["xss_verdict"] == "REVIEW" and not output.findings
    assert "outside.invalid" not in output.content


def test_hash_route_leads_prefer_navigation_and_exclude_prefix_inferred_transport() -> None:
    script = """
    const current=location.hash;
    const menu=[{label:'Notices',path:'/support/notices'}];
    const transport=(...args)=>fetch(...args);
    function normalize(path){
      const fixed=path.startsWith('/')?path:`/${path}`;
      return fixed==='/api'||fixed.startsWith('/api/')?fixed:`/api${fixed}`;
    }
    function buildUrl(path,query){
      const params=new URLSearchParams;
      Object.entries(query||{}).forEach(([key,value])=>params.set(key,value));
      const suffix=params.toString();
      return `${normalize(path)}${suffix?'?'+suffix:''}`;
    }
    function request(method,path,{query:q}={}){
      const options={method};
      return transport(buildUrl(path,q),options);
    }
    request('GET','/notices/search',{query:{keyword:term}});
    """
    _, result = _run(_record(
        "js", url="http://localhost:8080/static/spa.js",
        media="text/javascript", body=script,
    ))
    assert result["candidates"][0]["url"] == "http://localhost:8080/api/notices/search"
    assert [lead["route_path"] for lead in result["spa_route_leads"]] == [
        "/support/notices"
    ]
    assert result["spa_route_leads"][0]["route_usage"] == "navigation_literal"


def test_transport_config_path_property_does_not_become_a_spa_navigation_hint() -> None:
    script = """
    const current=location.hash;
    const requestConfig={path:'/catalog'};
    const transport=(...args)=>fetch(...args);
    function normalize(path){
      const fixed=path.startsWith('/')?path:`/${path}`;
      return fixed==='/v2'||fixed.startsWith('/v2/')?fixed:`/v2${fixed}`;
    }
    function buildUrl(path,query){
      const params=new URLSearchParams;
      Object.entries(query||{}).forEach(([key,value])=>params.set(key,value));
      const suffix=params.toString();
      return `${normalize(path)}${suffix?'?'+suffix:''}`;
    }
    function request(method,path,{query:q}={}){
      return transport(buildUrl(path,q),{method});
    }
    request('GET','/catalog',{query:{keyword:term}});
    """
    source_url = "http://localhost:8080/static/spa.js"
    source = _record("js", url=source_url, media="text/javascript", body=script)
    _, result = _run(source)

    assert result["candidates"][0]["url"] == "http://localhost:8080/v2/catalog"
    assert not any(item["route_path"] == "/catalog" for item in result["spa_route_leads"])
    assert _spa_navigation_paths_for_source(source, source_url, script) == []


def test_route_literals_need_executable_hash_access() -> None:
    script = """
    const menu = ['/support/notices'];
    const fakeHash = 'window.location.hash';
    // location.hash
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["spa_route_lead_count"] == 0
    assert result["spa_route_leads"] == []


def test_regex_character_class_quotes_do_not_hide_following_hash_router() -> None:
    script = 'const re=/["\']/;const current=location.hash;const path="/support/notices";'
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert [row["route_path"] for row in result["spa_route_leads"]] == [
        "/support/notices"
    ]


def test_hash_text_inside_regex_does_not_create_spa_route_lead() -> None:
    script = "const re=/location.hash/;const path='/support/notices';"
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["spa_route_leads"] == []


def test_spa_route_evidence_ids_identify_the_source_containing_the_literal() -> None:
    html = '<script src="/static/spa.js"></script>'
    script = "const current=location.hash.slice(1);const path='/support/notices';"
    _, result = _run(
        _record("page", body=html),
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        ),
    )
    assert result["spa_route_leads"][0]["evidence_call_ids"] == ["js"]


def test_spa_route_lead_count_and_omission_are_bounded() -> None:
    script = "const route=location.hash.slice(1);" + "".join(
        f"const route{i}='/screen/{i}';" for i in range(40)
    )
    output, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert len(output.content) <= 16_000
    assert result["spa_route_lead_count"] == 40
    assert len(result["spa_route_leads"]) == 32
    assert result["spa_route_leads_capped"]
    assert result["spa_route_leads_omitted_count"] == 8


def test_bounded_query_builder_reports_only_an_abstract_dynamic_path() -> None:
    script = """
    function buildPath(path, fields) {
      const params = new URLSearchParams();
      Object.entries(fields || {}).forEach(([key, value]) => {
        if (value != null) params.set(key, value);
      });
      const query = params.toString();
      return `${path}${query ? '?' + query : ''}`;
    }
    const href = buildPath(`/records/${encodeURIComponent(item.uuid)}/print`,
                           {heading: title, tone: color});
    """
    output, result = _run(_record("js", url="http://localhost:8080/assets/app.js",
                                  media="application/javascript", body=script))

    assert not output.is_error
    assert result["templated_endpoint_leads"] == [{
        "path_template": "/records/{uuid}/print",
        "query_parameters": ["heading", "tone"],
        "method": "UNCONFIRMED",
        "path_resolution": "unresolved_dynamic_segment",
        "url_builder_function": "buildPath",
        "requires_rendered_confirmation": True,
        "evidence_call_ids": ["js"],
    }]
    assert result["candidates"] == []
    assert result["endpoint_leads"] == []
    assert result["xss_verdict"] == "REVIEW"


def test_saved_bundle_query_builder_excerpt_retains_dynamic_print_lead() -> None:
    # Short excerpt of an observed minified public bundle; the path remains
    # unresolved until a rendered UI link supplies a concrete identifier.
    script = (
        'function Ic(c,u,o=iv){const r=new URLSearchParams;'
        'Object.entries(u||{}).forEach(([p,v])=>{v!=null&&v!==""&&r.set(p,v)});'
        'const f=r.toString();return`${hy(o)}${sv(c)}${f?"?"+f:""}`}'
        'const p=Ic(`/notices/${encodeURIComponent(c.id)}/print`,{caption:o,accent:f});'
    )
    output, result = _run(_record("js", url="https://bank.example/assets/app.js",
                                  media="application/javascript", body=script))

    assert not output.is_error
    assert [(item["path_template"], item["query_parameters"])
            for item in result["templated_endpoint_leads"]] == [
        ("/notices/{id}/print", ["caption", "accent"]),
    ]
    assert all("https://" not in item["path_template"]
               for item in result["templated_endpoint_leads"])


def test_dynamic_path_decoys_and_sensitive_query_names_are_excluded() -> None:
    script = """
    function url(path, fields) {
      const q = new URLSearchParams();
      Object.entries(fields || {}).forEach(([k, v]) => q.set(k, v));
      const suffix = q.toString();
      return `${path}${suffix ? '?' + suffix : ''}`;
    }
    // url(`/fake/${encodeURIComponent(row.id)}`, {title: value});
    const fake = 'url(`/fake/${encodeURIComponent(row.id)}`, {title: value})';
    const fakeFunction = "function pretend(){url(`/fake-function/"
      + "${encodeURIComponent(row.id)}`, {title: value})}";
    url(`/records/${encodeURIComponent(row.id)}/print`, {csrfToken: token});
    url(`/records/${encodeURIComponent(user.accessToken)}/print`, {title: value});
    url(`/records/${encodeURIComponent(user.password)}/print`, {title: value});
    url(`/records/${row.id}/print`, {title: value});
    url(`/records/${encodeURIComponent(row.id)}/print`, {title: value});
    """
    _, result = _run(_record("js", url="http://localhost:8080/assets/app.js",
                             media="text/javascript", body=script))
    assert result["templated_endpoint_lead_count"] == 1
    assert result["templated_endpoint_leads"][0]["query_parameters"] == ["title"]


def test_dynamic_template_list_and_json_output_stay_bounded() -> None:
    prefix = (
        "function url(path, fields){const q=new URLSearchParams;"
        "Object.entries(fields||{}).forEach(([k,v])=>q.set(k,v));"
        "const s=q.toString();return`${path}${s?'?'+s:''}`}"
    )
    script = prefix + "".join(
        f"url(`/records/{index}/${{encodeURIComponent(row.id)}}/print`,{{title:value}});"
        for index in range(40)
    )
    output, result = _run(_record("js", url="http://localhost:8080/assets/app.js",
                                  media="application/javascript", body=script))
    assert not output.is_error
    assert len(output.content) <= 16_000
    assert result["templated_endpoint_lead_count"] == 40
    assert len(result["templated_endpoint_leads"]) <= 16
    assert result["templated_endpoint_leads_capped"]
    assert result["templated_endpoint_leads_omitted_count"] == (
        40 - len(result["templated_endpoint_leads"])
    )


def test_method_shaped_calls_need_a_verified_http_wrapper() -> None:
    script = """
    Array('GET','/array',{query:{arrayField:1}});
    const noop=(method,path,config)=>0;
    noop('POST','/noop',{query:{noopField:1}});
    const route=(path,value)=>{
      return noop('GET',path,{query:{routeField:value}});
    };
    route('/route',value);
    const fake="prefix;noop('GET','/quoted',{query:{quotedField:1}})";
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidates"] == []
    assert result["endpoint_leads"] == []
    assert result["analysis_status"] == "completed"


def test_quote_with_semicolon_does_not_create_a_verified_wrapper_call() -> None:
    script = """
    const send=(method,path,config)=>fetch(
      path+'?'+new URLSearchParams(config.query),{method}
    );
    const fake="prefix;send('GET','/quoted',{query:{quotedField:1}})";
    send('GET','/real',{query:{realField:1}});
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert {(row["url"], row["parameter"]) for row in result["candidates"]} == {
        ("http://localhost:8080/real", "realField")
    }
    assert [(row["method"], row["url"]) for row in result["endpoint_leads"]] == [
        ("GET", "http://localhost:8080/real")
    ]


def test_ignored_query_object_is_not_an_endpoint_input() -> None:
    script = """
    const send=(method,path,config)=>fetch(path,{method});
    send('GET','/real',{query:{ignored:1}});
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidates"] == []
    assert [(row["method"], row["url"]) for row in result["endpoint_leads"]] == [
        ("GET", "http://localhost:8080/real")
    ]


def test_method_and_query_flow_through_generic_transport_chain() -> None:
    script = """
    const transport=(...args)=>fetch(...args);
    function normalize(path){
      const fixed=path.startsWith('/')?path:`/${path}`;
      return fixed==='/v2'||fixed.startsWith('/v2/')?fixed:`/v2${fixed}`;
    }
    function buildUrl(path,query){
      const params=new URLSearchParams;
      Object.entries(query||{}).forEach(([key,value])=>params.set(key,value));
      const suffix=params.toString();
      return `${normalize(path)}${suffix?'?'+suffix:''}`;
    }
    function request(method,path,{query:q}={}){
      const options={method};
      return transport(buildUrl(path,q),options);
    }
    function retry(method,path,config={}){return request(method,path,config)}
    retry('GET','/catalog',{query:{keyword:term}});
    retry('GET','/v2/already',{query:{page:1}});
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert {(row["url"], row["parameter"]) for row in result["candidates"]} == {
        ("http://localhost:8080/v2/catalog", "keyword"),
        ("http://localhost:8080/v2/already", "page"),
    }
    assert [(row["method"], row["url"]) for row in result["endpoint_leads"]] == [
        ("GET", "http://localhost:8080/v2/catalog"),
        ("GET", "http://localhost:8080/v2/already"),
    ]
    assert result["analysis_status"] == "completed"
    assert all(
        row["path_prefix_evidence"]
        == {
            "prefix": "/v2",
            "normalizer_function": "normalize",
            "url_builder_function": "buildUrl",
            "http_wrapper_function": "retry",
        }
        for row in result["candidates"]
    )


def test_unresolved_wrapper_path_transform_keeps_literal_lead_at_review() -> None:
    script = """
    function makeUrl(path){return dynamicBase+path}
    function request(method,path){return fetch(makeUrl(path),{method})}
    request('GET','/catalog?keyword=one');
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert [(row["url"], row["parameter"]) for row in result["candidates"]] == [
        ("http://localhost:8080/catalog", "keyword")
    ]
    assert result["candidates"][0]["path_resolution"] == "unresolved_static_path_transform"
    assert result["endpoint_leads"][0]["path_resolution"] == "unresolved_static_path_transform"
    assert result["analysis_status"] == "partial"
    assert result["xss_verdict"] == "REVIEW"
    assert result["issues"] == ["js: HTTP wrapper path transform unresolved"]


def test_shadowed_fetch_does_not_verify_a_method_shaped_call() -> None:
    script = """
    function request(method,path,fetch){return fetch(path,{method})}
    request('GET','/ghost',noop);
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidates"] == []
    assert result["endpoint_leads"] == []


def test_quoted_wrapper_definition_cannot_verify_a_fake_http_call() -> None:
    script = """
    const fake="prefix;function send(method,path,config){return fetch(path,{method})};
    send('GET','/ghost',{query:{ghostField:1}})";
    """
    _, result = _run(
        _record(
            "js", url="http://localhost:8080/static/spa.js", media="text/javascript", body=script
        )
    )
    assert result["candidates"] == []
    assert result["endpoint_leads"] == []


def test_external_script_location_source_is_bound_to_observed_page() -> None:
    page = _record(
        "page",
        url="http://localhost:8080/app/home",
        body='<script src="/static/app.js?v=1"></script>',
    )
    script = _record(
        "js",
        url="http://localhost:8080/static/app.js?v=1",
        media="text/javascript",
        body="const params = new URLSearchParams(location.search); params.get('q');",
    )
    output, result = _run(script, page)
    assert not output.is_error
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["url"] == "http://localhost:8080/app/home"
    assert candidate["parameter"] == "q"
    assert candidate["evidence_call_ids"] == ["js", "page"]


def test_relative_fetch_requires_page_context() -> None:
    script = _record(
        "js",
        url="http://localhost:8080/static/app.js",
        media="text/javascript",
        body="fetch('api?relative=1');",
    )
    _, unbound = _run(script)
    assert unbound["candidate_count"] == 0
    page = _record(
        "page",
        url="http://localhost:8080/app/home",
        body='<script src="/static/app.js"></script>',
    )
    _, bound = _run(script, page)
    assert bound["candidate_count"] == 1
    assert bound["candidates"][0]["url"] == "http://localhost:8080/app/api"


def test_incomplete_body_returns_partial_with_no_candidate() -> None:
    output, result = _run(
        _record("page", body="<script>fetch('/api?q=1')</script>", truncated=True)
    )
    assert not output.is_error
    assert result["analysis_status"] == "partial"
    assert result["candidate_count"] == 0
    assert result["issues"] == ["page: response body unavailable or incomplete"]


def test_candidate_near_end_of_large_captured_bundle_is_not_lost() -> None:
    bundle = "/* padding */\n" + (" " * 260_000) + "fetch('/api/search?late=1');"
    _, result = _run(
        _record(
            "bundle",
            url="http://localhost:8080/static/app.js",
            media="application/javascript",
            body=bundle,
        )
    )
    assert result["analysis_status"] == "completed"
    assert result["candidate_count"] == 1
    assert result["candidates"][0]["parameter"] == "late"


@pytest.mark.parametrize(
    ("run_id", "evidence_ids"),
    [("other", frozenset({"page"})), ("run", frozenset())],
)
def test_only_same_run_successful_http_evidence(run_id, evidence_ids) -> None:
    output, _ = _run(_record("page"), run_id=run_id, evidence_ids=evidence_ids)
    assert output.is_error


@pytest.mark.parametrize(("query", "method"), [("?build=two", "GET"), ("?build=one", "POST")])
def test_script_requires_exact_capture_to_claim_page(query, method):
    page = _record("p", body='<script src="/app.js?build=one"></script>')
    js = _record(
        "js",
        url="http://localhost:8080/app.js" + query,
        media="text/javascript",
        body="new URLSearchParams(location.search).get('view')",
    )
    js["request"]["method"] = method
    output, data = _run(page, js)
    assert data["candidate_count"] == 0
    assert data["script_references"][0]["evidence_call_ids"] == ["p"]
    assert "build=" not in output.content


def test_private_names_and_echoed_secrets_are_omitted_from_all_url_outputs():
    output, data = _run(
        _record(
            "page",
            body="""
        <script src="/%53ECRET/script.js"></script>
        <script>fetch('/check?jwt=1&privateKey=2&view=3'); fetch('/SECRET/list?item=1')</script>
    """,
        )
    )
    assert [item["parameter"] for item in data["candidates"]] == ["view"]
    assert data["script_references"] == []
    for text in ("jwt", "privateKey", "SECRET", "%53ECRET"):
        assert text not in output.content


def test_changed_document_base_suppresses_unverified_script_sources():
    _, data = _run(
        _record(
            "page",
            body="""
        <script src="app.js"></script><base href="https://outside.invalid/">
        <script>fetch('/check?view=1')</script>
    """,
        )
    )
    assert data["analysis_status"] == "partial"
    assert data["script_references"] == data["candidates"] == []


def test_empty_src_duplicate_attributes_and_unsafe_origins():
    _, data = _run(
        _record(
            "page",
            body="""
        <script src="">fetch('/wrong?q=1')</script>
        <script src="//outside.invalid/s.js" src="/wrong.js"></script>
        <script src="http://:private@localhost:8080/wrong.js"></script>
        <script src="http://localhost:0/wrong.js"></script>
    """,
        )
    )
    assert data["script_references"] == data["candidates"] == []


def test_reference_limit_is_reported_even_for_a_single_document():
    _, data = _run(
        _record("page", body="".join(f'<script src="/s{i}.js"></script>' for i in range(33)))
    )
    assert len(data["script_references"]) == 32 and data["script_references_capped"]
    assert data["analysis_status"] == "partial"


def test_candidate_count_is_before_slicing_and_query_values_are_private():
    query = "&".join(f"field{i}=private-value" for i in range(51))
    output, data = _run(_record("page", body=f"<script>fetch('/list?{query}')</script>"))
    assert data["candidate_count"] == 51 and data["candidate_list_capped"]
    assert len(data["candidates"]) == 50
    assert "private-value" not in output.content
    assert data["xss_verdict"] == "REVIEW" and not output.findings
