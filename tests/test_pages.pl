:- module(test_pages, []).
:- use_module(library(plunit)).
:- use_module(library(sgml)).
:- use_module(library(xpath)).
:- use_module(library(http/json)).
:- use_module(library(lists)).
:- use_module(library(aggregate)).
:- use_module(http_helper).
:- use_module('../src/facts').
:- use_module('../src/rules').
:- use_module('../src/permalink').
:- use_module('../src/attack_paths').

body(reply(_, Text), Body) :- once(( sub_string(Text, _, _, After, "\r\n\r\n"), sub_string(Text, _, After, 0, Body) )).
json(Reply, Dict) :- body(Reply, Body), open_string(Body, In), json_read_dict(In, Dict), close(In).
ok(Path, Reply) :- get(Path, [], Reply), Reply = reply(Status, _), assertion(Path-Status == Path-200).

dom(Reply, DOM) :-
    body(Reply, Body), open_string(Body, In),
    load_html(stream(In), DOM, [syntax_errors(quiet)]), close(In).

public_path('/').
public_path('/audit').
public_path('/audit?profile=weak_vps').
public_path('/analyze').
public_path('/rules').
public_path('/console').
public_path('/compare').
public_path('/how-it-works').
public_path('/api').
public_path('/login').
public_path('/r/1').
public_path(Path) :- sample_profile(_, _, Facts), facts_code(Facts, Code), atom_concat('/r/', Code, Path).
public_path(Path) :- rule(Id, _, _, _), atom_concat('/rules/', Id, Path).

:- begin_tests(pages, [setup(start), cleanup(stop)]).

test(pages_render, [forall(public_path(Path))]) :-
    ok(Path, Reply),
    dom(Reply, DOM),
    aggregate_all(count, xpath(DOM, //h1, _), Headings),
    assertion(Path-Headings == Path-1),
    assertion(xpath(DOM, //meta(@name=viewport), _)),
    assertion(xpath(DOM, //meta(@name=description), _)),
    findall(Id, ( xpath(DOM, //(*), element(_, As, _)), memberchk(id=Id, As) ), Ids),
    sort(Ids, Unique),
    assertion(same_length(Ids, Unique)),
    assertion(\+ reply_contains(Reply, " style=")).
test(internal_links_work) :-
    findall(Href,
            ( member(Path, ['/', '/audit', '/rules', '/console', '/api', '/compare', '/analyze', '/r/1VqqpVZZVaqmmlVam']),
              get(Path, [], Reply), dom(Reply, DOM), xpath(DOM, //a(@href), Href), sub_atom(Href, 0, _, _, '/') ),
            Links0),
    sort(Links0, Links),
    assertion(( length(Links, N), N > 60 )),
    forall(member(Link, Links), ( get(Link, [], reply(Status, _)), assertion(Link-Status == Link-200) )).
test(canonical_and_noindex) :-
    ok('/rules', Rules), assertion(reply_contains(Rules, "rel=\"canonical\"")),
    ok('/r/1Q', Report), assertion(reply_contains(Report, "noindex")).
test(form_leads_to_report) :-
    post_form('/results', [public_app=true, https_enabled=false, nope=true, has_backups=maybe], [], Reply),
    Reply = reply(303, _),
    facts_code([https_enabled(false), public_app(true)], Code),
    format(string(Location), "/r/~w", [Code]),
    assertion(reply_contains(Reply, Location)).
test(report_shows_proof_and_plan) :-
    facts_code([debug_mode_enabled(true), public_app(true)], Code), atom_concat('/r/', Code, Path),
    ok(Path, Reply),
    assertion(reply_contains(Reply, "Debug mode is on in public")),
    assertion(reply_contains(Reply, "debug_public_app, because")),
    assertion(reply_contains(Reply, "Fix in this order")).
test(report_formats) :-
    ok('/r/1VqqpVZZVaqmmlVam.json', Json), json(Json, Dict), assertion(Dict.score =:= 0),
    ok('/r/1VqqpVZZVaqmmlVam.md', Markdown), assertion(reply_contains(Markdown, "## Recommendations")),
    ok('/badge/1VqqpVZZVaqmmlVam.svg', Badge), assertion(reply_contains(Badge, "0/100")).
test(bad_addresses, [forall(member(Path, ['/r/', '/r/zzz', '/r/1BA', '/badge/x.svg', '/rules/nope', '/public/../.env', '/public/js/none.js', '/x', '/.env']))]) :-
    get(Path, [], reply(Status, _)), assertion(Path-Status == Path-404).
test(assets) :-
    ok('/', Reply), dom(Reply, DOM),
    forall(( xpath(DOM, //link(@href), H), sub_atom(H, 0, _, _, '/') ; xpath(DOM, //script(@src), H) ),
           ( get(H, [], reply(S, _)), assertion(H-S == H-200) )),
    get('/public/css/app.css?v=1', [], Css), assertion(reply_contains(Css, "immutable")).
test(input_is_escaped) :-
    ok('/console?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', A), assertion(\+ reply_contains(A, "<script>alert")),
    ok('/compare?before=%22%3E%3Cimg%20src%3Dx%3E&after=', B), assertion(\+ reply_contains(B, "<img src=x>")),
    post_form('/analyze', [kind=nginx, text='server { listen 80; # </textarea><script>alert(1)</script>\n autoindex on; }'], [], C),
    C = reply(200, _),
    assertion(\+ reply_contains(C, "<script>alert")),
    assertion(reply_contains(C, "Folder contents")).
test(compare) :-
    facts_code([public_app(true), https_enabled(false)], A), facts_code([public_app(true), https_enabled(true), nginx_has_hsts(false)], B),
    format(atom(Path), '/compare?before=https://prolog.micutu.com/r/~w&after=~w', [A, B]),
    ok(Path, Reply),
    assertion(reply_contains(Reply, "Up 7 points")),
    assertion(reply_contains(Reply, "Browsers may still try plain HTTP")).
test(crawler_files) :-
    ok('/robots.txt', Robots), assertion(reply_contains(Robots, "Sitemap: https://")),
    ok('/sitemap.xml', Map), body(Map, Xml), open_string(Xml, In), load_xml(stream(In), DOM, []), close(In),
    aggregate_all(count, xpath(DOM, //loc, _), Count),
    assertion(Count =:= 106),
    ok('/manifest.webmanifest', _), ok('/healthz', _).
test(security_txt, [setup(setenv('SECURITY_CONTACT', 'mailto:security@example.com')), cleanup(unsetenv('SECURITY_CONTACT'))]) :-
    ok('/.well-known/security.txt', Reply), body(Reply, Text),
    assertion(reply_contains(Reply, "text/plain")),
    split_string(Text, "\n", "\r", Lines),
    assertion(memberchk("Contact: mailto:security@example.com", Lines)),
    member(Line, Lines), string_concat("Expires: ", Expires, Line), !,
    parse_time(Expires, iso_8601, Stamp), get_time(Now), Days is (Stamp - Now) / 86400,
    assertion((Days > 170, Days < 365)).
test(security_txt_needs_a_contact) :-
    get('/.well-known/security.txt', [], reply(Status, _)), assertion(Status == 404).

:- end_tests(pages).

:- begin_tests(api, [setup(start), cleanup(stop)]).

test(audit) :-
    post_json('/api/v1/audit', _{facts:_{public_app:true, debug_mode_enabled:true, has_backups:null}}, [], Reply),
    Reply = reply(200, _), json(Reply, R),
    assertion(R.score =:= 75),
    R.risks = [Risk],
    assertion(Risk.id == "debug_public_app"),
    assertion(sub_string(R.url, _, _, _, "/r/1")).
test(old_address_and_list_form) :-
    post_json('/api/audit', _{facts:[_{name:"public_app", value:true}]}, [], Reply),
    Reply = reply(200, _), json(Reply, R), assertion(R.score =:= 100).
test(refusals, [forall(member(Path-Dict-Status,
        [ '/api/v1/audit'-_{}-400, '/api/v1/audit'-_{facts:_{x:true}}-400, '/api/v1/audit'-_{facts:"x"}-400,
          '/api/v1/analyze'-_{text:3}-400, '/api/v1/analyze'-_{text:"x", kind:"y"}-400, '/api/v1/analyze'-_{text:"  "}-422,
          '/api/v1/query'-_{query:"halt"}-422, '/api/v1/query'-_{query:"true", code:"zz"}-400 ]))]) :-
    post_json(Path, Dict, [], Reply), Reply = reply(Got, _),
    assertion(Path-Got == Path-Status), json(Reply, R), assertion(string(R.error)).
test(malformed_json) :-
    raw("POST /api/v1/audit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n{a]", Reply),
    Reply = reply(S, _), assertion(S == 400).
test(wrong_type) :- post_form('/api/v1/audit', [a=b], [], reply(S, _)), assertion(S == 415).
test(needs_post) :- get('/api/v1/audit', [], reply(S, _)), assertion(S == 405).
test(analyze) :-
    post_json('/api/v1/analyze', _{kind:"sshd", text:"PermitRootLogin yes"}, [], Reply), json(Reply, R),
    assertion(R.facts.ssh_root_login_enabled == true).
test(query) :-
    post_json('/api/v1/query', _{query:"penalty(critical, N)"}, [], Reply), json(Reply, R),
    R.answers = [Answer],
    get_dict('N', Answer, N),
    assertion(N == "25").
test(rules) :- ok('/api/v1/rules', Reply), json(Reply, R), assertion(length(R.rules, 45)).
test(openapi) :- ok('/api/openapi.json', Reply), json(Reply, R), assertion(R.openapi == "3.1.0").
test(rate_limit) :-
    forall(between(1, 30, _), post_json('/api/v1/query', _{query:"true"}, [], _)),
    post_json('/api/v1/query', _{query:"true"}, [], reply(S, _)), assertion(S == 429).

:- end_tests(api).
