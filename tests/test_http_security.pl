:- module(test_http_security, []).
:- use_module(library(plunit)).
:- use_module(library(crypto)).
:- use_module(http_helper).
:- use_module('../src/auth').
:- use_module('../src/rate_limit').
:- use_module('../src/facts').
:- use_module('../src/persistence').

:- begin_tests(http_security, [setup(start), cleanup(stop)]).

cookie(reply(_, Text), Header) :-
    once(( sub_string(Text, B, _, _, "prolog_security_session="),
           sub_string(Text, B, _, 0, Rest) )),
    split_string(Rest, ";\r\n", "", [Pair|_]),
    string_concat("Cookie: ", Pair, Header).

login(Header) :-
    clear_hits(login_failure, 'ip(127,0,0,1)'),
    post_form('/login', [username=admin, password='correct horse'], [], Reply),
    Reply = reply(303, _),
    cookie(Reply, Header).

test(idle_connections_do_not_block, [cleanup(maplist(close, Streams))]) :-
    length(Streams, 4),                        % as many as the test server has workers
    maplist(idle_connection, Streams),
    get_time(T0), get('/healthz', [], reply(Status, _)), get_time(T1),
    assertion(Status == 200), assertion(T1 - T0 < 2).
test(post_without_length_is_refused_at_once) :-
    get_time(T0),
    raw("POST /login HTTP/1.1\r\nHost: localhost\r\n\r\n", reply(Status, _)),
    get_time(T1),
    assertion(Status == 411),
    assertion(T1 - T0 < 2).
test(oversized_post) :-
    raw("POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\n", reply(Status, _)),
    assertion(Status == 413).
test(other_methods) :-
    raw("DELETE / HTTP/1.1\r\nHost: localhost\r\n\r\n", reply(Status, _)),
    assertion(Status == 405).
test(not_found_is_html) :-
    get('/nope', [], Reply),
    Reply = reply(404, _),
    assertion(reply_contains(Reply, "<h1>")).
test(errors_reveal_nothing) :-
    login(Cookie),
    post_json('/api/audit', _{}, [Cookie], Reply),
    Reply = reply(400, _),
    assertion(\+ reply_contains(Reply, "http_routes")),
    assertion(\+ reply_contains(Reply, "prolog_security_session")).
test(cross_site_form_is_refused) :-
    post_form('/login', [username=admin], ["Origin: https://evil.example"], reply(S1, _)),
    assertion(S1 == 403),
    post_form('/login', [username=admin], ["Sec-Fetch-Site: cross-site"], reply(S2, _)),
    assertion(S2 == 403).

test(login_and_logout) :-
    login(Cookie),
    get('/sessions', [Cookie], reply(S1, _)),
    assertion(S1 == 200),
    post_form('/logout', [], [Cookie], reply(S2, _)),
    assertion(S2 == 303),
    get('/exports/x.json', [Cookie], reply(S3, _)),
    assertion(S3 == 303),
    get('/sessions', [Cookie], reply(S4, _)),
    assertion(S4 == 303).
test(login_lockout_covers_the_right_password) :-
    clear_hits(login_failure, 'ip(127,0,0,1)'),
    forall(between(1, 5, _),
           ( post_form('/login', [username=admin, password=wrong], [], reply(S, _)), assertion(S == 200) )),
    post_form('/login', [username=admin, password='correct horse'], [], reply(Locked, _)),
    assertion(Locked == 429),
    clear_hits(login_failure, 'ip(127,0,0,1)').
test(saved_reports_page_lists_reports) :-
    login(Cookie),
    post_form('/sessions/save', [code='1VqqpV', label='Weekly <b>check</b>'], [Cookie], reply(S1, _)),
    assertion(S1 == 303),
    get('/sessions', [Cookie], Reply),
    Reply = reply(200, _),
    assertion(reply_contains(Reply, "Weekly &lt;b&gt;check&lt;/b&gt;")),
    list_audit_sessions([Session]),
    get_dict(file, Session, File),
    atom_concat('/exports/', File, Export),
    get(Export, [Cookie], Download),
    Download = reply(200, _),
    assertion(reply_contains(Download, "\"score\"")),
    get(Export, [], reply(S2, _)),
    assertion(S2 == 303),
    post_form('/sessions/delete', [file=File], [], reply(S3, _)),
    assertion(S3 == 303),
    assertion(list_audit_sessions([_])),
    post_form('/sessions/delete', [file=File], [Cookie], reply(S4, _)),
    assertion(S4 == 303),
    assertion(list_audit_sessions([])).
test(delete_stays_in_its_folder, [forall(member(File, ['../../server.pl', '/etc/passwd', '..', '.x.json', 'a/b.json', '']))]) :-
    login(Cookie),
    post_form('/sessions/delete', [file=File], [Cookie], reply(Status, _)),
    assertion(Status == 404).
test(exports_stay_in_their_folder, [forall(member(Path, ['/exports/..%2f..%2fserver.pl', '/exports/../../.env', '/exports/', '/exports/%2e%2e/x.json']))]) :-
    login(Cookie),
    get(Path, [Cookie], reply(Status, _)),
    assertion(Status == 404).
test(probe_is_private_by_default) :-
    post_form('/probe', [target='example.com'], [], reply(Status, _)),
    assertion(Status == 303).

:- end_tests(http_security).

:- begin_tests(security_units).

test(password_plain) :- password_matches("s3cret", plain(s3cret)).
test(password_plain_wrong, [fail]) :- password_matches("s3creT", plain(s3cret)).
test(password_hash, [nondet]) :-
    once(crypto_password_hash("s3cret", Hash, [cost(10)])),
    password_matches("s3cret", hash(Hash)),
    \+ password_matches("other", hash(Hash)).
test(client_key_trusts_proxy_only) :-
    client_key([peer(ip(127,0,0,1)), x_real_ip('203.0.113.9')], A),
    assertion(A == '203.0.113.9'),
    client_key([peer(ip(203,0,113,1)), x_real_ip('1.2.3.4')], B),
    assertion(B \== '1.2.3.4').
test(client_key_groups_ipv6) :-
    client_key([peer(ip(127,0,0,1)), x_real_ip('2001:db8:1:2::1')], A),
    client_key([peer(ip(127,0,0,1)), x_real_ip('2001:db8:1:2:ffff::9')], B),
    assertion(A == B).
test(rate_window) :-
    assertion(allow(t, k, 2, 60)), assertion(allow(t, k, 2, 60)), assertion(\+ allow(t, k, 2, 60)),
    clear_hits(t, k),
    assertion(allow(t, k, 2, 60)).
test(facts_object) :-
    facts_from_json(_{public_app:true, has_backups:null}, Facts, Problem),
    assertion(var(Problem)),
    assertion(Facts == [public_app(true)]).
test(facts_rejected, [forall(member(Input,
        [ _{nope:true}, _{public_app:"yes"}, [_{name:"halt", value:true}],
          [_{name:"public_app", value:true}, _{name:"public_app", value:false}] ]))]) :-
    facts_from_json(Input, _, Problem),
    assertion(string(Problem)).
test(facts_wrong_shape, [forall(member(Input, ["x", 3, [1], [_{name:"public_app"}]])), fail]) :-
    facts_from_json(Input, _, _).
test(labels, [forall(member(Label-Safe,
        [ "../../etc/passwd"-'etc-passwd', "Ünï çode"-'n-ode', ""-audit, "...."-audit, "OK 1"-'ok-1' ]))]) :-
    persistence:safe_label(Label, Result),
    assertion(Result == Safe).
test(long_label) :-
    length(Codes, 500), maplist(=(0'a), Codes), string_codes(Label, Codes),
    persistence:safe_label(Label, Safe),
    assertion(atom_length(Safe, 60)).

:- end_tests(security_units).
