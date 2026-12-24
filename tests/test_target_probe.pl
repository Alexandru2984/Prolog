:- module(test_target_probe, []).
:- use_module(library(plunit)).
:- use_module(library(http/thread_httpd)).
:- use_module('../src/net_guard').
:- use_module('../src/target_probe').

:- begin_tests(target_probe).

test(normalize_domain) :-
    normalize_host('https://Example.COM/path?q=1', Host),
    assertion(Host == "example.com").
test(normalize_path_without_scheme) :-
    normalize_host('example.com/admin', Host),
    assertion(Host == "example.com").
test(normalize_port_and_root_dot) :-
    normalize_host("http://example.com.:8080/x", Host),
    assertion(Host == "example.com").
test(reject_input, [forall(member(Input,
        [ '', 'localhost', 'http://[::1]/', '2130706433', '0x7f.1', '127.1', '0177.0.0.1',
          '256.1.1.1', 'user:pw@example.com', 'http://example.com@127.0.0.1/', 'printer.local',
          'metadata.google.internal', 'exa mple.com', 'a..b', '-a.com', 'ftp://example.com',
          'example.com:99999', 'ex\u0430mple.com', 'example.com\r\nX: y' ])), fail]) :-
    normalize_host(Input, _).

test(reject_loopback, [fail]) :-
    normalize_host('127.0.0.1', Host), resolve_public(Host, _).
test(reject_metadata_ip, [fail]) :-
    normalize_host('169.254.169.254', Host), resolve_public(Host, _).
test(accept_public_ip) :-
    resolve_public("1.1.1.1", Address),
    assertion(Address == ip(1,1,1,1)).
test(private_addresses, [forall(member(Address,
        [ ip(0,0,0,0), ip(10,1,2,3), ip(100,64,0,1), ip(127,0,0,1), ip(169,254,169,254),
          ip(172,16,0,1), ip(172,31,255,1), ip(192,168,1,1), ip(198,18,0,1), ip(224,0,0,1),
          ip(255,255,255,255), ip(0,0,0,0,0,0,0,1), ip(0,0,0,0,0,0xffff,0x7f00,1),
          ip(0xfc00,0,0,0,0,0,0,1), ip(0xfe80,0,0,0,0,0,0,1), ip(0x64,0xff9b,0,0,0,0,0x7f00,1),
          ip(0x2002,0x7f00,1,0,0,0,0,1) ])), fail]) :-
    public_address(Address).
test(public_addresses, [forall(member(Address,
        [ ip(1,1,1,1), ip(172,32,0,1), ip(192,0,43,8), ip(0x2606,0x4700,0,0,0,0,0,0x1111) ]))]) :-
    public_address(Address).

head(Text, Response) :-
    setup_call_cleanup(open_string(Text, In), read_response_head(In, Response), close(In)).

test(parse_head) :-
    head("HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nbody", R),
    assertion(R.status == 200),
    assertion(R.headers == ["server"-"nginx", "set-cookie"-"a=1", "set-cookie"-"b=2"]).
test(reject_garbage_head, [fail]) :-
    head("SSH-2.0-OpenSSH_9.6\r\n", _).
test(bounded_head, [fail]) :-
    length(Codes, 60000), maplist(=(0'a), Codes), string_codes(Text, Codes),
    head(Text, _).

test(facts_from_hardened_site) :-
    head("HTTP/2 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nSet-Cookie: sessionid=1; Secure; HttpOnly\r\nSet-Cookie: theme=dark\r\nRateLimit-Limit: 10\r\nCF-Ray: 1\r\n\r\n", Https),
    head("HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\n\r\n", Http),
    facts_from_responses(Https, Http, Facts),
    forall(member(F, [https_enabled(true), nginx_has_hsts(true), nginx_has_csp(true),
                      nginx_has_security_headers(true), session_cookies_hardened(true),
                      http_redirects_to_https(true), cloudflare_proxy_enabled(true),
                      app_has_rate_limiting(true)]),
           assertion(memberchk(F, Facts))),
    assertion(\+ memberchk(origin_ip_exposed(_), Facts)),
    assertion(\+ memberchk(has_backups(_), Facts)).
test(disabled_hsts_is_not_hsts) :-
    head("HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=0\r\n\r\n", Https),
    facts_from_responses(Https, _{ok:false, reason:"x"}, Facts),
    assertion(memberchk(nginx_has_hsts(false), Facts)),
    assertion(\+ memberchk(app_has_rate_limiting(_), Facts)),
    assertion(\+ memberchk(session_cookies_hardened(_), Facts)).
test(no_response_means_no_facts) :-
    facts_from_responses(_{ok:false, reason:"x"}, _{ok:false, reason:"x"}, Facts),
    assertion(Facts == []).

reply(_Request) :-
    format('X-Content-Type-Options: nosniff~nContent-type: text/plain~n~nok').

test(pinned_fetch, [setup(http_server(reply, [port(localhost:Port), workers(1), silent(true)])),
                    cleanup(http_stop_server(Port, []))]) :-
    fetch_head(http, "example.com", ip(127,0,0,1):Port, "/", [], Response),
    assertion(Response.status == 200),
    assertion(memberchk("x-content-type-options"-"nosniff", Response.headers)).

test(merge_detected_overrides_manual) :-
    merge_detected_facts(
        [cloudflare_proxy_enabled(false), origin_ip_exposed(true), has_backups(false)],
        [cloudflare_proxy_enabled(true), origin_ip_exposed(false)],
        Merged),
    assertion(memberchk(cloudflare_proxy_enabled(true), Merged)),
    assertion(memberchk(origin_ip_exposed(false), Merged)),
    assertion(memberchk(has_backups(false), Merged)),
    assertion(length(Merged, 3)).

:- end_tests(target_probe).
