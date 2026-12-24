:- module(target_probe, [
    probe_target/3,
    merge_detected_facts/3,
    fetch_head/6,
    read_response_head/2,
    facts_from_responses/3
]).

/** <module> Passive HTTP(S) checks against one public host

One GET per scheme, headers only.  The connection is pinned to the address
approved by net_guard; every redirect hop is validated again from scratch.
*/

:- use_module(library(socket)).
:- use_module(library(ssl)).
:- use_module(library(time)).
:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(readutil)).
:- use_module(library(uri)).
:- use_module(net_guard).
:- use_module(i18n).

fetch_timeout(6).
max_redirects(2).
max_header_lines(100).
max_header_bytes(32768).

%!  probe_target(+Input, -Facts, -Observations) is det.

probe_target(Input, Facts, Observations) :-
    (   normalize_host(Input, Host)
    ->  (   resolve_public(Host, _)
        ->  probe_host(Host, Facts, Observations)
        ;   Facts = [],
            Observations = [_{kind:error, label:t("Target not reachable"),
                              value:t("The name does not resolve to a public address.")}]
        )
    ;   Facts = [],
        Observations = [_{kind:error, label:t("Invalid target"),
                          value:t("Enter a public domain name or IPv4 address, such as example.com.")}]
    ).

probe_host(Host, Facts, Observations) :-
    concurrent_maplist(fetch, [https, http], [Host, Host], [Https, Http]),
    facts_from_responses(Https, Http, Facts),
    observations(Host, Https, Http, Observations).

%!  fetch(+Scheme, +Host, -Response:dict) is det.
%
%   https follows redirects between https hosts; http reports its first hop
%   because the redirect to https is itself what we want to observe.

fetch(Scheme, Host, Response) :-
    max_redirects(Max),
    fetch(Scheme, Host, "/", Max, Response).

fetch(Scheme, Host, Path, Hops, Response) :-
    (   resolve_public(Host, Address)
    ->  scheme_port(Scheme, Port),
        fetch_head(Scheme, Host, Address:Port, Path, [], First)
    ;   First = _{ok:false, reason:"blocked address"}
    ),
    (   Hops > 0,
        Scheme == https,
        redirect_target(First, Host, NextHost, NextPath)
    ->  Hops1 is Hops - 1,
        fetch(https, NextHost, NextPath, Hops1, Response)
    ;   Response = First
    ).

scheme_port(https, 443).
scheme_port(http, 80).

redirect_target(Response, Host, NextHost, NextPath) :-
    Response.ok == true,
    memberchk(Response.status, [301, 302, 303, 307, 308]),
    header(Response, "location", Location),
    (   string_concat("/", _, Location),
        \+ string_concat("//", _, Location)
    ->  NextHost = Host,
        NextPath0 = Location
    ;   sub_string(Location, 0, 8, _, Prefix),
        string_lower(Prefix, "https://"),
        normalize_host(Location, NextHost),
        \+ explicit_other_port(Location),
        uri_components(Location, uri_components(_, _, P, Q, _)),
        path_query(P, Q, NextPath0)
    ),
    safe_path(NextPath0, NextPath).

explicit_other_port(Location) :-
    uri_components(Location, Components),
    uri_data(authority, Components, Authority),
    uri_authority_components(Authority, Parts),
    uri_authority_data(port, Parts, Port),
    nonvar(Port),
    Port \== 443.

path_query(P, Q, Path) :-
    ( nonvar(P), P \== '' -> Base = P ; Base = '/' ),
    ( nonvar(Q) -> format(string(Path), "~w?~w", [Base, Q]) ; atom_string(Base, Path) ).

%   Control characters or spaces would allow header injection.
safe_path(Path0, Path) :-
    split_string(Path0, "#", "", [Path|_]),
    string_length(Path, Length),
    Length =< 1024,
    string_codes(Path, Codes),
    forall(member(C, Codes), between(33, 126, C)).

%!  fetch_head(+Scheme, +Host, +Address, +Path, +Options, -Response) is det.
%
%   Request Path from the exact Address and read the response head.  Host is
%   used only for SNI, certificate checks and the Host header.

fetch_head(Scheme, Host, Address, Path, _Options, Response) :-
    fetch_timeout(Timeout),
    catch(call_with_time_limit(Timeout, exchange(Scheme, Host, Address, Path, Response)),
          Error,
          (   failure_reason(Error, Reason),
              Response = _{ok:false, reason:Reason}
          )),
    !.
fetch_head(_, _, _, _, _, _{ok:false, reason:"no valid HTTP response"}).

exchange(Scheme, Host, Address, Path, Response) :-
    setup_call_cleanup(
        open_connection(Scheme, Host, Address, In, Out, Tls),
        (   send_request(Out, Host, Path),
            read_response_head(In, Head)
        ),
        ( close(Out, [force(true)]), close(In, [force(true)]) )),
    Response = Head.put(tls, Tls).

open_connection(http, _, Address, In, Out, none) :-
    connect(Address, In, Out).
open_connection(https, Host, Address, In, Out, Tls) :-
    connect(Address, In0, Out0),
    catch(negotiate(Host, In0, Out0, In, Out, Tls), Error,
          ( close(Out0, [force(true)]), close(In0, [force(true)]), throw(Error) )).

connect(Address, In, Out) :-
    tcp_connect(Address, Pair, [bypass_proxy(true)]),
    stream_pair(Pair, In, Out).

:- thread_local certificate_problem/1.

negotiate(Host, In0, Out0, In, Out, Tls) :-
    retractall(certificate_problem(_)),
    atom_string(HostAtom, Host),
    ssl_context(client, Context,
                [ host(HostAtom),
                  sni(HostAtom),
                  cacerts([system(root_certificates)]),
                  cert_verify_hook(note_certificate_problem),
                  close_parent(true)
                ]),
    ssl_negotiate(Context, In0, Out0, In, Out),
    tls_details(In, Tls).

%   Keep going on a bad certificate so it can be reported: the request carries
%   no credentials and nothing in the response is trusted.
note_certificate_problem(_SSL, _Problem, _All, _First, Error) :-
    (   Error == verified
    ->  true
    ;   assertz(certificate_problem(Error))
    ).

tls_details(In, _{version:Version, problem:Problem, days_left:Days}) :-
    (   catch(ssl_session(In, Session), _, fail),
        ( memberchk(version(V), Session) ; memberchk(session_version(V), Session) )
    ->  term_string(V, Version)
    ;   Version = "unknown"
    ),
    (   certificate_problem(P) -> term_string(P, Problem) ; Problem = "none" ),
    (   catch(ssl_peer_certificate(In, Certificate), _, fail),
        certificate_field(Certificate, not_after(NotAfter))
    ->  get_time(Now),
        Days is floor((NotAfter - Now) / 86400)
    ;   Days = unknown
    ).

send_request(Out, Host, Path) :-
    format(Out, 'GET ~s HTTP/1.1\r\nHost: ~s\r\nUser-Agent: PrologSecurityExpert/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n',
           [Path, Host]),
    flush_output(Out).

%!  read_response_head(+In, -Response:dict) is semidet.
%
%   Parse a status line and headers.  Headers is a list of Name-Value strings
%   with lowercase names; repeated headers are kept.  Bounded in lines and
%   bytes, so an endless response cannot exhaust memory.

read_response_head(In, _{ok:true, status:Status, headers:Headers}) :-
    max_header_bytes(MaxBytes),
    bounded_line(In, MaxBytes, Left, StatusLine),
    split_string(StatusLine, " ", "", [Protocol, Code|_]),
    string_concat("HTTP/", _, Protocol),
    catch(number_string(Status, Code), _, fail),
    integer(Status),
    between(100, 599, Status),
    max_header_lines(MaxLines),
    header_lines(MaxLines, In, Left, Headers).

header_lines(0, _, _, []) :- !.
header_lines(N, In, Budget, Headers) :-
    (   bounded_line(In, Budget, Left, Line),
        Line \== ""
    ->  N1 is N - 1,
        (   sub_string(Line, Before, 1, After, ":"),
            Before > 0
        ->  sub_string(Line, 0, Before, _, Name0),
            sub_string(Line, _, After, 0, Value0),
            string_lower(Name0, Name),
            normalize_space(string(Value), Value0),
            Headers = [Name-Value|Rest]
        ;   Headers = Rest
        ),
        header_lines(N1, In, Left, Rest)
    ;   Headers = []
    ).

bounded_line(In, Budget, Left, Line) :-
    line_codes(In, Budget, Left, Codes),
    string_codes(Line, Codes).

line_codes(In, Budget, Left, Codes) :-
    Budget > 0,
    get_code(In, C),
    Budget1 is Budget - 1,
    (   C =:= -1  -> Left = Budget1, Codes = []
    ;   C =:= 0'\n -> Left = Budget1, Codes = []
    ;   C =:= 0'\r -> line_codes(In, Budget1, Left, Codes)
    ;   Codes = [C|Rest],
        line_codes(In, Budget1, Left, Rest)
    ).

failure_reason(time_limit_exceeded, "timed out") :- !.
failure_reason(error(socket_error(_, Message), _), Reason) :- !,
    string_lower(Message, Reason).
failure_reason(error(ssl_error(_, _, _, _), _), "TLS handshake failed") :- !.
failure_reason(error(io_error(_, _), _), "connection closed") :- !.
failure_reason(error(syntax_error(_), _), "invalid response") :- !.
failure_reason(Error, _) :-                % a bug here must not look like a network fault
    throw(Error).

%!  facts_from_responses(+Https, +Http, -Facts:list) is det.
%
%   Only facts the responses prove.  A missing rate-limit header, for example,
%   says nothing, so no fact is produced for it.

facts_from_responses(Https, Http, Facts) :-
    (   \+ responded(Https),
        \+ responded(Http)
    ->  Facts = []
    ;   findall(Fact, detected(Https, Http, Fact), Facts)
    ).

responded(Response) :- Response.ok == true.

detected(_, _, public_app(true)).
detected(Https, _, https_enabled(Value)) :- truth(responded(Https), Value).
detected(Https, _, nginx_has_hsts(Value)) :-
    responded(Https), truth(active_hsts(Https), Value).
detected(Https, _, nginx_has_csp(Value)) :-
    responded(Https), truth(header(Https, "content-security-policy", _), Value).
detected(Https, _, nginx_has_security_headers(Value)) :-
    responded(Https), truth(baseline_headers(Https), Value).
detected(Https, _, session_cookies_hardened(Value)) :-
    responded(Https),
    findall(C, ( header(Https, "set-cookie", C), session_cookie(C) ), Cookies),
    Cookies = [_|_],
    truth(forall(member(C, Cookies), hardened_cookie(C)), Value).
detected(Https, Http, http_redirects_to_https(Value)) :-
    responded(Https), responded(Http), truth(redirects_to_https(Http), Value).
detected(Https, Http, app_has_rate_limiting(true)) :-
    once(( member(Response, [Https, Http]),
           responded(Response),
           rate_limit_header(Name),
           header(Response, Name, _) )).
detected(Https, Http, Fact) :-
    (   truth(( cloudflare(Https) ; cloudflare(Http) ), Proxied),
        (   Fact = cloudflare_proxy_enabled(Proxied)
        ;   Proxied == false,
            Fact = origin_ip_exposed(true)
        )
    ).

:- meta_predicate truth(0, -).
truth(Goal, Value) :- ( call(Goal) -> Value = true ; Value = false ).

header(Response, Name, Value) :-
    responded(Response),
    member(Name-Value, Response.headers),
    Value \== "".

active_hsts(Response) :-
    header(Response, "strict-transport-security", Value0),
    string_lower(Value0, Value),
    split_string(Value, ";", " \"", Parts),
    member(Part, Parts),
    string_concat("max-age=", Age0, Part),
    split_string(Age0, "", "\"", [Age]),
    catch(number_string(Seconds, Age), _, fail),
    Seconds > 0,
    !.

baseline_headers(Response) :-
    header(Response, "x-content-type-options", _),
    (   header(Response, "referrer-policy", _)
    ;   header(Response, "x-frame-options", _)
    ),
    !.

%   Preference and CSRF cookies are often readable by scripts on purpose, so
%   only names that look like a login session count.
session_cookie(Cookie) :-
    split_string(Cookie, "=", " ", [Name0|_]),
    string_lower(Name0, Name),
    \+ ( member(Skip, ["csrf", "xsrf"]), sub_string(Name, _, _, _, Skip) ),
    member(Mark, ["sess", "sid", "auth", "token", "jwt", "login"]),
    sub_string(Name, _, _, _, Mark),
    !.

hardened_cookie(Cookie) :-
    split_string(Cookie, ";", " ", [_|Attributes0]),
    maplist(string_lower, Attributes0, Attributes),
    memberchk("secure", Attributes),
    memberchk("httponly", Attributes).

redirects_to_https(Response) :-
    memberchk(Response.status, [301, 302, 303, 307, 308]),
    header(Response, "location", Location),
    string_lower(Location, Lower),
    string_concat("https://", _, Lower),
    !.

rate_limit_header("ratelimit-policy").
rate_limit_header("ratelimit-limit").
rate_limit_header("ratelimit").
rate_limit_header("x-ratelimit-limit").
rate_limit_header("x-ratelimit-policy").

cloudflare(Response) :-
    responded(Response),
    (   header(Response, "cf-ray", _)
    ;   header(Response, "server", Server0),
        string_lower(Server0, "cloudflare")
    ),
    !.

observations(Host, Https, Http, Observations) :-
    status_text(Https, HttpsText),
    status_text(Http, HttpText),
    ( ( cloudflare(Https) ; cloudflare(Http) ) -> Proxy = t("Detected") ; Proxy = t("Not detected") ),
    header_summary(Https, Headers),
    certificate_text(Https, Certificate),
    Observations = [
        _{kind:target, label:t("Target"), value:Host},
        _{kind:https, label:"HTTPS", value:HttpsText},
        _{kind:http, label:"HTTP", value:HttpText},
        _{kind:certificate, label:t("Certificate"), value:Certificate},
        _{kind:cloudflare, label:t("Cloudflare proxy"), value:Proxy},
        _{kind:headers, label:t("Security headers"), value:Headers}
    ].

status_text(Response, Text) :-
    responded(Response),
    !,
    (   redirects_to_https(Response)
    ->  tr("~w, redirects to HTTPS", [Response.status], Text)
    ;   tr("Status ~w", [Response.status], Text)
    ).
status_text(Response, Text) :-
    tr(Response.reason, Reason),
    tr("No response: ~w", [Reason], Text).

certificate_text(Response, Text) :-
    responded(Response),
    is_dict(Response.tls),
    !,
    Tls = Response.tls,
    (   Tls.problem \== "none"
    ->  tr("Not trusted: ~w", [Tls.problem], Text)
    ;   integer(Tls.days_left)
    ->  tr("Valid for another ~w", [n(Tls.days_left, day)], Text)
    ;   tr("Valid", Text)
    ).
certificate_text(_, Text) :- tr("Not checked", Text).

header_summary(Response, Text) :-
    findall(Label,
            ( member(Name-Label, [ "strict-transport-security"-"HSTS",
                                   "content-security-policy"-"CSP",
                                   "x-content-type-options"-"X-Content-Type-Options",
                                   "referrer-policy"-"Referrer-Policy",
                                   "x-frame-options"-"X-Frame-Options",
                                   "permissions-policy"-"Permissions-Policy" ]),
              once(header(Response, Name, _)) ),
            Labels),
    (   Labels == []
    ->  tr("None found", Text)
    ;   atomics_to_string(Labels, ", ", Text)
    ).

atomics_to_string(Parts, Separator, String) :-
    atomic_list_concat(Parts, Separator, Atom),
    atom_string(Atom, String).

%!  merge_detected_facts(+Base, +Detected, -Merged) is det.
%
%   Detected facts replace declared ones and are added when missing.

merge_detected_facts(Base, Detected, Merged) :-
    exclude(redetected(Detected), Base, Kept),
    append(Kept, Detected, Merged).

redetected(Detected, Fact) :-
    functor(Fact, Name, 1),
    functor(Other, Name, 1),
    memberchk(Other, Detected).
