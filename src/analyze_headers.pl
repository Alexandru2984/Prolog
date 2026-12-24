:- module(analyze_headers, [analyze_headers/2]).

:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(library(apply)).
:- use_module(target_probe).

%!  analyze_headers(+Text, -Result) is det.
%
%   With curl -L there is one block per redirect; only the last one is the
%   page itself, so that is the one checked.

analyze_headers(Text, Result) :-
    split_string(Text, "\n", "", Lines),
    header_lines(Lines, 1, [], Headers0),
    last_block(Headers0, Headers),
    (   Headers == []
    ->  Result = syntax("No headers were found. Each line should look like: Name: value")
    ;   findall(Issue, issue(Headers, Issue), Issues),
        findall(N-V, member(h(_, N, V), Headers), Pairs),
        Response = _{ok:true, status:200, headers:Pairs},
        facts_from_responses(Response, _{ok:false, reason:"not checked"}, Facts0),
        include(from_headers, Facts0, Facts),
        Result = result(Issues, Facts)
    ).

%   The text shows the response, not whether the site is proxied or redirects.
from_headers(Fact) :-
    functor(Fact, Name, 1),
    memberchk(Name, [nginx_has_hsts, nginx_has_csp, nginx_has_security_headers,
                     session_cookies_hardened, app_has_rate_limiting]).
from_headers(cloudflare_proxy_enabled(true)).

header_lines([], _, Acc, Headers) :- reverse(Acc, Headers).
header_lines([Raw|Rest], N, Acc, Headers) :-
    N1 is N + 1,
    split_string(Raw, "", " \t\r<", [Line]),
    (   string_lower(Line, Lower), string_concat("http/", _, Lower)
    ->  header_lines(Rest, N1, [start|Acc], Headers)
    ;   sub_string(Line, Before, 1, After, ":"),
        Before > 0
    ->  sub_string(Line, 0, Before, _, Name0),
        sub_string(Line, _, After, 0, Value0),
        string_lower(Name0, Name),
        normalize_space(string(Value), Value0),
        (   header_name(Name)
        ->  header_lines(Rest, N1, [h(N, Name, Value)|Acc], Headers)
        ;   header_lines(Rest, N1, Acc, Headers)
        )
    ;   header_lines(Rest, N1, Acc, Headers)
    ).

header_name(Name) :-
    string_codes(Name, Codes),
    forall(member(C, Codes), ( code_type(C, alnum) ; memberchk(C, `-_`) )).

last_block(Items, Block) :-
    (   append(_, [start|Tail], Items),
        \+ memberchk(start, Tail)
    ->  Block = Tail
    ;   Block = Items
    ).

value(Headers, Name, Line, Value) :-
    member(h(Line, Name, Value0), Headers),
    string_lower(Value0, Value).

missing(Headers, Name) :- \+ memberchk(h(_, Name, _), Headers).

issue(H, issue(0, medium, "Strict-Transport-Security is missing", "Add: Strict-Transport-Security: max-age=31536000")) :-
    missing(H, "strict-transport-security").
issue(H, issue(L, low, "HSTS lasts less than six months", "Raise max-age to 31536000 once HTTPS works everywhere.")) :-
    value(H, "strict-transport-security", L, Value),
    split_string(Value, ";", " ", Parts),
    member(Part, Parts),
    string_concat("max-age=", Age0, Part),
    split_string(Age0, "", "\"", [Age]),
    catch(number_string(Seconds, Age), _, fail),
    Seconds < 15552000.
issue(H, issue(0, medium, "Content-Security-Policy is missing", Detail)) :-
    missing(H, "content-security-policy"),
    (   missing(H, "content-security-policy-report-only")
    ->  Detail = "Begin with Content-Security-Policy-Report-Only: default-src 'self' and watch the browser console."
    ;   Detail = "The policy is in report-only mode, which blocks nothing. Enforce it when the reports are clean."
    ).
issue(H, issue(L, Severity, Title, Detail)) :-
    value(H, "content-security-policy", L, Policy),
    script_sources(Policy, Sources),
    weak_source(Sources, Severity, Title, Detail).
issue(H, issue(0, medium, "X-Content-Type-Options is missing", "Add: X-Content-Type-Options: nosniff")) :-
    missing(H, "x-content-type-options").
issue(H, issue(0, low, "Referrer-Policy is missing", "Add: Referrer-Policy: strict-origin-when-cross-origin")) :-
    missing(H, "referrer-policy").
issue(H, issue(0, medium, "Other sites can frame this page", "Add frame-ancestors 'none' to the CSP, or X-Frame-Options: DENY.")) :-
    missing(H, "x-frame-options"),
    \+ ( value(H, "content-security-policy", _, Policy), sub_string(Policy, _, _, _, "frame-ancestors") ).
issue(H, issue(L, Severity, Title, "Set Secure, HttpOnly, and SameSite, unless a script on the page must read this cookie.")) :-
    member(h(L, "set-cookie", Cookie), H),
    split_string(Cookie, ";", " ", [Pair|Attributes0]),
    split_string(Pair, "=", " ", [Name|_]),
    maplist(string_lower, Attributes0, Attributes),
    findall(Flag, ( member(Flag-Key, ["Secure"-"secure", "HttpOnly"-"httponly"]), \+ memberchk(Key, Attributes) ), Flags0),
    ( member(A, Attributes), string_concat("samesite", _, A) -> Flags = Flags0 ; append(Flags0, ["SameSite"], Flags) ),
    Flags = [_|_],
    ( Flags == ["SameSite"] -> Severity = low ; Severity = medium ),
    atomic_list_concat(Flags, ', ', Text),
    ( sub_string(Name, 0, 40, _, Short) -> true ; Short = Name ),
    tr("Cookie ~w lacks ~w", [Short, Text], Title).
issue(H, issue(L, high, "Any site can read responses with the user's login", "Access-Control-Allow-Credentials needs an explicit list of trusted origins.")) :-
    value(H, "access-control-allow-origin", L, Origin),
    memberchk(Origin, ["*", "null"]),
    value(H, "access-control-allow-credentials", _, "true").
issue(H, issue(L, low, "The software version is shown", "Hide it, so scanners cannot match it to known flaws.")) :-
    member(Name, ["server", "x-powered-by", "x-aspnet-version", "x-generator"]),
    value(H, Name, L, Value),
    (   Name == "server"
    ->  sub_string(Value, _, _, _, "/"), string_codes(Value, Codes), once(( member(C, Codes), code_type(C, digit) ))
    ;   true
    ).
issue(H, issue(L, info, "X-XSS-Protection does nothing useful", "Browsers removed this filter. Delete the header and rely on a CSP.")) :-
    value(H, "x-xss-protection", L, Value),
    \+ string_concat("0", _, Value).

script_sources(Policy, Sources) :-
    split_string(Policy, ";", " ", Directives),
    member(Wanted, ["script-src", "default-src"]),
    member(Directive, Directives),
    split_string(Directive, " ", " ", [Wanted|Sources]),
    !.
script_sources(_, none).

weak_source(none, medium, "The CSP does not restrict scripts", "Add default-src 'self' or a script-src list.").
weak_source(Sources, medium, "The CSP allows inline scripts", "Remove 'unsafe-inline' and use nonces or hashes. Injected scripts are usually inline.") :-
    is_list(Sources),
    memberchk("'unsafe-inline'", Sources),
    \+ ( member(S, Sources), member(P, ["'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'"]), string_concat(P, _, S) ).
weak_source(Sources, low, "The CSP allows eval", "Remove 'unsafe-eval' if no library needs it.") :-
    is_list(Sources), memberchk("'unsafe-eval'", Sources).
weak_source(Sources, medium, "The CSP allows scripts from anywhere", "Replace *, http:, and https: with the hosts you use.") :-
    is_list(Sources), member(Any, ["*", "http:", "https:", "data:"]), memberchk(Any, Sources), !.
