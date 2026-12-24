:- module(analyze_nginx, [analyze_nginx/2, parse_nginx/2]).

:- use_module(library(lists)).
:- use_module(library(apply)).

%!  analyze_nginx(+Text, -Result) is det.

analyze_nginx(Text, Result) :-
    parse_nginx(Text, Parsed),
    (   Parsed = error(Line, Reason)
    ->  format(string(Message), "Line ~w: ~w", [Line, Reason]),
        Result = syntax(Message)
    ;   Parsed = config(Tree),
        (   Tree == []
        ->  Result = syntax("No Nginx directives were found in the text.")
        ;   findall(Issue, issue(Tree, Issue), Issues0),
            sort(Issues0, Issues),
            findall(Fact, fact(Tree, Fact), Facts0),
            sort(Facts0, Facts),
            Result = result(Issues, Facts)
        )
    ).

/* ---- Parsing ---- */

%!  parse_nginx(+Text, -Parsed) is det.
%
%   Parsed is config(Tree) or error(Line, Message).  Tree is a list of
%   d(Line, Name, Arguments, Block) with Block a list, or none.

parse_nginx(Text, Parsed) :-
    string_codes(Text, Codes),
    phrase(tokens(1, Tokens), Codes),
    !,
    block(Tokens, 0, Tree, Rest, Problem),
    (   nonvar(Problem)
    ->  Parsed = Problem
    ;   Rest == []
    ->  Parsed = config(Tree)
    ;   Rest = [t(Line, _)|_],
        Parsed = error(Line, "a closing brace has no opening brace")
    ).

%   Tokens are t(Line, open | close | end | word(String)).
tokens(N, Tokens) --> "\n", !, { N1 is N + 1 }, tokens(N1, Tokens).
tokens(N, Tokens) --> blank, !, tokens(N, Tokens).
tokens(N, Tokens) --> "#", !, comment, tokens(N, Tokens).
tokens(N, [t(N, open)|T]) --> "{", !, tokens(N, T).
tokens(N, [t(N, close)|T]) --> "}", !, tokens(N, T).
tokens(N, [t(N, end)|T]) --> ";", !, tokens(N, T).
tokens(N, [t(N, word(Word))|T]) -->
    [Q], { memberchk(Q, `"'`) }, !,
    quoted(Q, N, N1, Codes), { string_codes(Word, Codes) }, tokens(N1, T).
tokens(N, [t(N, word(Word))|T]) -->
    word_codes(Cs), { Cs = [_|_] }, !, { string_codes(Word, Cs) }, tokens(N, T).
tokens(_, []) --> [].

blank --> [C], { C =\= 0'\n, C =< 0'  }.

comment --> [C], { C =\= 0'\n }, !, comment.
comment --> [].

quoted(Q, N, N1, Codes) -->
    [C], !,
    (   { C =:= Q } -> { Codes = [], N1 = N }
    ;   { C =:= 0'\\ }, [D] -> { Codes = [D|More] }, quoted(Q, N, N1, More)
    ;   { ( C =:= 0'\n -> N2 is N + 1 ; N2 = N ), Codes = [C|More] }, quoted(Q, N2, N1, More)
    ).
quoted(_, N, N, []) --> [].

%   ${name} is a variable, not a block.
word_codes([0'$, 0'{|Cs]) --> "${", !, variable_rest(Cs).
word_codes([0'\\, C|Cs]) --> "\\", [C], !, word_codes(Cs).
word_codes([C|Cs]) --> word_code(C), !, word_codes(Cs).
word_codes([]) --> [].

variable_rest([0'}|Cs]) --> "}", !, word_codes(Cs).
variable_rest([C|Cs]) --> word_code(C), !, variable_rest(Cs).
variable_rest([]) --> [].

word_code(C) --> [C], { C > 0' , \+ memberchk(C, `{};`) }.

%   Regular expressions such as \.(jpg|png)$ contain no braces in practice;
%   when they do, Nginx requires quotes, which quoted//4 handles.
block([], 0, [], [], _) :- !.
block([], _, [], [], error(0, "a block is never closed; a } is missing")) :- !.
block([t(Line, close)|Rest], Depth, [], Out, _) :- !,
    ( Depth > 0 -> Out = Rest ; Out = [t(Line, close)|Rest] ).
block([t(_, end)|Rest], Depth, Tree, Out, Problem) :- !,
    block(Rest, Depth, Tree, Out, Problem).
block([t(Line, open)|_], _, [], [], error(Line, "a { has no directive before it")) :- !.
block(Tokens, Depth, [d(Line, Name, Arguments, Body)|Tree], Out, Problem) :-
    Tokens = [t(Line, word(Name0))|_],
    string_lower(Name0, Name),
    words(Tokens, [_|Arguments], AfterWords),
    (   AfterWords = [t(_, end)|Rest]
    ->  Body = none,
        block(Rest, Depth, Tree, Out, Problem)
    ;   AfterWords = [t(_, open)|Inner]
    ->  Depth1 is Depth + 1,
        (   Depth1 > 20
        ->  Problem = error(Line, "blocks are nested too deeply"), Tree = [], Out = [], Body = []
        ;   block(Inner, Depth1, Body, Rest, Problem),
            ( nonvar(Problem) -> Tree = [], Out = [] ; block(Rest, Depth, Tree, Out, Problem) )
        )
    ;   Problem = error(Line, "the directive does not end with a semicolon"),
        Body = none, Tree = [], Out = []
    ).

words([t(_, word(W))|Rest], [W|Ws], Out) :- !, words(Rest, Ws, Out).
words(Rest, [], Rest).

/* ---- Queries over the tree ---- */

%!  directive(+Tree, -Path, -Directive) is nondet.
%
%   Path lists the enclosing directives, innermost first.

directive(Tree, Path, Directive) :- directive(Tree, [], Path, Directive).

directive(Tree, Above, Path, Directive) :-
    member(D, Tree),
    (   Path = Above, Directive = D
    ;   D = d(_, _, _, Body), is_list(Body),
        directive(Body, [D|Above], Path, Directive)
    ).

child(d(_, _, _, Body), Name, Line, Arguments) :-
    is_list(Body),
    member(d(Line, Name, Arguments, _), Body).

server(Tree, Path, Server) :-
    directive(Tree, Path, Server),
    Server = d(_, "server", [], Body),
    is_list(Body).

listens(Server, tls) :-
    child(Server, "listen", _, Arguments),
    ( memberchk("ssl", Arguments) ; memberchk("quic", Arguments) ),
    !.
listens(Server, plain) :-
    child(Server, "listen", _, [Address|Rest]),
    \+ memberchk("ssl", Rest), \+ memberchk("quic", Rest),
    ( Address == "80" ; string_concat(_, ":80", Address) ),
    !.

%   add_header is inherited only by blocks that define none of their own.
header_in_scope([Block|Outer], Name) :-
    (   child(Block, "add_header", _, _)
    ->  sends_header(Block, Name)
    ;   header_in_scope(Outer, Name)
    ).

sends_header(Block, Name) :-
    child(Block, "add_header", _, [Header|_]),
    string_lower(Header, Name),
    !.

/* ---- Issues ---- */

issue(Tree, issue(Line, high, "Old TLS versions are accepted", "Use: ssl_protocols TLSv1.2 TLSv1.3;")) :-
    directive(Tree, _, d(Line, "ssl_protocols", Versions, _)),
    old_tls(Versions).
issue(Tree, issue(Line, high, "Files outside the folder can be read", Detail)) :-
    directive(Tree, _, Location),
    Location = d(_, "location", Arguments, _),
    ( Arguments = [Path] ; Arguments = ["^~", Path] ),
    string_concat("/", _, Path),
    \+ string_concat(_, "/", Path),
    child(Location, "alias", Line, [Alias|_]),
    string_concat(_, "/", Alias),
    format(string(Detail), "The location has no trailing slash but the alias does, so ~w../ climbs out of the folder. Write: location ~w/", [Path, Path]).
issue(Tree, issue(Line, high, "Visitors choose where requests go", "The proxy target contains a value taken from the request, so Nginx can be sent to internal services. Use a fixed upstream or a map of allowed names.")) :-
    directive(Tree, _, d(Line, "proxy_pass", [Target|_], _)),
    member(Scheme, ["http://", "https://"]),
    string_concat(Scheme, Rest, Target),
    member(Variable, ["$host", "$http_", "$arg_", "$args", "$query_string", "$cookie_"]),
    string_concat(Variable, _, Rest).
issue(Tree, issue(Line, medium, "Line breaks can be injected into the redirect", "$uri is decoded, so %0d%0a in the address becomes a new header. Use $request_uri.")) :-
    directive(Tree, _, d(Line, Name, Arguments, _)),
    memberchk(Name, ["return", "add_header"]),
    member(Argument, Arguments),
    once(( whole_variable(Argument, "$uri") ; whole_variable(Argument, "$document_uri") )).
issue(Tree, issue(Line, medium, "Folder contents are listed", "Remove autoindex on, unless the listing is intentional.")) :-
    directive(Tree, _, d(Line, "autoindex", ["on"|_], _)).
issue(Tree, issue(Line, medium, "Upload size is unlimited", "client_max_body_size 0 turns the limit off. Set the largest size you really need.")) :-
    directive(Tree, _, d(Line, "client_max_body_size", ["0"|_], _)).
issue(Tree, issue(Line, high, "Anyone can fake their address", "set_real_ip_from trusts every client, so address rules and rate limits can be bypassed. List only your proxies.")) :-
    directive(Tree, _, d(Line, "set_real_ip_from", [Range|_], _)),
    memberchk(Range, ["0.0.0.0/0", "::/0"]).
issue(Tree, issue(Line, medium, "Security headers disappear here", Detail)) :-
    directive(Tree, Path, Block),
    Block = d(Line, "location", Arguments, _),
    child(Block, "add_header", _, _),
    findall(Name, ( security_header(Name, _), header_in_scope(Path, Name), \+ sends_header(Block, Name) ), Lost),
    Lost = [_|_],
    atomic_list_concat(Lost, ', ', LostText),
    atomic_list_concat(Arguments, ' ', Where),
    format(string(Detail), "location ~w has its own add_header, so it no longer inherits: ~w. Repeat them here.", [Where, LostText]).
issue(Tree, issue(Line, Severity, Title, Detail)) :-
    server(Tree, Path, Server),
    listens(Server, tls),
    Server = d(Line, _, _, _),
    security_header(Name, wanted(Severity, Title, Value)),
    \+ header_in_scope([Server|Path], Name),
    format(string(Detail), "Add: add_header ~w \"~w\" always;", [Name, Value]).
issue(Tree, issue(Line, medium, "Plain HTTP is served without a redirect", "Answer port 80 with: return 301 https://$host$request_uri;")) :-
    server(Tree, _, Server),
    listens(Server, plain),
    \+ listens(Server, tls),
    \+ redirects_to_https(Server),
    Server = d(Line, _, _, _).
issue(Tree, issue(Line, low, "The Nginx version is shown", "Add: server_tokens off;")) :-
    once(server(Tree, _, d(Line, _, _, _))),
    \+ directive(Tree, _, d(_, "server_tokens", ["off"|_], _)).
issue(Tree, issue(Line, low, "The status page is open to everyone", "Limit it with allow 127.0.0.1; deny all;")) :-
    directive(Tree, _, Location),
    child(Location, "stub_status", Line, _),
    \+ child(Location, "deny", _, _).

old_tls(Versions) :-
    member(Version, Versions),
    string_lower(Version, Lower),
    memberchk(Lower, ["sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"]),
    !.

whole_variable(Text, Variable) :-
    sub_string(Text, _, Length, After, Variable),
    string_length(Variable, Length),
    (   After =:= 0
    ->  true
    ;   sub_string(Text, _, After, 0, Rest),
        string_code(1, Rest, C),
        \+ code_type(C, csym)
    ),
    !.

security_header("strict-transport-security", wanted(medium, "Browsers may still try plain HTTP", "max-age=31536000")).
security_header("content-security-policy", wanted(medium, "No Content Security Policy", "default-src 'self'")).
security_header("x-content-type-options", wanted(medium, "Browsers may guess content types", "nosniff")).
security_header("referrer-policy", wanted(low, "Full addresses leak to other sites", "strict-origin-when-cross-origin")).

redirects_to_https(Server) :-
    directive([Server], _, d(_, Name, Arguments, _)),
    memberchk(Name, ["return", "rewrite"]),
    member(Argument, Arguments),
    string_concat("https://", _, Argument),
    !.

/* ---- Facts ---- */

fact(Tree, nginx_reverse_proxy_enabled(true)) :-
    once(( directive(Tree, _, d(_, Name, _, _)), memberchk(Name, ["proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass"]) )).
fact(Tree, tls_modern_protocols_only(Value)) :-
    findall(V, directive(Tree, _, d(_, "ssl_protocols", V, _)), [_|_]),
    ( directive(Tree, _, d(_, "ssl_protocols", Vs, _)), old_tls(Vs) -> Value = false ; Value = true ).
fact(Tree, https_enabled(true)) :-
    once(tls_server(Tree, _)).
fact(Tree, nginx_has_hsts(Value)) :- all_send(Tree, ["strict-transport-security"], Value).
fact(Tree, nginx_has_csp(Value)) :- all_send(Tree, ["content-security-policy"], Value).
fact(Tree, nginx_has_security_headers(Value)) :- all_send(Tree, ["x-content-type-options", "referrer-policy"], Value).
fact(Tree, http_redirects_to_https(Value)) :-
    findall(S, ( server(Tree, _, S), listens(S, plain) ), Servers),
    Servers = [_|_],
    ( forall(member(S, Servers), redirects_to_https(S)) -> Value = true ; Value = false ).
fact(Tree, app_has_rate_limiting(true)) :-
    once(directive(Tree, _, d(_, "limit_req", _, _))).
fact(Tree, upload_size_limit(Value)) :-
    findall(V, directive(Tree, _, d(_, "client_max_body_size", [V|_], _)), Sizes),
    Sizes = [_|_],
    ( memberchk("0", Sizes) -> Value = false ; Value = true ).

tls_server(Tree, [Server|Path]) :-
    server(Tree, Path, Server),
    listens(Server, tls).

all_send(Tree, Names, Value) :-
    findall(Scope, tls_server(Tree, Scope), Scopes),
    Scopes = [_|_],
    (   forall(( member(Scope, Scopes), member(Name, Names) ), header_in_scope(Scope, Name))
    ->  Value = true
    ;   Value = false
    ).
