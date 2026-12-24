:- module(i18n, [
    localize_request/2,
    set_language/1,
    language/1,
    request_query/1,
    tr/2,
    tr/3,
    counted/3,
    local_path/2,
    language_path/3,
    redirect_to/2,
    localized_code/2
]).

/** <module> Languages

The English text is its own key: tr("Fix:", Text) gives the Romanian from the
ro_* modules when the request asked for Romanian, and the English otherwise.
tests/test_i18n.pl fails when a text in the source has no translation.

In HTML, t(Text) and t(Format, Args) are translated, and page(Path) is the
address of a page in the current language.
*/

:- use_module(library(http/html_write)).
:- use_module(library(http/http_dispatch), [http_redirect/3]).
:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(ro_pages, []).
:- use_module(ro_knowledge, []).

/* ---- The language of a request ---- */

%!  localize_request(+Request0, -Request) is semidet.
%
%   Set the language for this thread and hide the /ro prefix from the
%   handlers.  Fails for addresses that exist only without a prefix.

localize_request(Request0, Request) :-
    remember_query(Request0),
    select(path(Path), Request0, Rest),
    (   atom_concat('/ro', Inner, Path),
        sub_atom(Inner, 0, 1, _, '/')
    ->  set_language(ro),
        \+ ( one_language(Prefix), sub_atom(Inner, 0, _, _, Prefix) ),
        Request = [path(Inner)|Rest]
    ;   sub_atom(Path, 0, _, _, '/api/'),
        memberchk(search(Search), Request0),
        memberchk(lang=ro, Search)
    ->  set_language(ro),
        Request = Request0
    ;   set_language(en),
        Request = Request0
    ).

%   Handlers rewrite nothing in it, so it is still percent-encoded.
remember_query(Request) :-
    (   memberchk(method(post), Request)
    ->  Query = ''
    ;   memberchk(request_uri(Uri), Request),
        sub_atom(Uri, Before, _, 0, Query),
        sub_atom(Uri, Before, 1, _, ?)
    ->  true
    ;   Query = ''
    ),
    nb_setval(request_query, Query).

%!  request_query(-Query:atom) is det.
%
%   The query of the current GET request with its question mark, or ''.

request_query(Query) :-
    ( nb_current(request_query, Current) -> Query = Current ; Query = '' ).

one_language('/ro/').
one_language('/api/').
one_language('/public/').
one_language('/exports/').
one_language('/robots.txt').
one_language('/.well-known/').
one_language('/sitemap.xml').
one_language('/favicon.ico').
one_language('/healthz').

set_language(Language) :- nb_setval(ui_language, Language).

language(Language) :-
    ( nb_current(ui_language, Current) -> Language = Current ; Language = en ).

/* ---- Text ---- */

%!  tr(+English, -Text) is det.

tr(English, Text) :-
    (   language(ro),
        atom_string(Key, English),
        translation(Key, Romanian)
    ->  ( string(English) -> atom_string(Romanian, Found) ; Found = Romanian )
    ;   Found = English
    ),
    Text = Found.

translation(Key, Romanian) :- ro_pages:ro(Key, Romanian), !.
translation(Key, Romanian) :- ro_knowledge:ro(Key, Romanian), !.

%!  tr(+Format, +Args, -Text:string) is det.
%
%   Format holds only ~w.  An argument n(Count, Noun) is written as a counted
%   noun, because Romanian and English count differently.

tr(Format0, Args0, Text) :-
    tr(Format0, Format),
    maplist(argument, Args0, Args),
    format(string(Text), Format, Args).

argument(Argument, Text) :-
    ( nonvar(Argument), Argument = n(Count, Noun) -> counted(Count, Noun, Text) ; Text = Argument ).

%!  counted(+Count, +Noun, -Text:string) is det.

counted(Count, Noun, Text) :-
    language(Language),
    noun(Noun, Language, One, Many),
    (   Count =:= 1
    ->  format(string(Text), "1 ~w", [One])
    ;   Language == ro,
        Tail is Count mod 100,
        ( Count > 0, Tail =:= 0 ; Tail >= 20 )
    ->  format(string(Text), "~w de ~w", [Count, Many])
    ;   format(string(Text), "~w ~w", [Count, Many])
    ).

noun(finding, en, finding, findings).
noun(finding, ro, 'problemă', probleme).
noun(question, en, question, questions).
noun(question, ro, 'întrebare', 'întrebări').
noun(rule, en, rule, rules).
noun(rule, ro, 'regulă', reguli).
noun(security_rule, en, 'security rule', 'security rules').
noun(security_rule, ro, 'regulă de securitate', 'reguli de securitate').
noun(answer, en, answer, answers).
noun(answer, ro, 'răspuns', 'răspunsuri').
noun(problem, en, problem, problems).
noun(problem, ro, 'problemă', probleme).
noun(point, en, point, points).
noun(point, ro, punct, puncte).
noun(day, en, day, days).
noun(day, ro, zi, zile).

%!  localized_code(+Code:string, -Local:string) is det.
%
%   A snippet with its comments translated.  The code itself has one source.

localized_code(Code, Local) :-
    (   language(ro)
    ->  split_string(Code, "\n", "", Lines0),
        maplist(comment_line, Lines0, Lines),
        atomic_list_concat(Lines, '\n', Atom),
        atom_string(Atom, Local)
    ;   Local = Code
    ).

comment_line(Line, Local) :-
    (   sub_string(Line, Before, 2, After, "# ")
    ->  sub_string(Line, 0, Before, _, Head),
        sub_string(Line, _, After, 0, Comment),
        tr(Comment, Text),
        atomics_to_string([Head, "# ", Text], Local)
    ;   Local = Line
    ).

atomics_to_string(Parts, String) :-
    atomic_list_concat(Parts, Atom),
    atom_string(Atom, String).

/* ---- Addresses ---- */

%!  local_path(+Path, -Local:atom) is det.

local_path(Path, Local) :-
    language(Language),
    language_path(Language, Path, Local).

language_path(en, Path, Path).
language_path(ro, Path, Local) :- atom_concat('/ro', Path, Local).

redirect_to(Path, Request) :-
    local_path(Path, Local),
    http_redirect(see_other, Local, Request).

/* ---- HTML ---- */

:- multifile html_write:expand//1, html_write:expand_attribute_value//1.

html_write:expand(t(English)) -->
    { i18n:tr(English, Text) },
    html_write:html_quoted(Text).
html_write:expand(t(Format, Args)) -->
    { i18n:tr(Format, Args, Text) },
    html_write:html_quoted(Text).

html_write:expand_attribute_value(t(English)) -->
    { i18n:tr(English, Text) },
    html_write:html_quoted_attribute(Text).
html_write:expand_attribute_value(t(Format, Args)) -->
    { i18n:tr(Format, Args, Text) },
    html_write:html_quoted_attribute(Text).
html_write:expand_attribute_value(page(Path)) -->
    { i18n:local_path(Path, Local) },
    html_write:html_quoted_attribute(Local).
