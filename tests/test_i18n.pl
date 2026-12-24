:- module(test_i18n, [untranslated/1]).
:- use_module(library(plunit)).
:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(aggregate)).
:- use_module(library(occurs)).
:- use_module(library(filesex)).
:- use_module(library(sgml)).
:- use_module(library(xpath)).
:- use_module(http_helper).
:- use_module('../src/i18n').
:- use_module('../src/facts').
:- use_module('../src/rules').
:- use_module('../src/permalink').
:- use_module('../src/analyzer').
:- use_module('../src/recommendations').

/* ---- Every text the program can show ---- */

%   Texts are read from the source, so a new one cannot be forgotten.
used(Keys) :-
    findall(Key, ( source_term(File, Term), text_in(File, Term, Text), text_key(Text, Key) ), Keys0),
    sort(Keys0, Keys).

text_key(Text, Key) :-
    atom_string(Key, Text),
    once(( sub_atom(Key, _, 1, _, C), char_type(C, alpha), \+ memberchk(Key, ['~w', '~w: ~w']) )),
    \+ same_in_both(Key).

%   Names, paths and code that are the same in Romanian.
same_in_both(Key) :- memberchk(Key, ['API', 'Audit', 'Cloudflare', 'DNS', 'Django', 'Email', 'Flask', 'Format', 'HTTPS', 'Laravel',
                                     'Node.js', 'Reverse proxy', 'SSH', 'Status ~w', 'compose.yaml', 'cookie, docker, port 5432',
                                     info, 'postgresql.conf', sshd_config]).
same_in_both(Key) :- ( sub_atom(Key, 0, 1, _, /) ; sub_atom(Key, 0, 1, _, '.') ), \+ sub_atom(Key, _, _, _, ' ').

source_term(File, Term) :-
    module_property(facts, file(Facts)),
    file_directory_name(Facts, Dir),
    directory_member(Dir, Path, [extensions([pl])]),
    file_base_name(Path, File),
    \+ memberchk(File, ['ro_pages.pl', 'ro_knowledge.pl', 'i18n.pl']),
    setup_call_cleanup(open(Path, read, In, [encoding(utf8)]), terms(In, Terms), close(In)),
    member(Term, Terms).

terms(In, Terms) :-
    read_term(In, Term, [module(html_write)]),
    ( Term == end_of_file -> Terms = [] ; Terms = [Term|Rest], terms(In, Rest) ).

text_in(File, Term, Text) :-
    inside(Sub, Term),
    compound(Sub),
    shown(File, Sub, Text),
    atomic(Text).

inside(Sub, Term) :- sub_term(Sub0, Term), ( Sub = Sub0 ; is_dict(Sub0), dict_pairs(Sub0, _, Pairs), member(_-V, Pairs), inside(Sub, V) ).

shown(_, t(Text), Text).
shown(_, t(Text, _), Text).
shown(_, tr(Text, _), Text).
shown(_, tr(Text, _, _), Text).
shown(_, reply_problem(_, _, Text), Text).
shown(_, problem(Text), Text).
shown(_, syntax(Text), Text).
shown(_, reply_page(Meta, _), Text) :- meta_text(Meta, Text).
shown(_, page_html(Meta, _, _), Text) :- meta_text(Meta, Text).
shown('console.pl', refuse(Text, _), Text).
shown('console.pl', error_message(_, Text), Text).
shown('console.pl', syntax_message(_, Text), Text).
shown('console.pl', predicate_text(_, Text), Text).
shown('console.pl', example_text(_, Text), Text).
shown('export.pl', heading(_, Text), Text).
shown('export.pl', paragraph(Text, _), Text).
shown('error_pages.pl', title(_, Text), Text).
shown('request_guard.pl', refusal(_, _, Text), Text).
shown('page_info.pl', faq(Q, A), Text) :- member(Text, [Q, A]).
shown('html_layout.pl', posture_text(_, Text), Text).
shown('scoring.pl', severity_penalty(Text, _), Text).
shown('facts.pl', fact_text(_, _, Label, _, Hint), Text) :- member(Text, [Label, Hint]).
shown('facts.pl', group_text(_, Text), Text).
shown('facts.pl', profile(_, Label, Summary, _), Text) :- member(Text, [Label, Summary]).
shown('explanations.pl', risk_text(_, Title, Explanation, Why, _), Text) :- member(Text, [Title, Explanation, Why]).
shown('recommendations.pl', action_text(_, Text, _, _), Text).
shown('recommendations.pl', checklist_text(_, Text), Text).
shown('recommendations.pl', snippet_text(_, _, Place, _), Place).
shown('recommendations.pl', snippet_text(_, _, _, Code), Comment) :-
    string(Code),
    split_string(Code, "\n", "", Lines), member(Line, Lines),
    once(sub_string(Line, _, 2, After, "# ")), sub_string(Line, _, After, 0, Comment).
shown('rules.pl', topic_text(_, Text), Text).
shown('attack_paths.pl', place_text(_, Text), Text).
shown('attack_paths.pl', step_text(_, _, _, Text, _), Text).
shown('analyzer.pl', kind_text(_, Text), Text).
shown('target_probe.pl', failure_reason(_, Text), Text) :- string(Text).
shown('analyze_nginx.pl', error(_, Text), Text) :- string(Text).
shown('analyze_nginx.pl', wanted(_, Text, _), Text).
shown('analyze_headers.pl', weak_source(_, _, Title, Detail), Text) :- member(Text, [Title, Detail]).
shown(File, issue(_, _, Title, Detail), Text) :- sub_atom(File, 0, _, _, analyze_), member(Text, [Title, Detail]), string(Text).
shown(File, Variable = Text, Text) :- sub_atom(File, 0, _, _, analyze_), var(Variable), string(Text), sub_string(Text, _, _, _, " ").

meta_text(Meta, Text) :- is_dict(Meta), member(Key, [title, description]), get_dict(Key, Meta, Text).

translated(Key, Text) :- ro_pages:ro(Key, Text).
translated(Key, Text) :- ro_knowledge:ro(Key, Text).

untranslated(Missing) :-
    used(Used),
    findall(Key, ( member(Key, Used), \+ translated(Key, _) ), Missing).

:- begin_tests(translations).

test(nothing_missing) :- untranslated(Missing), assertion(Missing == []).
test(nothing_unused) :-
    used(Used),
    findall(Key, ( translated(Key, _), \+ memberchk(Key, Used) ), Unused),
    assertion(Unused == []).
test(no_duplicates) :-
    findall(Key, translated(Key, _), Keys), msort(Keys, Sorted), sort(Keys, Unique),
    ( append(_, [K, K|_], Sorted) -> true ; K = none ),
    assertion(K-Sorted == none-Unique).
test(same_placeholders) :-
    forall(translated(Key, Text),
           ( placeholders(Key, N), placeholders(Text, M), assertion(Key-N == Key-M) )).
test(correct_letters) :-                       % comma below, not the look-alike cedilla
    findall(Text, ( translated(_, Text), member(Letter, ['ş', 'ţ', 'Ş', 'Ţ']), once(sub_atom(Text, _, _, _, Letter)) ), Wrong),
    assertion(Wrong == []).
test(counting, [cleanup(set_language(en))]) :-
    set_language(ro),
    findall(T, ( member(N, [0, 1, 2, 19, 20, 45, 100, 101, 119, 120]), counted(N, rule, T) ), Texts),
    assertion(Texts == ["0 reguli", "1 regulă", "2 reguli", "19 reguli", "20 de reguli", "45 de reguli",
                        "100 de reguli", "101 reguli", "119 reguli", "120 de reguli"]).
test(code_is_never_translated, [cleanup(set_language(en))]) :-
    forall(( snippet(Id, _, _, English), string(English) ),
           (   set_language(ro), snippet(Id, _, _, Local), set_language(en),
               without_comments(English, A), without_comments(Local, B), assertion(Id-A == Id-B) )).

placeholders(Text, Count) :- aggregate_all(count, sub_atom(Text, _, _, _, '~w'), Count).

without_comments(Code, Lines) :-
    split_string(Code, "\n", "", Lines0),
    maplist([L, H]>>( sub_string(L, B, 2, _, "# ") -> sub_string(L, 0, B, _, H) ; H = L ), Lines0, Lines).

:- end_tests(translations).

/* ---- Romanian pages ---- */

body(reply(_, Text), Body) :- once(( sub_string(Text, _, _, After, "\r\n\r\n"), sub_string(Text, _, After, 0, Body) )).
dom(Reply, DOM) :-
    body(Reply, Body),
    setup_call_cleanup(open_string(Body, In), load_html(stream(In), DOM, [syntax_errors(quiet)]), close(In)).

page('/').
page('/audit').
page('/analyze').
page('/rules').
page('/console').
page('/console?q=risk(critical%2CId)%2Ctitle(Id%2CT)').
page('/console?q=halt').
page('/compare').
page('/compare?before=1VqqpVZZVaqmmlVam&after=1Q').
page('/how-it-works').
page('/api').
page('/login').
page('/r/1').
page(Path) :- sample_profile(_, _, Facts), facts_code(Facts, Code), atom_concat('/r/', Code, Path).
page(Path) :- rule(Id, _, _, _), atom_concat('/rules/', Id, Path).

:- begin_tests(romanian_pages, [setup(start), cleanup(( stop, set_language(en) ))]).

%   A text node that is still one of the English texts was not translated.
test(no_english_left, [setup(english(English)), forall(page(Path))]) :-
    atom_concat('/ro', Path, Local),
    get(Local, [], Reply), Reply = reply(Status, _),
    assertion(Path-Status == Path-200),
    dom(Reply, DOM),
    assertion(xpath(DOM, //html(@lang=ro), _)),
    english_texts(DOM, English, Left),
    assertion(Path-Left == Path-[]).
test(the_search_finds_english, [setup(english(English)), forall(member(Path-Least, ['/'-30, '/audit'-100, '/r/1VqqpVZZVaqmmlVam'-150]))]) :-
    get(Path, [], Reply), dom(Reply, DOM), english_texts(DOM, English, Found), length(Found, Count),
    assertion(( Path = _, Count >= Least )).
test(links_stay_romanian) :-
    forall(member(Path, ['/ro/', '/ro/audit', '/ro/rules', '/ro/console', '/ro/api', '/ro/compare', '/ro/analyze', '/ro/how-it-works',
                         '/ro/rules/missing_hsts', '/ro/r/1VqqpVZZVaqmmlVam', '/ro/nope']),
           ( get(Path, [], Reply), dom(Reply, DOM),
             findall(Href,
                     ( ( xpath(DOM, //a, element(_, As, _)), memberchk(href=Href, As) ; xpath(DOM, //form, element(_, As, _)), memberchk(action=Href, As) ),
                       sub_atom(Href, 0, 1, _, /), \+ memberchk(hreflang=_, As), \+ sub_atom(Href, 0, _, _, '/ro/'), Href \== '/api/openapi.json' ),
                     Wrong),
             assertion(Path-Wrong == Path-[]) )).
test(links_work) :-
    findall(Href, ( member(Path, ['/ro/', '/ro/audit', '/ro/rules', '/ro/r/1VqqpVZZVaqmmlVam', '/ro/console']), get(Path, [], Reply), dom(Reply, DOM),
                    xpath(DOM, //a(@href), Href), sub_atom(Href, 0, 1, _, /) ), Links0),
    sort(Links0, Links),
    forall(member(Link, Links), ( get(Link, [], reply(Status, _)), assertion(Link-Status == Link-200) )).
test(languages_point_at_each_other) :-
    get('/rules', [], En), get('/ro/rules', [], Ro),
    forall(member(Reply, [En, Ro]),
           ( assertion(reply_contains(Reply, "hreflang=\"en\" href=\"https://prolog.micutu.com/rules\"")),
             assertion(reply_contains(Reply, "hreflang=\"ro\" href=\"https://prolog.micutu.com/ro/rules\"")),
             assertion(reply_contains(Reply, "hreflang=\"x-default\" href=\"https://prolog.micutu.com/rules\"")) )),
    assertion(reply_contains(En, "rel=\"canonical\" href=\"https://prolog.micutu.com/rules\"")),
    assertion(reply_contains(Ro, "rel=\"canonical\" href=\"https://prolog.micutu.com/ro/rules\"")).
test(switch_keeps_the_query) :-
    get('/compare?before=1Q&after=%22%3E%3Cb%3E', [], Reply),
    assertion(reply_contains(Reply, "href=\"/ro/compare?before=1Q&amp;after=%22%3E%3Cb%3E\"")).
test(form_stays_romanian) :-
    post_form('/ro/results', [public_app=true], [], Reply), Reply = reply(303, _),
    assertion(reply_contains(Reply, "/ro/r/1")),
    get('/ro/sessions', [], Login), assertion(reply_contains(Login, "/ro/login")).
test(language_does_not_leak_between_requests) :-
    forall(between(1, 12, _), ( get('/ro/rules', [], Ro), assertion(reply_contains(Ro, "lang=\"ro\"")),
                                get('/rules', [], En), assertion(reply_contains(En, "<html lang=\"en\"")) )).
test(only_pages_have_a_prefix, [forall(member(Path, ['/ro/api/v1/rules', '/ro/public/js/app.js', '/ro/ro/audit', '/ro/healthz', '/ro/sitemap.xml',
                                                     '/ro/exports/x.json', '/ro/robots.txt', '/ro/.well-known/security.txt', '/rox', '/ro/../.env']))]) :-
    get(Path, [], reply(Status, _)), assertion(Path-Status == Path-404).
test(short_address) :- get('/ro', [], Reply), Reply = reply(301, _), assertion(reply_contains(Reply, "/ro/")).
test(foreign_posts_are_refused) :-
    post_form('/ro/login', [username=admin, password=x], ["Origin: https://evil.example"], reply(Status, _)), assertion(Status == 403).
test(api_language) :-
    post_json('/api/v1/audit?lang=ro', _{facts:_{debug_mode_enabled:true, public_app:true}}, [], Ro),
    assertion(reply_contains(Ro, "Modul de depanare")), assertion(reply_contains(Ro, "/ro/r/")),
    post_json('/api/v1/audit', _{facts:_{debug_mode_enabled:true, public_app:true}}, [], En),
    assertion(reply_contains(En, "Debug mode")), assertion(\+ reply_contains(En, "/ro/r/")).
test(analyzer) :-
    post_form('/ro/analyze', [kind=sshd, text='PermitRootLogin yes'], [], Reply), dom(Reply, DOM),
    english(English),
    english_texts(DOM, English, Left),
    assertion(Left == []).

english_texts(DOM, English, Texts) :-
    findall(Text,
            ( ( sub_term(element(Tag, _, Content), DOM), Tag \== code, member(Text0, Content), atom(Text0)
              ; sub_term(element(_, As, _), DOM), member(Name=Text0, As), memberchk(Name, [placeholder, 'aria-label', alt, content, 'data-confirm']) ),
              normalize_space(atom(Text), Text0), get_assoc(Text, English, _) ),
            Texts).

english(English) :-
    findall(Key-true, ( translated(Key, Text), Key \== Text ), Pairs0),
    sort(Pairs0, Pairs),
    list_to_assoc(Pairs, English).

:- end_tests(romanian_pages).
