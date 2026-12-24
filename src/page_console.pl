:- module(page_console, [console_page/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/http_parameters)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(library(uri)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(request_guard).
:- use_module(rate_limit).
:- use_module(facts).
:- use_module(permalink).
:- use_module(console).

console_page(Request) :-
    http_parameters(Request, [q(Query, [default('')]), code(Code0, [default('')])]),
    (   Code0 \== '', code_facts(Code0, Facts)
    ->  Code = Code0
    ;   sample_profile(weak_vps, _, Facts),
        facts_code(Facts, Code)
    ),
    (   Query == ''
    ->  Outcome = none
    ;   client_key(Request, Client),
        allow(console, Client, 40, 60)
    ->  run_query(Query, Facts, Outcome)
    ;   reply_problem(Request, 429, "That is a lot of queries. Wait a minute and try again.")
    ),
    findall(option(C, Label), ( sample_profile(_, Label, F), facts_code(F, C) ), Options0),
    (   memberchk(option(Code, _), Options0)
    ->  Options = Options0
    ;   Options = [option(Code, Mine)|Options0],
        tr('Your report', Mine)
    ),
    findall(U-M, console_predicate(U, M), Predicates),
    findall(E-M, console_example(E, M), Examples),
    reply_page(_{title:"Prolog console", nav:console, path:"/console",
                 description:"Query a security rule base in Prolog from your browser. Ask which fixes are small, which rules depend on HTTPS, or how an attacker reaches root."},
    [
        div(class(intro), [
            h1(t('Query the rule base')),
            p(t('The rules and the loaded audit are plain Prolog facts. Ask anything about them; variables start with a capital letter.'))
        ]),
        form([class('stack section'), method(get), action(page('/console'))], [
            div(class('console-line'), [
                label(for(q), '?-'),
                input([type(text), id(q), name(q), value(Query), maxlength(500), autocomplete(off), autocapitalize(off),
                       spellcheck(false), placeholder('risk(critical, Id), title(Id, Title)'), 'aria-label'(t('Prolog query'))])
            ]),
            div(class(row), [
                label(for(code), t('About')),
                select([id(code), name(code)], \sequence(audit_option(Code), Options)),
                button([class(button), type(submit)], t('Run the query'))
            ])
        ]),
        \outcome(Outcome),
        div(class('two section'), [
            section(class(stack), [
                h2(t('Try one of these')),
                div(class(listing), ul(class(rows), \sequence(example(Code), Examples)))
            ]),
            section(class(stack), [
                h2(t('What you can ask')),
                div(class([listing, 'table-wrap']), table(tbody(\sequence(predicate, Predicates)))),
                p(class(soft), [t('Also available:'), ' ', code(','), ' ', code(';'), ' ', code('\\+'), ' ', code('->'), ' ', code('='), ' ',
                                code('\\='), ' ', code(is), ' ', code('<'), ' ', code('>'), ' ', code('member/2'), ', ', code('length/2'), ', ',
                                code('sort/2'), ', ', code('findall/3'), '. ', t('Nothing else runs.')])
            ])
        ])
    ]).

audit_option(Current, option(Code, Label)) -->
    { ( Code == Current -> Extra = [selected(selected)] ; Extra = [] ) },
    html(option([value(Code)|Extra], Label)).

example(Code, Query-Meaning) -->
    { uri_query_components(Parameters, [q=Query, code=Code]), atom_concat('/console?', Parameters, Href) },
    html(li([a(href(page(Href)), code(Query)), p(class(soft), Meaning)])).

predicate(Usage-Meaning) --> html(tr([td(code(Usage)), td(Meaning)])).

outcome(none) --> [].
outcome(problem(Message)) --> html(p([class('note bad section'), role(alert)], Message)).
outcome(answers([], _)) --> !, html(p([class('note section'), role(status)], [strong('false.'), ' ', t('Nothing matches the query.')])).
outcome(answers([[]|_], _)) --> !, html(p([class('note section'), role(status)], strong('true.'))).
outcome(answers(Rows, More)) -->
    { Rows = [First|_], findall(N, member(N-_, First), Names), length(Rows, Count) },
    html(section([class('section stack'), role(status)], [
        h2(\answer_count(Count, More)),
        div(class([listing, 'table-wrap']), table([
            thead(tr(\sequence(heading, Names))),
            tbody(\sequence(answer_row, Rows))
        ]))
    ])).

answer_count(_, more) --> html(t('The first 50 answers')).
answer_count(1, complete) --> html(t('One answer')).
answer_count(N, complete) --> html(t('~w', [n(N, answer)])).

heading(Name) --> html(th(Name)).
answer_row(Row) --> html(tr(\sequence(cell, Row))).
cell(_-Value) --> html(td(code(Value))).
