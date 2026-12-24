:- module(page_analyze, [analyze_page/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/http_client), [http_read_data/3]).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(request_guard).
:- use_module(rate_limit).
:- use_module(facts).
:- use_module(views).
:- use_module(permalink).
:- use_module(analyzer).

analyze_page(Request) :-
    memberchk(method(post), Request),
    !,
    client_key(Request, Client),
    (   allow(analyze, Client, 30, 60)
    ->  true
    ;   reply_problem(Request, 429, "That is a lot of checks. Wait a minute and try again.")
    ),
    http_read_data(Request, Form, [form_data(mime)]),
    ( memberchk(kind=Kind0, Form), analyzer_kind(Kind0, _) -> Kind = Kind0 ; Kind = auto ),
    ( memberchk(text=Text0, Form) -> text_to_string(Text0, Text) ; Text = "" ),
    analyze(Kind, Text, Outcome),
    view(Kind, Text, Outcome).
analyze_page(_Request) :-
    view(auto, "", none).

view(Kind, Text, Outcome) :-
    reply_page(_{title:"Check a config file", nav:analyze, path:"/analyze",
                 description:"Paste sshd_config, an Nginx server block, HTTP response headers, or a Docker Compose file. See the security problems line by line, with fixes."},
    [
        div(class(intro), [
            h1(t('Check a config file')),
            p(t('Paste sshd_config, an Nginx configuration, response headers, or a Compose file. The text is read once and not kept. Remove passwords first anyway.'))
        ]),
        \outcome(Outcome, Text),
        form([class('stack section'), method(post), action(page('/analyze'))], [
            div(class(field), [
                label(for(text), t('Configuration')),
                textarea([id(text), name(text), spellcheck(false), autocomplete(off), autocapitalize(off), required(required),
                          maxlength(65536), placeholder('server {\n    listen 443 ssl;\n    ...')], Text)
            ]),
            div(class(row), [
                label(for(kind), t('Format')),
                select([id(kind), name(kind)], [\kind_option(Kind, auto-t('Detect it')), \kind_options(Kind)]),
                button([class(button), type(submit)], t('Check it')),
                label([hidden(hidden), class(soft)], [t('or open a file'), ' ', input([type(file), 'data-file'('')])])
            ])
        ]),
        section(class(section), [
            h2(t('Where to find the text')),
            div(class([listing, 'table-wrap']), table(tbody([
                tr([th(t('Response headers')), td(code('curl -sI https://example.com'))]),
                tr([th('Nginx'), td(code('sudo nginx -T'))]),
                tr([th(t('SSH server')), td(code('sudo sshd -T'))]),
                tr([th('Docker Compose'), td(code('docker compose config --no-interpolate'))])
            ])))
        ])
    ]).

kind_options(Kind) -->
    { findall(K-L, analyzer_kind(K, L), Kinds) },
    sequence(kind_option(Kind), Kinds).

kind_option(Current, Kind-Label) -->
    { ( Kind == Current -> Extra = [selected(selected)] ; Extra = [] ) },
    html(option([value(Kind)|Extra], Label)).

outcome(none, _) --> [].
outcome(problem(Message), _) --> html(p([class('note bad section'), role(alert)], Message)).
outcome(report(R), Text) -->
    { length(R.issues, Count), facts_code(R.facts, Code), length(R.facts, FactCount),
      format(atom(Href), '/audit?code=~w', [Code]),
      findall(L, ( member(I, R.issues), get_dict(line, I, L), L > 0 ), Marked) },
    html([
        section(class(section), [
            h2(\count(Count, R.label)),
            \issues(R.issues)
        ]),
        \proven(R.facts, FactCount, Href),
        section(class(section), [
            h2(t('Your text')),
            div([class([listing, source]), tabindex(0), role(region), 'aria-label'(t('Your text with line numbers'))], ol(\source_lines(Text, Marked)))
        ])
    ]).

count(0, Label) --> !, html(t('~w: nothing to report', [Label])).
count(N, Label) --> html(t('~w: ~w', [Label, n(N, problem)])).

issues([]) --> html(p(t('The checks for this format all passed. They cover common mistakes, not every possible one.'))).
issues(Issues) --> html(div(class([listing, punched]), ul(class(rows), \sequence(issue, Issues)))).

issue(I) -->
    html(li([
        div(class(headline), [strong(I.title), \severity(I.severity)]),
        p([\where(I.line), I.detail])
    ])).

where(0) --> [].
where(N) --> { atom_concat('#line-', N, Href) }, html([a(href(Href), t('Line ~w', [N])), '. ']).

proven([], _, _) --> [].
proven(Facts, Count, Href) -->
    html(section(class(section), [
        h2(t('The text answers ~w from the audit', [n(Count, question)])),
        div(class(listing), ul(class(rows), \sequence(proven_fact, Facts))),
        p(a([class(button), href(page(Href))], t('Continue with the audit')))
    ])).

proven_fact(Fact) -->
    { Fact =.. [Name, Value], known_fact(Name, Label) },
    html(li([Label, ': ', \fact_value(Value)])).

source_lines(Text, Marked) -->
    { split_string(Text, "\n", "\r", Lines0),
      length(First, 1500), ( append(First, _, Lines0) -> Lines = First ; Lines = Lines0 ),
      findall(line(N, L, Mark), ( nth1(N, Lines, L), ( memberchk(N, Marked) -> Mark = marked ; Mark = plain ) ), Numbered) },
    sequence(source_line, Numbered).

source_line(line(N, Line, Mark)) -->
    { atom_concat('line-', N, Id) },
    html(li([id(Id), class(Mark)], [span(N), span(Line)])).
