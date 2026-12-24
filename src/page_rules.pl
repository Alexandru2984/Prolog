:- module(page_rules, [rules_page/1, rule_page/1]).

:- use_module(library(http/html_write)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(views).
:- use_module(facts).
:- use_module(rules).
:- use_module(scoring).
:- use_module(explanations).
:- use_module(recommendations).
:- use_module(attack_paths).

rules_page(_Request) :-
    findall(Rank-Title-rule(Id, Severity, Topic, Title, Text),
            ( rule(Id, Severity, Topic, _), severity_rank(Severity, R), Rank is -R, risk_doc(Id, Title, Text, _, _) ),
            Keyed),
    sort(Keyed, Sorted),
    findall(Rule, member(_-_-Rule, Sorted), Rules),
    length(Rules, Count),
    findall(T-L, topic(T, L), Topics),
    tr("~w for servers and web apps: SSH, HTTPS, headers, databases, Docker, and backups. Each with premises, reasons, and a fix.", [n(Count, security_rule)], Description),
    reply_page(_{title:"Security rules", nav:rules, path:"/rules", description:Description},
    [
        div(class(intro), [
            h1(t('~w', [n(Count, security_rule)])),
            p(t('Everything the audit can conclude. Open a rule to see its premises, why it matters, and how to fix it.'))
        ]),
        form(['data-filter'(''), hidden(hidden), class('filter-row'), role(search)], [
            div(class(field), [label(for(find), t('Find a rule')), input([type(search), id(find), placeholder(t('cookie, docker, port 5432'))])]),
            div(class(field), [label(for(topic), t('Topic')), select(id(topic), [option(value(''), t('All topics')), \sequence(topic_option, Topics)])])
        ]),
        p([class('soft section'), 'data-count'(''), 'aria-live'(polite)], t('~w', [n(Count, rule)])),
        div(class([listing, punched]), ul(class(rows), \sequence(rule_row, Rules)))
    ]).

topic_option(Id-Label) --> html(option(value(Id), Label)).

rule_row(rule(Id, Severity, Topic, Title, Text)) -->
    { atom_concat('/rules/', Id, Href) },
    html(li('data-rule'(Topic), [
        div(class(headline), [a(href(page(Href)), strong(Title)), \severity(Severity)]),
        p(class(soft), Text)
    ])).

rule_page(Request) :-
    memberchk(path(Path), Request),
    atom_concat('/rules/', Id, Path),
    risk_doc(Id, Title, Explanation, Why, CWE),
    once(rule(Id, Severity, Topic, Conditions)),
    !,
    topic(Topic, TopicLabel),
    severity_penalty(Severity, Penalty),
    recommendation(Id, Action, Fix),
    findall(O-T, ( rule(O, _, Topic, _), O \== Id, risk_title(O, T) ), Related),
    findall(Label, ( attack_step(_, _, _, Label, Needs), member(C, Needs), memberchk(C, Conditions) ), Moves0),
    list_to_set(Moves0, Moves),
    clause_text(Id, Severity, Conditions, Source),
    site_origin(Origin),
    local_path(Path, LocalPath),
    language(Language),
    string_concat(Origin, LocalPath, Url),
    format(string(Description), "~w ~w", [Explanation, Fix]),
    atom_string(Path, PathString),
    reply_page(_{title:Title, nav:rules, path:PathString, description:Description,
                 data:_{'@context':"https://schema.org", '@type':"TechArticle", headline:Title,
                        description:Explanation, url:Url, inLanguage:Language,
                        isPartOf:_{'@type':"WebSite", name:"Prolog Security", url:Origin}}},
    [
        nav([class(crumbs), 'aria-label'(t('Breadcrumb'))], p([a(href(page('/rules')), t('Rules')), ' / ', TopicLabel])),
        div(class('intro stack'), [
            h1(Title),
            p([\severity(Severity), ' ', t('takes ~w off the score', [n(Penalty, point)])]),
            p([Explanation, ' ', Why])
        ]),
        div(class('two section'), [
            section(class(stack), [
                h2(t('How to fix it')),
                p(Fix),
                \rule_snippet(Action)
            ]),
            section(class(stack), [
                h2(t('When it fires')),
                ul(\sequence(condition, Conditions)),
                \snippet_block(_{place:t('The rule in Prolog'), code:Source, scope:source}),
                \weakness(CWE)
            ])
        ]),
        \moves(Moves),
        \related(Related)
    ]).
rule_page(Request) :-
    memberchk(path(Path), Request),
    throw(http_reply(not_found(Path))).

%   The clause as it stands in the rule base, written as Prolog would read it.
clause_text(Id, Severity, Conditions, Source) :-
    findall(L, ( member(C, Conditions), format(atom(L), '~q', [C]) ), Lines),
    atomic_list_concat(Lines, ',\n    ', Body),
    format(string(Source), "risk(~q, ~q) :-~n    ~w.", [Severity, Id, Body]).

condition(Condition) -->
    { Condition =.. [Name, Value], known_fact(Name, Label) },
    html(li([Label, ': ', \fact_value(Value)])).

rule_snippet(Action) -->
    { snippet(Action, _, Place, Code), ! },
    snippet_block(_{place:Place, code:Code, scope:fix}).
rule_snippet(_) --> [].

weakness(none) --> !, [].
weakness(CWE) -->
    { format(atom(Href), 'https://cwe.mitre.org/data/definitions/~w.html', [CWE]) },
    html(p([t('Catalogued as'), ' ', a([href(Href), rel(noopener)], ['CWE-', CWE]), '.'])).

moves([]) --> [].
moves(Moves) -->
    html(section(class('section stack'), [
        h2(t('What it opens up')),
        p(t('In the attack graph, the same facts allow these moves:')),
        ul(\sequence(move, Moves))
    ])).
move(Label) --> html(li(Label)).

related([]) --> [].
related(Related) --> html(section(class('section stack'), [h2(t('Related rules')), ul(\sequence(related_rule, Related))])).
related_rule(Id-Title) --> { atom_concat('/rules/', Id, Href) }, html(li(a(href(page(Href)), Title))).
