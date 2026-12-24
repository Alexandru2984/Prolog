:- module(page_report, [report_handler/1, compare_page/1, badge_handler/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/http_parameters)).
:- use_module(library(http/http_json)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(html_layout).
:- use_module(views).
:- use_module(facts).
:- use_module(auth).
:- use_module(rules).
:- use_module(scoring).
:- use_module(explanations).
:- use_module(audit_engine).
:- use_module(permalink).
:- use_module(export).

%!  report_handler(+Request)
%
%   /r/CODE, /r/CODE.json and /r/CODE.md

report_handler(Request) :-
    memberchk(path(Path), Request),
    atom_concat('/r/', Name, Path),
    report_format(Name, Code, Format),
    code_facts(Code, Facts),
    !,
    audit(Facts, Result),
    send_report(Format, Code, Result).
report_handler(Request) :-
    memberchk(path(Path), Request),
    throw(http_reply(not_found(Path))).

report_format(Name, Code, json) :- atom_concat(Code, '.json', Name), !.
report_format(Name, Code, markdown) :- atom_concat(Code, '.md', Name), !.
report_format(Code, Code, html).

send_report(json, Code, Result) :-
    result_jsonable(Result, Json),
    format('Content-Disposition: attachment; filename="prolog-security-~w.json"~n', [Code]),
    reply_json_dict(Json).
send_report(markdown, Code, Result) :-
    audit_markdown(Result, Markdown),
    format('Content-Disposition: attachment; filename="prolog-security-~w.md"~nContent-type: text/markdown; charset=UTF-8~n~n~s', [Code, Markdown]).
send_report(html, Code, R) :-
    format(string(Path), "/r/~w", [Code]),
    format(string(Title), "Report: ~w of 100", [R.score]),
    length(R.findings, Count),
    reply_page(_{title:Title, path:Path, index:false,
                 description:"A shared security audit with findings, proof, and a fix order."},
    [
        div([class('report-head'), 'data-report'(''), 'data-code'(Code), 'data-score'(R.score)], [
            div([h1(\headline(R, Count)), p(class(soft), 'The address of this page holds the answers. Anyone you send it to sees the same report.')]),
            \score_block(R)
        ]),
        \actions(Code),
        \save_form(Code),
        section(class(section), [h2('Findings'), \findings(R)]),
        \ways_in(R.attack_paths),
        \fix_order(R.plan, R.score),
        \open_questions(R.questions, Code)
    ]).

headline(R, 0) --> { R.answered =:= 0 }, !, html('Nothing answered yet').
headline(R, 0) --> { R.questions == [] }, !, html('No rule found a problem').
headline(_, 0) --> !, html('No problem in what you answered').
headline(R, Count) -->
    { R.attack_paths = [_|_] }, !,
    { plural(Count, finding, findings, Noun) },
    html([Count, ' ', Noun, ', and they chain together']).
headline(_, Count) -->
    { plural(Count, finding, findings, Noun) },
    html([Count, ' ', Noun, ' to look at']).

plural(1, One, _, One) :- !.
plural(_, _, Many, Many).

actions(Code) -->
    { format(atom(Edit), '/audit?code=~w', [Code]), format(atom(Compare), '/compare?before=~w', [Code]),
      format(atom(Md), '/r/~w.md', [Code]), format(atom(Json), '/r/~w.json', [Code]),
      format(atom(Ask), '/console?code=~w', [Code]), format(atom(Badge), '/badge/~w.svg', [Code]),
      site_origin(Origin),
      format(string(Embed), "[![Security self-check](~w/badge/~w.svg)](~w/r/~w)", [Origin, Code, Origin, Code]) },
    html([
        div(class('row toolbar no-print'), [
            button([class([button, small]), type(button), 'data-copy'(''), hidden(hidden)], 'Copy link'),
            a([class([button, quiet, small]), href(Edit)], 'Change answers'),
            a([class([button, quiet, small]), href(Compare)], 'Compare'),
            a([class([button, quiet, small]), href(Ask)], 'Query in Prolog'),
            a(href(Md), 'Markdown'),
            a(href(Json), 'JSON'),
            button([class('plain-button'), type(button), 'data-print'(''), hidden(hidden)], 'Print')
        ]),
        details(class('toolbar no-print'), [
            summary('Badge for a README'),
            div(class(stack), [
                p(img([src(Badge), alt('Security self-check badge'), height(20)])),
                \snippet_block(_{place:'Markdown', code:Embed, scope:badge}),
                p(class(soft), 'The badge shows a self-assessment. It proves nothing to others about your server.')
            ])
        ])
    ]).

save_form(Code) -->
    { is_admin }, !,
    html(form([class('row toolbar no-print'), method(post), action('/sessions/save')], [
        input([type(hidden), name(code), value(Code)]),
        label([for(label), class('visually-hidden')], 'Report name'),
        div(input([type(text), id(label), name(label), maxlength(80), placeholder('Name, such as web-01 weekly'), required(required)])),
        button([class([button, small]), type(submit)], 'Save report')
    ])).
save_form(_) --> [].

findings(R) --> { R.findings == [], R.answered =:= 0 }, !,
    html(p(['There are no answers to judge. ', a(href('/audit'), 'Start the audit'), '.'])).
findings(R) --> { R.findings == [] }, !,
    html(p('Your answers do not trigger any rule.')).
findings(R) --> html(div(class([listing, punched]), \finding_rows(R.findings))).

ways_in([]) --> [].
ways_in(Paths) -->
    { findall(Goal-Label, ( member(P, Paths), get_dict(goal, P, Goal), get_dict(goal_label, P, Label) ), All),
      list_to_set(All, Goals) },
    html(section(class(section), [
        h2('Ways in'),
        p('These are moves your answers allow, one after another. Breaking any link stops that route.'),
        div(class(paths), \sequence(goal_paths(Paths), Goals))
    ])).

goal_paths(Paths, Goal-Label) -->
    { findall(P, ( member(P, Paths), get_dict(goal, P, Goal) ), Mine) },
    html(div(class(stack), [h3(Label), \sequence(attack_path, Mine)])).

fix_order([], _) --> [].
fix_order(Plan, Score) -->
    html(section(class(section), [
        h2('Fix in this order'),
        p(['The most serious risk goes first; between equals, the fix that wins back more. You start at ', Score, '.']),
        div(class(listing), ol(class([rows, plan]), \sequence(plan_step, Plan)))
    ])).

plan_step(Step) -->
    html(li([span(Step.text), span(class(after), Step.score_after),
             span(class(soft), ['Resolves ', \sequence(resolved, comma, Step.resolves), '.'])])).

resolved(Id) --> { risk_title(Id, Title), atom_concat('/rules/', Id, Href) }, html(a(href(Href), Title)).
comma --> html(', ').

open_questions([], _) --> [].
open_questions(Questions, Code) -->
    { length(Questions, Count), length(First, 8),
      ( append(First, _, Questions) -> Shown = First ; Shown = Questions ),
      plural(Count, question, questions, Noun) },
    html(section(class('section no-print'), [
        h2('Still unanswered'),
        p(['There are ', Count, ' ', Noun, ' that could reveal more. These matter most:']),
        div(class(listing), ul(class(rows), \sequence(open_question(Code), Shown)))
    ])).

open_question(Code, Q) -->
    { format(atom(Href), '/audit?code=~w#~w', [Code, Q.fact]) },
    html(li([a(href(Href), Q.label), ' ', span(class(soft), ['could reveal a ', Q.severity, ' risk'])])).

/* ---- Compare ---- */

compare_page(Request) :-
    http_parameters(Request, [before(Before0, [default('')]), after(After0, [default('')])]),
    code_from_input(Before0, Before),
    code_from_input(After0, After),
    reply_page(_{title:"Compare two reports", path:"/compare",
                 description:"Put two security reports side by side: what was fixed, what is new, and what is still open."},
    [
        div(class(intro), [h1('Compare two reports'), p('Paste the address or the code of an earlier report and of a newer one.')]),
        form([class('two even section'), method(get), action('/compare')], [
            div(class(field), [label(for(before), 'Earlier report'), input([type(text), id(before), name(before), value(Before0), maxlength(200)])]),
            div(class(field), [label(for(after), 'Newer report'), input([type(text), id(after), name(after), value(After0), maxlength(200)])]),
            div(button([class(button), type(submit)], 'Compare'))
        ]),
        \comparison(Before, After, Before0, After0),
        section([class(section), 'data-history'(''), hidden(hidden)], [
            h2('Reports you opened on this device'),
            p(class(soft), 'This list is kept in your browser only.'),
            div(class(listing), ul([class(rows), 'data-history-list'('')], [])),
            p(button([class('plain-button'), type(button), 'data-history-clear'('')], 'Clear the list'))
        ])
    ]).

code_from_input(Text, Code) :-
    split_string(Text, "/", " ", Parts),
    last(Parts, Last),
    split_string(Last, "?#.", "", [CodeText|_]),
    atom_string(Atom, CodeText),
    ( code_facts(Atom, _) -> Code = Atom ; Code = none ).

comparison(Before, After, _, _) -->
    { Before \== none, After \== none }, !,
    { code_facts(Before, F1), code_facts(After, F2), audit(F1, R1), audit(F2, R2),
      findall(I, member(risk(_, I), R1.risks), Ids1), findall(I, member(risk(_, I), R2.risks), Ids2),
      subtract(Ids1, Ids2, Fixed), subtract(Ids2, Ids1, New), intersection(Ids1, Ids2, Open),
      Change is R2.score - R1.score,
      ( Change > 0 -> format(atom(Summary), 'Up ~w points', [Change])
      ; Change < 0 -> D is -Change, format(atom(Summary), 'Down ~w points', [D])
      ; Summary = 'The score did not change' ),
      findall(changed(Label, V1, V2),
              ( known_fact(N, Label), answer(N, F1, V1), answer(N, F2, V2), V1 \== V2 ), Changed) },
    html([
        section(class(section), [h2(Summary), div(class('two even section'), [\side('Earlier', Before, R1), \side('Newer', After, R2)])]),
        \change_list('Fixed', 'Nothing was fixed between these two.', Fixed),
        \change_list('New', 'No new findings.', New),
        \change_list('Still open', 'Nothing is left open.', Open),
        \changed_answers(Changed)
    ]).
comparison(_, _, '', '') --> !, [].
comparison(none, _, _, _) --> !, html(p(class('note bad section'), 'The earlier report was not recognised. Its address looks like /r/1VqqpV.')).
comparison(_, none, _, '') --> !, html(p(class('note section'), 'Now add the newer report.')).
comparison(_, none, _, _) --> html(p(class('note bad section'), 'The newer report was not recognised. Its address looks like /r/1VqqpV.')).

answer(Name, Facts, Answer) :-
    Fact =.. [Name, Value],
    ( memberchk(Fact, Facts) -> yes_no(Value, Answer) ; Answer = 'not sure' ).

side(Label, Code, R) -->
    { atom_concat('/r/', Code, Href) },
    html(div(class(stack), [h3(a(href(Href), Label)), \score_block(R)])).

change_list(Title, Empty, Ids) -->
    html(section(class(section), [h2(Title), \change_rows(Ids, Empty)])).
change_rows([], Empty) --> !, html(p(class(soft), Empty)).
change_rows(Ids, _) --> html(div(class(listing), ul(class(rows), \sequence(change_row, Ids)))).
change_row(Id) -->
    { risk_title(Id, Title), once(rule(Id, Severity, _, _)), atom_concat('/rules/', Id, Href) },
    html(li(class(headline), [a(href(Href), Title), \severity(Severity)])).

changed_answers([]) --> [].
changed_answers(Changed) -->
    html(section(class(section), [
        h2('Changed answers'),
        div(class([listing, 'table-wrap']), table([
            thead(tr([th('Question'), th('Earlier'), th('Newer')])),
            tbody(\sequence(changed_row, Changed))
        ]))
    ])).
changed_row(changed(Label, Before, After)) --> html(tr([td(Label), td(Before), td(After)])).

/* ---- Badge ---- */

badge_handler(Request) :-
    memberchk(path(Path), Request),
    atom_concat('/badge/', File, Path),
    atom_concat(Code, '.svg', File),
    code_facts(Code, Facts),
    !,
    score_of(Facts, Score),
    posture_for_score(Score, Posture),
    badge_colour(Posture, Colour),
    format('Cache-Control: public, max-age=86400~nContent-type: image/svg+xml; charset=UTF-8~n~n'),
    format('<svg xmlns="http://www.w3.org/2000/svg" width="182" height="20" role="img" aria-label="Security self-check: ~w of 100"><title>Security self-check: ~w of 100</title><rect width="182" height="20" rx="3" fill="#1b2a24"/><path d="M124 0h55a3 3 0 0 1 3 3v14a3 3 0 0 1-3 3h-55z" fill="~w"/><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="8" y="14">Security self-check</text><text x="153" y="14" text-anchor="middle">~w/100</text></g></svg>~n',
           [Score, Score, Colour, Score]).
badge_handler(Request) :-
    memberchk(path(Path), Request),
    throw(http_reply(not_found(Path))).

badge_colour(strong, '#1d6f43').
badge_colour(good, '#3f6655').
badge_colour(needs_attention, '#7a5c00').
badge_colour(weak, '#a84a06').
badge_colour(critical, '#b01f2e').
