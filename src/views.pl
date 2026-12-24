:- module(views, [
    score_block//1,
    score_scale//2,
    finding_rows//1,
    attack_path//1,
    snippet_block//1,
    fact_value//1,
    yes_no/2
]).

/** <module> Pieces shared by several pages */

:- use_module(library(http/html_write)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(recommendations).
:- use_module(attack_paths).

yes_no(true, Text) :- tr(yes, Text).
yes_no(false, Text) :- tr(no, Text).

%!  score_block(+Result)//

score_block(R) -->
    { posture_label(R.posture, Posture) },
    html(div(class(score), [
        div(class('score-line'), [
            span(class('score-number'), R.score),
            span(class('score-of'), t('of 100')),
            span(class('score-word'), Posture)
        ]),
        \score_scale(R.score, R.worst_score),
        \certainty(R)
    ])).

%   The solid part is certain; the pale part depends on unanswered questions.
score_scale(Score, Worst) -->
    { Unsure is Score - Worst,
      tr('Score ~w of 100, at worst ~w', [Score, Worst], Label) },
    html(svg([class(scale), viewBox('0 0 100 8'), preserveAspectRatio(none), role(img), 'aria-label'(Label)], [
        rect([class(track), width(100), height(8)], []),
        rect([class(sure), width(Worst), height(8)], []),
        rect([class(unsure), x(Worst), width(Unsure), height(8)], []),
        line([class(tick), x1(25), x2(25), y1(0), y2(8)], []),
        line([class(tick), x1(50), x2(50), y1(0), y2(8)], []),
        line([class(tick), x1(75), x2(75), y1(0), y2(8)], []),
        line([class(tick), x1(90), x2(90), y1(0), y2(8)], [])
    ])).

certainty(R) -->
    { R.worst_score < R.score }, !,
    html(p(class(soft), t('You answered ~w of ~w. The rest could bring the score down to ~w.', [R.answered, n(R.total, question), R.worst_score]))).
certainty(R) -->
    { R.answered =:= R.total }, !,
    html(p(class(soft), t('Based on all ~w.', [n(R.total, answer)]))).
certainty(R) -->
    html(p(class(soft), t('Based on ~w of ~w. The rest cannot lower it.', [R.answered, n(R.total, answer)]))).

%!  finding_rows(+Findings)//
%
%   Each finding opens to its proof and its fix.  Serious ones start open only
%   when there are few, so a bad result is still easy to scan.

finding_rows(Findings) -->
    { length(Findings, Count) },
    html(ol([class([rows, findings]), start(1)], \sequence(finding(Count), Findings))).

finding(Count, F) -->
    { ( Count =< 3 -> Open = [open(open)] ; Open = [] ),
      atom_concat('/rules/', F.id, Href) },
    html(li([class(finding), id(F.id)], details(Open, [
        summary([span(class(name), F.title), \severity(F.severity)]),
        div(class(more), [
            p(F.why),
            \proof(F),
            \fix(F),
            p(a(href(page(Href)), t('Read more about this rule')))
        ])
    ]))).

proof(F) -->
    html(dl(class(proof), [
        dt([F.id, ', ', t(because)]),
        \sequence(premise, F.proof),
        \covered(F.covers)
    ])).

premise(P) -->
    { yes_no(P.value, Answer) },
    html(dd([P.label, ': ', strong(Answer)])).

covered([]) --> [].
covered([General|_]) --> { atom_concat('/rules/', General, Href) },
    html(dd([t('also covers'), ' ', a(href(page(Href)), General)])).

fix(F) -->
    { effort_text(F.effort, Effort) },
    html(p([strong(t('Fix:')), ' ', F.fix, ' ', span(class(soft), Effort)])),
    snippet_for(F.action, F.id).

effort_text(small, Text) :- tr('A small change.', Text).
effort_text(medium, Text) :- tr('Plan some time for it.', Text).
effort_text(large, Text) :- tr('A project of its own.', Text).

snippet_for(Action, Scope) -->
    { snippet(Action, _, Place, Code), ! },
    snippet_block(_{place:Place, code:Code, scope:Scope}).
snippet_for(_, _) --> [].

snippet_block(S) -->
    { atom_concat('code-', S.scope, Id) },
    html(figure(class(snippet), [
        figcaption([span(S.place),
                    button([class('plain-button'), type(button), 'data-copy-from'(Id), hidden(hidden)], t('Copy'))]),
        pre(code(id(Id), S.code))
    ])).

%!  attack_path(+Path)//

attack_path(Path) -->
    { place(internet, Start) },
    html(ol(class(path), [
        li(span(class(reach), Start)),
        \sequence(attack_move, Path.steps)
    ])).

attack_move(Step) -->
    html(li([span(class(how), Step.label), span(class(reach), Step.reaches_label)])).

fact_value(Value) --> { yes_no(Value, Text) }, html(strong(Text)).
