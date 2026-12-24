:- module(export, [
    audit_json_atom/2,
    audit_markdown/2,
    result_jsonable/2
]).

:- use_module(library(http/json)).
:- use_module(library(lists)).
:- use_module(html_layout, [posture_label/2]).
:- use_module(recommendations).

audit_json_atom(Result, Atom) :-
    result_jsonable(Result, JSONable),
    with_output_to(atom(Atom), json_write_dict(current_output, JSONable, [width(80)])).

%!  audit_markdown(+Result, -Markdown:string) is det.
%
%   A runbook: findings with their reasons, then the fixes in order, with code.

audit_markdown(R, Markdown) :-
    with_output_to(string(Markdown), (
        format('# Security report~n~n'),
        posture_label(R.posture, Posture),
        format('Score: **~w of 100** (~w)~n~n', [R.score, Posture]),
        format('Answered ~w of ~w questions. At worst, the unanswered ones bring the score down to ~w.~n~n',
               [R.answered, R.total, R.worst_score]),
        format('## Findings~n~n'),
        ( R.findings == [] -> format('No rule fired.~n~n') ; forall(member(F, R.findings), finding_markdown(F)) ),
        ( R.attack_paths == [] -> true
        ; format('## Ways in~n~n'), forall(member(P, R.attack_paths), path_markdown(P)), nl ),
        format('## Recommendations~n~n'),
        forall(nth1(N, R.plan, Step), step_markdown(N, Step))
    )).

finding_markdown(F) :-
    format('### ~w (~w)~n~n~w ~w~n~nBecause:~n~n', [F.title, F.severity, F.explanation, F.why]),
    forall(member(P, F.proof), ( ( P.value == true -> A = yes ; A = no ), format('- ~w: ~w~n', [P.label, A]) )),
    nl.

path_markdown(P) :-
    findall(L, ( member(S, P.steps), get_dict(label, S, L) ), Labels),
    atomic_list_concat(Labels, '; then ', Text),
    format('- **~w**: ~w~n', [P.goal_label, Text]).

step_markdown(N, Step) :-
    format('~w. ~w Score after: ~w.~n~n', [N, Step.text, Step.score_after]),
    (   snippet(Step.action, Language, Place, Code)
    ->  split_string(Code, "\n", "", Lines),
        format('   ~w:~n~n   ```~w~n', [Place, Language]),
        forall(member(L, Lines), format('   ~w~n', [L])),
        format('   ```~n~n')
    ;   true
    ).

result_jsonable(Result, JSONable) :-
    risks_json(Result.risks, RiskDicts),
    facts_json(Result.facts, FactDicts),
    JSONable = Result.put(_{
        risks: RiskDicts,
        facts: FactDicts
    }).

risks_json([], []).
risks_json([risk(S, Id)|Rest], [_{severity:S, id:Id}|Out]) :-
    risks_json(Rest, Out).

facts_json([], []).
facts_json([Fact|Rest], [_{name:Name, value:Value}|Out]) :-
    Fact =.. [Name, Value],
    facts_json(Rest, Out).
