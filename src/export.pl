:- module(export, [
    audit_json_atom/2,
    audit_markdown/2,
    result_jsonable/2
]).

:- use_module(library(http/json)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout, [posture_label/2]).
:- use_module(views, [yes_no/2]).
:- use_module(recommendations).

audit_json_atom(Result, Atom) :-
    result_jsonable(Result, JSONable),
    with_output_to(atom(Atom), json_write_dict(current_output, JSONable, [width(80)])).

%!  audit_markdown(+Result, -Markdown:string) is det.
%
%   A runbook: findings with their reasons, then the fixes in order, with code.

audit_markdown(R, Markdown) :-
    with_output_to(string(Markdown), (
        heading('#', 'Security report'),
        posture_label(R.posture, Posture),
        paragraph('Score: **~w of 100** (~w)', [R.score, Posture]),
        paragraph('Answered ~w of ~w. At worst, the unanswered ones bring the score down to ~w.',
                  [R.answered, n(R.total, question), R.worst_score]),
        heading('##', 'Findings'),
        ( R.findings == [] -> paragraph('No rule fired.', []) ; forall(member(F, R.findings), finding_markdown(F)) ),
        ( R.attack_paths == [] -> true
        ; heading('##', 'Ways in'), forall(member(P, R.attack_paths), path_markdown(P)), nl ),
        heading('##', 'Recommendations'),
        forall(nth1(N, R.plan, Step), step_markdown(N, Step))
    )).

heading(Marks, English) :- tr(English, Text), format('~w ~w~n~n', [Marks, Text]).
paragraph(Format, Arguments) :- tr(Format, Arguments, Text), format('~w~n~n', [Text]).

finding_markdown(F) :-
    tr(F.severity, Severity),
    format('### ~w (~w)~n~n~w ~w~n~n', [F.title, Severity, F.explanation, F.why]),
    paragraph('Because:', []),
    forall(member(P, F.proof), ( yes_no(P.value, A), format('- ~w: ~w~n', [P.label, A]) )),
    nl.

path_markdown(P) :-
    findall(L, ( member(S, P.steps), get_dict(label, S, L) ), Labels),
    tr('; then ', Then),
    atomic_list_concat(Labels, Then, Text),
    format('- **~w**: ~w~n', [P.goal_label, Text]).

step_markdown(N, Step) :-
    format('~w. ~w ', [N, Step.text]),
    paragraph('Score after: ~w.', [Step.score_after]),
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
