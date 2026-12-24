:- module(console, [run_query/3, console_predicate/2, console_example/2]).

/** <module> Read-only Prolog queries for visitors

Queries are never called as Prolog goals.  solve/2 is a small interpreter that
knows a fixed set of predicates and nothing else, so there is no goal, module
or option that reaches the file system, the network or the program itself.
What is left to bound is work: query length, inferences, time, answers and
term size.
*/

:- use_module(library(lists)).
:- use_module(library(time)).
:- use_module(library(solution_sequences)).
:- use_module(i18n).
:- use_module(facts).
:- use_module(rules).
:- use_module(scoring).
:- use_module(explanations).
:- use_module(recommendations).
:- use_module(attack_paths).
:- use_module(audit_engine).

max_query_chars(500).
max_answers(50).
max_inferences(300000).
max_seconds(2).
max_term_cells(1500).

%!  console_predicate(?Usage, ?Meaning)

console_predicate(Usage, Meaning) :- predicate_text(Usage, Meaning0), tr(Meaning0, Meaning).

predicate_text('fact(Name, Value)', 'An answer in the loaded audit.').
predicate_text('risk(Severity, Id)', 'A finding in the loaded audit.').
predicate_text('could_fire(Severity, Id)', 'A risk that depends on a question you have not answered.').
predicate_text('score(N)', 'The score of the loaded audit.').
predicate_text('rule(Id, Severity, Topic)', 'Any rule in the knowledge base.').
predicate_text('condition(Rule, Fact, Value)', 'One premise of a rule.').
predicate_text('supersedes(Specific, General)', 'The general rule stays silent when the specific one fires.').
predicate_text('fixes(Action, Rule)', 'The action that removes a risk.').
predicate_text('effort(Action, Size)', 'small, medium or large.').
predicate_text('penalty(Severity, Points)', 'Points a severity takes off the score.').
predicate_text('title(Rule, Text)', 'The rule in plain words.').
predicate_text('label(Fact, Text)', 'The fact in plain words.').
predicate_text('step(From, To, Id)', 'One move in the attack graph, possible or not.').
predicate_text('open_step(From, To, Id)', 'A move the loaded audit allows.').

console_example(Query, Meaning) :- example_text(Query, Meaning0), tr(Meaning0, Meaning).

example_text('risk(critical, Id), title(Id, Title)', 'Critical findings in this audit').
example_text('risk(S, Id), fixes(Action, Id), effort(Action, small)', 'Small jobs that remove a risk').
example_text('condition(Rule, https_enabled, V)', 'Rules that depend on HTTPS').
example_text('open_step(internet, X, How), open_step(X, root, Then)', 'Two moves from the internet to root').
example_text('findall(R, rule(R, critical, _), L), length(L, N)', 'How many critical rules exist').
example_text('rule(Id, S, _), \\+ risk(S, Id)', 'Rules this audit does not trigger').

%!  run_query(+Text, +Facts, -Outcome) is det.
%
%   Outcome is answers(ListOfBindings, more|complete) or problem(Message).
%   Each answer is a list of Name-ValueText pairs.

run_query(Text, Facts, Outcome) :-
    query_outcome(Text, Facts, Outcome0),
    ( Outcome0 = problem(Message0) -> tr(Message0, Message), Outcome = problem(Message) ; Outcome = Outcome0 ).

query_outcome(Text0, Facts, Outcome) :-
    text_to_string(Text0, Text1),
    tidy(Text1, Text),
    string_length(Text, Length),
    max_query_chars(Max),
    (   Length =:= 0
    ->  Outcome = problem("Type a query first.")
    ;   Length > Max
    ->  Outcome = problem("The query is longer than 500 characters.")
    ;   sub_string(Text, _, _, _, "{|")
    ->  Outcome = problem("Quasi quotations are not supported here.")
    ;   catch(term_string(Goal, Text, [variable_names(Names), module(console), syntax_errors(error)]),
              Error, true),
        (   nonvar(Error)
        ->  syntax_message(Error, Message),
            Outcome = problem(Message)
        ;   answer(Goal, Names, Facts, Outcome)
        )
    ).

%   People paste the prompt and the final stop.
tidy(Text0, Text) :-
    normalize_space(string(T1), Text0),
    ( string_concat("?-", T2, T1) -> true ; T2 = T1 ),
    split_string(T2, "", " ", [T3]),
    ( string_concat(T4, ".", T3) -> true ; T4 = T3 ),
    split_string(T4, "", " ", [Text]).

syntax_message(error(syntax_error(What), _), Message) :- !,
    ( atomic(What) -> atomic_list_concat(Words, '_', What), atomic_list_concat(Words, ' ', Plain) ; Plain = 'unreadable' ),
    tr("Syntax error: ~w.", [Plain], Message).
syntax_message(_, "The query could not be read.").

answer(Goal, Names, Facts, Outcome) :-
    max_answers(MaxAnswers),
    max_inferences(MaxInferences),
    max_seconds(MaxSeconds),
    Limit is MaxAnswers + 1,
    exclude_hidden(Names, Shown),
    catch(call_with_time_limit(MaxSeconds,
              call_with_inference_limit(
                  findall(Row, limit(Limit, ( solve(Goal, context(Facts, Names)), row(Shown, Row) )), Rows),
                  MaxInferences, Status)),
          Error, true),
    (   nonvar(Error)
    ->  error_message(Error, Message),
        Outcome = problem(Message)
    ;   Status == inference_limit_exceeded
    ->  Outcome = problem("The query needs too many steps. Make it more specific.")
    ;   length(Rows, Count),
        (   Count > MaxAnswers
        ->  length(First, MaxAnswers), append(First, _, Rows),
            Outcome = answers(First, more)
        ;   Outcome = answers(Rows, complete)
        )
    ).

exclude_hidden([], []).
exclude_hidden([Name=_|Rest], Out) :-
    sub_atom(Name, 0, 1, _, '_'), !,
    exclude_hidden(Rest, Out).
exclude_hidden([Pair|Rest], [Pair|Out]) :- exclude_hidden(Rest, Out).

row([], []).
row([Name=Value|Rest], [Name-Text|More]) :-
    format(string(Text), "~W", [Value, [quoted(true), max_depth(60), numbervars(true), spacing(next_argument)]]),
    row(Rest, More).

error_message(time_limit_exceeded, "The query took too long. Make it more specific.") :- !.
error_message(console(Message), Message) :- !.
error_message(error(resource_error(_), _), "The query needs too much memory.") :- !.
error_message(error(type_error(evaluable, What), _), Message) :- !,
    tr("~w cannot be calculated here.", [What], Message).
error_message(error(Formal, _), Message) :- !,
    functor(Formal, Kind, _),
    tr("Prolog reported: ~w.", [Kind], Message).
error_message(Error, _) :- throw(Error).

/* ---- The interpreter ---- */

solve(Goal, _) :- var(Goal), !, refuse("A variable cannot be used as a goal.", []).
solve((A, B), C) :- !, solve(A, C), solve(B, C).
solve((If -> Then ; Else), C) :- !, ( solve(If, C) -> solve(Then, C) ; solve(Else, C) ).
solve((A ; B), C) :- !, ( solve(A, C) ; solve(B, C) ).
solve((If -> Then), C) :- !, ( solve(If, C) -> solve(Then, C) ).
solve(\+ A, C) :- !, \+ solve(A, C).
solve(true, _) :- !.
solve(fail, _) :- !, fail.
solve(A = B, C) :- !, unify_with_occurs_check(A, B), bounded(C).
solve(A \= B, _) :- !, A \= B.
solve(A == B, _) :- !, A == B.
solve(A \== B, _) :- !, A \== B.
solve(A is E, _) :- !, value(E, A).
solve(A < B, _) :- !, value(A, X), value(B, Y), X < Y.
solve(A > B, _) :- !, value(A, X), value(B, Y), X > Y.
solve(A =< B, _) :- !, value(A, X), value(B, Y), X =< Y.
solve(A >= B, _) :- !, value(A, X), value(B, Y), X >= Y.
solve(A =:= B, _) :- !, value(A, X), value(B, Y), X =:= Y.
solve(member(X, L), C) :- !, proper(L), member(X, L), bounded(C).
solve(length(L, N), _) :- !, proper(L), length(L, N).
solve(sort(L, S), _) :- !, proper(L), sort(L, S).
solve(findall(T, G, L), C) :- !,
    max_term_cells(Max),
    findall(T, limit(Max, solve(G, C)), L),
    bounded(C).
solve(Goal, context(Facts, _)) :-
    (   knowledge(Goal, Facts, Call)
    ->  call(Call)
    ;   functor(Goal, Name, Arity),
        refuse("~w/~w is not available here. The list of predicates is on this page.", [Name, Arity])
    ).

%   knowledge(+Goal, +Facts, -Call): Call is always one of the terms below.
knowledge(fact(Name, Value), Facts, console:audit_fact(Facts, Name, Value)).
knowledge(risk(Severity, Id), Facts, audit_engine:fires(Facts, Severity, Id)).
knowledge(could_fire(Severity, Id), Facts, audit_engine:could_fire(Facts, Severity, Id)).
knowledge(score(N), Facts, audit_engine:score_of(Facts, N)).
knowledge(rule(Id, Severity, Topic), _, rules:rule(Id, Severity, Topic, _)).
knowledge(condition(Rule, Fact, Value), _, console:rule_condition(Rule, Fact, Value)).
knowledge(supersedes(A, B), _, rules:supersedes(A, B)).
knowledge(fixes(Action, Rule), _, recommendations:remedy(Rule, Action)).
knowledge(effort(Action, Size), _, recommendations:action(Action, _, Size, _)).
knowledge(penalty(Severity, Points), _, scoring:severity_penalty(Severity, Points)).
knowledge(title(Rule, Text), _, explanations:risk_title(Rule, Text)).
knowledge(label(Fact, Text), _, facts:known_fact(Fact, Text)).
knowledge(step(From, To, Id), _, attack_paths:attack_step(From, To, Id, _, _)).
knowledge(open_step(From, To, Id), Facts, console:open_step(Facts, From, To, Id)).

audit_fact(Facts, Name, Value) :-
    member(Fact, Facts),
    Fact =.. [Name, Value].

rule_condition(Rule, Fact, Value) :-
    rule(Rule, _, _, Conditions),
    member(Condition, Conditions),
    Condition =.. [Fact, Value].

open_step(Facts, From, To, Id) :-
    attack_step(From, To, Id, _, Conditions),
    subset(Conditions, Facts).

%   Small arithmetic only: ** or factorials could build numbers of any size.
value(E, _) :- var(E), !, refuse("A variable has no value yet.", []).
value(E, E) :- number(E), !, magnitude(E).
value(A+B, V) :- !, value(A, X), value(B, Y), V0 is X+Y, magnitude(V0), V = V0.
value(A-B, V) :- !, value(A, X), value(B, Y), V0 is X-Y, magnitude(V0), V = V0.
value(A*B, V) :- !, value(A, X), value(B, Y), V0 is X*Y, magnitude(V0), V = V0.
value(E, _) :- throw(error(type_error(evaluable, E), _)).

magnitude(N) :-
    ( abs(N) =< 1.0e15 -> true ; refuse("The number is too large.", []) ).

proper(L) :-
    ( is_list(L) -> true ; refuse("This predicate needs a complete list.", []) ).

%   Repeated unification can double a term each time; stop well before that
%   turns into memory or output.
bounded(context(_, Names)) :-
    max_term_cells(Max),
    ( cells(Names, Max, _) -> true ; refuse("The answer grew too large.", []) ).

cells(Term, Budget, Left) :-
    Budget > 0,
    Budget1 is Budget - 1,
    (   compound(Term)
    ->  Term =.. [_|Arguments],
        cells_list(Arguments, Budget1, Left)
    ;   Left = Budget1
    ).

cells_list([], Left, Left).
cells_list([A|As], Budget, Left) :- cells(A, Budget, B1), cells_list(As, B1, Left).

refuse(Format, Arguments) :-
    tr(Format, Arguments, Message),
    throw(console(Message)).
