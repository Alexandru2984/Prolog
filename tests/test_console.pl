:- module(test_console, []).
:- use_module(library(plunit)).
:- use_module(library(lists)).
:- use_module('../src/console').
:- use_module('../src/facts').

ask(Query, Outcome) :- sample_profile(weak_vps, _, Facts), run_query(Query, Facts, Outcome).

:- begin_tests(console).

test(simple) :-
    ask("?- risk(critical, debug_public_app), score(N).", Outcome),
    assertion(Outcome == answers([['N'-"0"]], complete)).
test(no_answer) :- ask("risk(info, X)", O), assertion(O == answers([], complete)).
test(yes_without_variables) :- ask("rule(missing_hsts, medium, tls)", O), assertion(O == answers([[]], complete)).
test(hidden_variables) :- ask("rule(missing_hsts, _S, T)", O), assertion(O == answers([['T'-"tls"]], complete)).
test(limit) :- ask("rule(A, _, _), rule(B, _, _)", O), O = answers(L, More), assertion(length(L, 50)), assertion(More == more).
test(aggregate) :- ask("findall(R, rule(R, critical, _), L), length(L, N), M is N * 2", answers([Row], _)), assertion(memberchk('N'-_, Row)).
test(examples_work, [forall(console_example(Query, _))]) :- ask(Query, O), assertion(O = answers([_|_], _)).
test(documented_predicates_exist, [forall(console_predicate(Usage, _))]) :-
    atom_string(Usage, Q), ask(Q, O), assertion(O = answers(_, _)).

test(refuses, [forall(member(Query,
        [ "shell(id)", "halt", "open('/etc/passwd', read, S)", "system:halt", "console:solve(halt, _)", "getenv('PATH', X)",
          "call(halt)", "G = halt, G", "assertz(x)", "consult(user)", "findall(X, shell(X), L)", "\\+ halt", "read(X)",
          "X is 9 ** 9 ** 9", "X is cot(1)", "member(X, L)", "length(L, N)", "atom_length(a, X)", "nb_setval(a, 1)",
          "http_open(a, b, [])", "fact(X, Y", "", "{|string||x|}", "config:env_default('APP_PASSWORD', x, V)", "forall(true, halt)",
          "prolog_load_context(X, Y)", "true, (fail ; halt)", "(true -> halt)" ]))]) :-
    ask(Query, O),
    assertion(O = problem(_)).
test(no_cyclic_terms) :- ask("X = f(X)", O), assertion(O == answers([], complete)).
test(exponential_terms) :-
    ask("A=f(B,B),B=f(C,C),C=f(D,D),D=f(E,E),E=f(F,F),F=f(G,G),G=f(H,H),H=f(I,I),I=f(J,J),J=f(K,K),K=f(L,L),L=f(M,M),M=f(N,N)", O),
    assertion(O = problem(_)).
test(expensive_query_stops) :-
    get_time(T0),
    ask("rule(A,_,_),rule(B,_,_),rule(C,_,_),rule(D,_,_),A==B,B==C,C==D,A\\==D", O),
    get_time(T1),
    assertion(O = problem(_)),
    assertion(T1 - T0 < 3).
test(too_long) :- length(Cs, 501), maplist(=(0'a), Cs), string_codes(Q, Cs), ask(Q, O), assertion(O = problem(_)).

:- end_tests(console).
