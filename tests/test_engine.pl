:- module(test_engine, []).
:- use_module(library(plunit)).
:- use_module(library(random)).
:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(aggregate)).
:- use_module('../src/facts').
:- use_module('../src/rules').
:- use_module('../src/explanations').
:- use_module('../src/recommendations').
:- use_module('../src/attack_paths').
:- use_module('../src/audit_engine').
:- use_module('../src/permalink').

random_facts(Facts) :-
    findall(Fact, ( known_fact(Name, _), random_member(V, [true, false, unknown]),
                    V \== unknown, Fact =.. [Name, V] ), Facts).

:- begin_tests(knowledge_base).

test(rule_ids_are_unique) :-
    findall(Id, rule(Id, _, _, _), Ids),
    sort(Ids, Sorted),
    assertion(same_length(Ids, Sorted)),
    assertion(length(Ids, 45)).
test(rules_use_known_facts, [forall(rule(_, _, _, Conditions))]) :-
    forall(member(C, Conditions),
           ( C =.. [Name, Value], assertion(known_fact(Name, _)),
             assertion(memberchk(Value, [true, false])) )).
test(rules_are_documented, [forall(rule(Id, _, _, _))]) :-
    assertion(risk_doc(Id, _, _, _, _)),
    assertion(recommendation(Id, _, _)).
test(fixes_really_fix, [forall(rule(Id, _, _, Conditions)), nondet]) :-
    remedy(Id, Action), action(Action, _, _, Sets),
    apply_facts(Sets, Conditions, After),
    assertion(\+ fires(After, _, Id)).
test(documents_have_rules, [forall(risk_doc(Id, _, _, _, _))]) :-
    assertion(rule(Id, _, _, _)).
test(snippets_have_actions, [forall(snippet(Action, _, _, _))]) :-
    assertion(remedy(_, Action)).
test(facts_are_used, [forall(known_fact(Name, _))]) :-
    functor(Term, Name, 1),
    assertion(( rule(_, _, _, Cs), member(Term, Cs) ; attack_step(_, _, _, _, Cs), member(Term, Cs) )).
test(attack_steps_use_known_facts, [forall(attack_step(From, To, _, _, Conditions))]) :-
    assertion(place(From, _)), assertion(place(To, _)),
    forall(member(C, Conditions), ( C =.. [Name, _], assertion(known_fact(Name, _)) )).
test(facts_have_groups, [forall(fact(_, Group, _, _, _))]) :-
    assertion(fact_group(Group, _)).

:- end_tests(knowledge_base).

:- begin_tests(engine).

final_score(Result, Score) :-
    (   last(Result.plan, Step)
    ->  Score = Step.score_after
    ;   Score = Result.score
    ).

test(unknown_is_not_false) :-
    audit([https_enabled(true)], R),
    assertion(R.risks == []),
    findall(Q, ( member(D, R.questions), get_dict(fact, D, Q) ), Open),
    assertion(memberchk(nginx_has_hsts, Open)),
    assertion(\+ memberchk(https_enabled, Open)),
    Worst = R.worst_score,
    assertion(Worst =:= 0).
test(specific_rule_hides_general_one) :-
    findall(Id, fires([ssh_password_login_enabled(true), ssh_port_public(true)], _, Id), Ids),
    assertion(Ids == [ssh_bruteforce]).
test(proof_lists_the_premises) :-
    audit([debug_mode_enabled(true), public_app(true)], R),
    R.findings = [F],
    findall(N-V, ( member(P, F.proof), get_dict(fact, P, N), get_dict(value, P, V) ), Premises),
    assertion(Premises == [debug_mode_enabled-true, public_app-true]).
test(plan_clears_every_risk, [forall(sample_profile(Id, _, Facts))]) :-
    audit(Facts, R),
    final_score(R, Final),
    assertion(Id-Final == Id-100).
test(plan_follows_up_new_risks) :-
    audit([public_app(true), https_enabled(false), nginx_has_hsts(false)], R),
    findall(A, ( member(S, R.plan), get_dict(action, S, A) ), Actions),
    assertion(Actions == [enable_https, enable_hsts]).
test(random_audits, [forall(between(1, 60, _))]) :-
    random_facts(Facts),
    audit(Facts, R),
    Worst = R.worst_score, Score = R.score,
    assertion(Worst =< Score),
    final_score(R, Final),
    assertion(Final =:= 100),
    facts_code(Facts, Code),
    code_facts(Code, Back),
    assertion(Back == Facts).
test(hardened_has_no_attack_path) :-
    sample_profile(generic_hardened_vps, _, Facts),
    attack_paths(Facts, Paths),
    assertion(Paths == []).
test(attack_path_chains_findings) :-
    attack_paths([public_app(true), uploads_enabled(true), upload_extension_validation(false),
                  docker_in_use(true), docker_socket_mounted(true)], Paths),
    findall(Id, ( member(P, Paths), get_dict(goal, P, root), get_dict(steps, P, Steps), member(S, Steps), get_dict(id, S, Id) ), Ids),
    assertion(Ids == [upload_script, use_docker_socket]).

:- end_tests(engine).

:- begin_tests(permalink).

%   Published links depend on this exact value.  If it fails, facts were
%   reordered: append new facts instead of changing this test.
test(format_is_frozen) :-
    sample_profile(weak_vps, _, Facts),
    facts_code(Facts, Code),
    assertion(sub_atom(Code, 0, 17, _, '1VqqpVZZVaqmmlVam')).
test(empty) :- facts_code([], Code), assertion(Code == '1'), code_facts('1', Facts), assertion(Facts == []).
test(rejects, [forall(member(Code, ['', '2A', '1A', '1BA', '1w', '1$', '1VqqpVZZVaqmmlVamBBBB'])), fail]) :-
    code_facts(Code, _).

:- end_tests(permalink).
