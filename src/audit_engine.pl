:- module(audit_engine, [
    audit/2,
    fires/3,
    could_fire/3,
    score_of/2,
    apply_facts/3
]).

/** <module> Inference over a list of facts

Facts are terms such as ssh_port_public(true).  A fact that is not in the list
is unknown, which is different from false: no rule fires on it, but rules that
depend on it are reported as open questions.
*/

:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(aggregate)).
:- use_module(facts).
:- use_module(rules).
:- use_module(scoring).
:- use_module(explanations).
:- use_module(recommendations).
:- use_module(attack_paths).

%!  audit(+Facts, -Result:dict) is det.

audit(Facts, Result) :-
    risks(Facts, Risks),
    score_from_risks(Risks, Score, Posture),
    maplist(finding(Facts), Risks, Findings),
    findall(_{id:Id, severity:Severity, explanation:Text},
            ( member(risk(Severity, Id), Risks), explanation(Id, Text) ),
            Explanations),
    findall(_{id:Action, risk:Id, text:Text},
            ( member(risk(_, Id), Risks), recommendation(Id, Action, Text) ),
            Recommendations),
    findall(_{id:Id, text:Text}, checklist_item(Id, Text), Checklist),
    questions(Facts, Questions),
    worst_case(Facts, WorstFacts),
    score_of(WorstFacts, WorstScore),
    plan(Facts, Plan),
    attack_paths(Facts, AttackPaths),
    findall(F, known_fact(F, _), Known),
    length(Known, Total),
    length(Facts, Answered),
    Result = _{
        facts: Facts,
        answered: Answered,
        total: Total,
        risks: Risks,
        score: Score,
        worst_score: WorstScore,
        posture: Posture,
        findings: Findings,
        questions: Questions,
        plan: Plan,
        attack_paths: AttackPaths,
        recommendations: Recommendations,
        explanations: Explanations,
        checklist: Checklist
    }.

%!  fires(+Facts, ?Severity, ?Id) is nondet.
%
%   Rule Id applies and no fired rule supersedes it.

fires(Facts, Severity, Id) :-
    rule(Id, Severity, _, Conditions),
    all_hold(Conditions, Facts),
    \+ ( supersedes(Other, Id),
         rule(Other, _, _, OtherConditions),
         all_hold(OtherConditions, Facts) ).

all_hold([], _).
all_hold([Condition|Rest], Facts) :-
    memberchk(Condition, Facts),
    all_hold(Rest, Facts).

%!  could_fire(+Facts, ?Severity, ?Id) is nondet.
%
%   Id does not apply yet, but would if the unknown facts turned out badly.

could_fire(Facts, Severity, Id) :-
    rule(Id, Severity, _, Conditions),
    \+ all_hold(Conditions, Facts),
    \+ ( member(Condition, Conditions), contradicted(Condition, Facts) ).

contradicted(Condition, Facts) :-
    \+ memberchk(Condition, Facts),
    known(Condition, Facts).

known(Condition, Facts) :-
    functor(Condition, Name, 1),
    functor(Any, Name, 1),
    memberchk(Any, Facts).

%   Most severe first, then alphabetical, so equal inputs print equal reports.
risks(Facts, Risks) :-
    findall(Rank-Id-risk(Severity, Id),
            ( fires(Facts, Severity, Id), severity_rank(Severity, R), Rank is -R ),
            Keyed),
    sort(Keyed, Sorted),
    findall(Risk, member(_-_-Risk, Sorted), Risks).

score_of(Facts, Score) :-
    risks(Facts, Risks),
    score_from_risks(Risks, Score, _).

finding(_Facts, risk(Severity, Id), Finding) :-
    once(rule(Id, _, Topic, Conditions)),
    risk_doc(Id, Title, Explanation, Why, CWE),
    once(recommendation(Id, Action, Text)),
    action(Action, _, Effort, _),
    maplist(proof_step, Conditions, Proof),
    severity_penalty(Severity, Penalty),
    findall(General, supersedes(Id, General), Covers),
    Finding = _{id:Id, severity:Severity, topic:Topic, title:Title, explanation:Explanation,
                why:Why, cwe:CWE, penalty:Penalty, action:Action, fix:Text, effort:Effort,
                proof:Proof, covers:Covers}.

proof_step(Condition, _{fact:Name, value:Value, label:Label}) :-
    Condition =.. [Name, Value],
    known_fact(Name, Label).

%!  questions(+Facts, -Questions) is det.
%
%   Unknown facts that could still reveal a risk, the most serious first.

questions(Facts, Questions) :-
    findall(open(Name, Rank, Severity),
            (   could_fire(Facts, Severity, Id),
                severity_rank(Severity, Rank),
                rule(Id, _, _, Conditions),
                member(Condition, Conditions),
                \+ known(Condition, Facts),
                functor(Condition, Name, 1)
            ),
            Open),
    findall(question(Best, Name, Severity),
            (   fact(Name, _, _, _, _),
                aggregate_all(max(R, S), member(open(Name, R, S), Open), max(Best, Severity))
            ),
            Unsorted),
    sort(1, @>=, Unsorted, Sorted),
    findall(_{fact:Name, label:Label, hint:Hint, severity:Severity},
            ( member(question(_, Name, Severity), Sorted), fact(Name, _, Label, _, Hint) ),
            Questions).

%!  worst_case(+Facts, -Complete) is det.
%
%   Answer every open question with its unsafe value.

worst_case(Facts, Complete) :-
    findall(Fact,
            ( worst_value(Name, Value), Fact =.. [Name, Value], \+ known(Fact, Facts) ),
            Assumed),
    append(Facts, Assumed, Complete).

%!  plan(+Facts, -Steps:list(dict)) is det.
%
%   Order the fixes: remove the most severe risk first, prefer the action that
%   wins back more points, then the smaller one.  Each step audits the changed
%   facts again, so a fix that uncovers a new risk is followed up in the plan.

plan(Facts, Steps) :-
    plan(Facts, [], Steps).

plan(Facts, Done, Steps) :-
    findall(Severity-Id, fires(Facts, Severity, Id), Risks),
    total_penalty(Risks, Before),
    findall(option(Rank, Gain, Ease, Action, Resolved, Next),
            candidate(Facts, Risks, Before, Done, Rank, Gain, Ease, Action, Resolved, Next),
            Options),
    (   Options == []
    ->  Steps = []
    ;   sort(0, @>=, Options, [option(_, _, _, Action, Resolved, Next)|_]),
        action(Action, Text, Effort, _),
        score_of(Next, Score),
        Steps = [_{action:Action, text:Text, effort:Effort, resolves:Resolved, score_after:Score}|Rest],
        plan(Next, [Action|Done], Rest)
    ).

candidate(Facts, Risks, Before, Done, Rank, Gain, Ease, Action, Resolved, Next) :-
    findall(A, ( member(_-Id, Risks), remedy(Id, A) ), Actions0),
    sort(Actions0, Actions),
    member(Action, Actions),
    \+ memberchk(Action, Done),
    action(Action, _, Effort, Sets),
    apply_facts(Sets, Facts, Next),
    findall(Severity-Id, fires(Next, Severity, Id), After),
    total_penalty(After, Left),
    Gain is Before - Left,
    findall(Id, ( member(S-Id, Risks), \+ memberchk(S-Id, After) ), Resolved),
    Resolved = [_|_],
    aggregate_all(max(R), ( member(S-Id, Risks), memberchk(Id, Resolved), severity_rank(S, R) ), Rank),
    nth1(Ease, [large, medium, small], Effort).

total_penalty(Risks, Total) :-
    aggregate_all(sum(P), ( member(Severity-_, Risks), severity_penalty(Severity, P) ), Total).

%!  apply_facts(+Changes, +Facts, -Changed) is det.

apply_facts(Changes, Facts, Changed) :-
    exclude(changed_by(Changes), Facts, Kept),
    append(Kept, Changes, Changed).

changed_by(Changes, Fact) :- known(Fact, Changes).
