:- module(permalink, [facts_code/2, code_facts/2]).

/** <module> Audits as short codes

A code holds the answers themselves, so a shared report needs no storage and
reveals nothing the sender did not type.  Format: "1", then one base64url
character for every three facts in fact/5 order, each fact taking two bits
(0 unknown, 1 true, 2 false).  Trailing unknowns are dropped, so codes made
before a fact was added stay valid.
*/

:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(yall)).
:- use_module(facts).

%!  facts_code(+Facts, -Code:atom) is det.

facts_code(Facts, Code) :-
    findall(Bits, ( known_fact(Name, _), fact_bits(Name, Facts, Bits) ), All),
    triples(All, Values),
    trim_trailing_zeros(Values, Trimmed),
    maplist(value_char, Trimmed, Chars),
    atom_chars(Code, ['1'|Chars]).

%!  code_facts(+Code, -Facts) is semidet.
%
%   Fails for anything facts_code/2 cannot produce, so each audit has exactly
%   one address.

code_facts(Code, Facts) :-
    atom_length(Code, Length),
    findall(N, known_fact(N, _), Names),
    length(Names, Count),
    Max is (Count + 2) // 3 + 1,
    between(1, Max, Length),
    atom_chars(Code, ['1'|Chars]),
    maplist(value_char, Values, Chars),
    foldl([V, In, Out]>>( A is (V >> 4) /\ 3, B is (V >> 2) /\ 3, C is V /\ 3, append(In, [A,B,C], Out) ),
          Values, [], Bits),
    decode(Names, Bits, Facts),
    facts_code(Facts, Code).

decode([], Bits, []) :- forall(member(B, Bits), B =:= 0).
decode([_|_], [], []) :- !.
decode([Name|Names], [Bits|Rest], Facts) :-
    (   Bits =:= 0 -> Facts = More
    ;   Bits =:= 1 -> Fact =.. [Name, true], Facts = [Fact|More]
    ;   Bits =:= 2 -> Fact =.. [Name, false], Facts = [Fact|More]
    ),
    decode(Names, Rest, More).

fact_bits(Name, Facts, Bits) :-
    Yes =.. [Name, true],
    No =.. [Name, false],
    (   memberchk(Yes, Facts) -> Bits = 1
    ;   memberchk(No, Facts) -> Bits = 2
    ;   Bits = 0
    ).

triples([], []).
triples([A,B,C|Rest], [V|Vs]) :- !, V is A << 4 \/ B << 2 \/ C, triples(Rest, Vs).
triples([A,B], [V]) :- !, V is A << 4 \/ B << 2.
triples([A], [V]) :- V is A << 4.

trim_trailing_zeros(Values, Trimmed) :-
    reverse(Values, Reversed),
    drop_zeros(Reversed, Rest),
    reverse(Rest, Trimmed).

drop_zeros([0|Rest], Out) :- !, drop_zeros(Rest, Out).
drop_zeros(Out, Out).

value_char(Value, Char) :-
    atom_chars('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', Alphabet),
    nth0(Value, Alphabet, Char),
    !.
