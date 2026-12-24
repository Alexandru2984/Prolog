:- module(rate_limit, [
    allow/4,
    over_limit/3,
    record_hit/3,
    clear_hits/2,
    client_key/2
]).

/** <module> Fixed-window counters kept in memory */

:- use_module(library(lists)).
:- use_module(library(socket), [ip_name/2]).

:- dynamic window/4.                    % Bucket, Key, ExpiresAt, Count

max_windows(20000).

%!  allow(+Bucket, +Key, +Max, +Seconds) is semidet.
%
%   Count one hit and succeed while Key stays within Max hits per window.

allow(Bucket, Key, Max, Seconds) :-
    with_mutex(rate_limit, hit(Bucket, Key, Seconds, Count)),
    Count =< Max.

%!  record_hit(+Bucket, +Key, +Seconds) is det.

record_hit(Bucket, Key, Seconds) :-
    with_mutex(rate_limit, hit(Bucket, Key, Seconds, _)).

%!  over_limit(+Bucket, +Key, +Max) is semidet.
%
%   True when Key already used up Max hits.  Does not count as a hit.

over_limit(Bucket, Key, Max) :-
    get_time(Now),
    window(Bucket, Key, Expires, Count),
    Expires > Now,
    Count >= Max,
    !.

clear_hits(Bucket, Key) :-
    with_mutex(rate_limit, retractall(window(Bucket, Key, _, _))).

hit(Bucket, Key, Seconds, Count) :-
    get_time(Now),
    (   retract(window(Bucket, Key, Expires0, Count0)),
        Expires0 > Now
    ->  Expires = Expires0,
        Count is Count0 + 1
    ;   Expires is Now + Seconds,
        Count = 1,
        make_room(Now)
    ),
    assertz(window(Bucket, Key, Expires, Count)).

make_room(Now) :-
    predicate_property(window(_,_,_,_), number_of_clauses(N)),
    max_windows(Max),
    (   N < Max
    ->  true
    ;   forall(( window(B, K, E, C), E =< Now ), retract(window(B, K, E, C))),
        predicate_property(window(_,_,_,_), number_of_clauses(Left)),
        ( Left < Max -> true ; once(retract(window(_,_,_,_))) )
    ).

%!  client_key(+Request, -Key:atom) is det.
%
%   The client address.  X-Real-IP is trusted only from a loopback peer, that
%   is from the local reverse proxy, which always overwrites it.  IPv6 clients
%   are grouped by /64 because one subscriber controls the whole prefix.

client_key(Request, Key) :-
    (   memberchk(peer(Peer), Request) -> true ; Peer = unknown ),
    (   loopback(Peer),
        memberchk(x_real_ip(Real), Request),
        atom_length(Real, Length),
        Length =< 45
    ->  text_key(Real, Key)
    ;   term_to_atom(Peer, Key)
    ).

loopback(ip(127,_,_,_)).
loopback(ip(0,0,0,0,0,0,0,1)).

text_key(Address, Key) :-
    (   sub_atom(Address, _, _, _, ':'),
        catch(tcp_ipv6(Address, ip(A,B,C,D,_,_,_,_)), _, fail)
    ->  format(atom(Key), '~16r:~16r:~16r:~16r::/64', [A,B,C,D])
    ;   Key = Address
    ).

tcp_ipv6(Address, IP) :-
    ip_name(IP, Address).
