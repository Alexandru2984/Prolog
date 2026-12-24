:- module(net_guard, [
    normalize_host/2,
    public_address/1,
    resolve_public/2
]).

/** <module> Outbound address policy

Every outbound connection goes to an address returned by resolve_public/2.
Callers must connect to that exact address and never resolve the name again:
a second lookup would let a hostile DNS server swap in an internal address.
*/

:- use_module(library(socket)).
:- use_module(library(uri)).
:- use_module(library(lists)).
:- use_module(library(apply)).

%!  normalize_host(+Input, -Host:string) is semidet.
%
%   Extract a lowercase hostname or dotted-quad IPv4 address from a hostname
%   or an http(s) URL.  Fails for credentials, IPv6 literals, shorthand IPv4
%   notations (127.1, 0x7f.1, 2130706433) and names reserved for local use.

normalize_host(Input0, Host) :-
    text_to_string(Input0, Input1),
    normalize_space(string(Input), Input1),
    string_length(Input, Length),
    between(1, 2048, Length),
    !,
    authority(Input, Authority),
    \+ sub_string(Authority, _, _, _, "@"),
    strip_port(Authority, Host0),
    string_lower(Host0, Host1),
    strip_root_dot(Host1, Host),
    valid_host(Host).

authority(Input, Authority) :-
    sub_string(Input, Before, _, After, "://"),
    !,
    sub_string(Input, 0, Before, _, Scheme0),
    string_lower(Scheme0, Scheme),
    memberchk(Scheme, ["http", "https"]),
    sub_string(Input, _, After, 0, Rest),
    until_delimiter(Rest, Authority).
authority(Input, Authority) :-
    until_delimiter(Input, Authority).

until_delimiter(Text, Prefix) :-
    split_string(Text, "/?#\\", "", [Prefix|_]).

strip_port(Authority, Host) :-
    split_string(Authority, ":", "", Parts),
    (   Parts = [Host]
    ->  true
    ;   Parts = [Host, Port],
        number_text(Port, 0, 65535, _)
    ).

strip_root_dot(Host0, Host) :-
    (   string_concat(Host, ".", Host0)
    ->  true
    ;   Host = Host0
    ).

valid_host(Host) :-
    string_length(Host, Length),
    between(1, 253, Length),
    split_string(Host, ".", "", Labels),
    Labels = [_, _|_],
    maplist(valid_label, Labels),
    last(Labels, Last),
    (   numeric_label(Last)
    ->  ipv4(Labels, _)
    ;   \+ reserved_name(Labels)
    ).

valid_label(Label) :-
    string_codes(Label, Codes),
    length(Codes, Length),
    between(1, 63, Length),
    maplist(label_code, Codes),
    \+ string_concat("-", _, Label),
    \+ string_concat(_, "-", Label).

label_code(C) :- between(0'a, 0'z, C), !.
label_code(C) :- between(0'0, 0'9, C), !.
label_code(0'-).

numeric_label(Label) :- string_concat("0x", _, Label), !.
numeric_label(Label) :-
    string_codes(Label, Codes),
    forall(member(C, Codes), between(0'0, 0'9, C)).

reserved_name(Labels) :-
    last(Labels, Last),
    memberchk(Last, ["localhost", "local", "localdomain", "internal", "intranet",
                     "lan", "home", "corp", "private", "arpa", "test", "invalid", "onion"]).

ipv4(Labels, ip(A,B,C,D)) :-
    Labels = [_,_,_,_],
    maplist([L,N]>>number_text(L, 0, 255, N), Labels, [A,B,C,D]).

%   Canonical decimal only: a leading zero means octal to some resolvers.
number_text(Text, Min, Max, Number) :-
    string_codes(Text, Codes),
    Codes = [First|Rest],
    forall(member(C, Codes), between(0'0, 0'9, C)),
    ( First =:= 0'0 -> Rest == [] ; true ),
    length(Codes, Length),
    Length =< 5,
    number_codes(Number, Codes),
    between(Min, Max, Number).

%!  resolve_public(+Host, -Address) is semidet.
%
%   Address is one public address of Host, IPv4 first.  Fails when the name
%   does not resolve or when any of its addresses is not public.

resolve_public(Host, Address) :-
    split_string(Host, ".", "", Labels),
    ipv4(Labels, Address),
    !,
    public_address(Address).
resolve_public(Host, Address) :-
    atom_string(Name, Host),
    catch(findall(A, resolved(Name, A), All), _, fail),
    All = [_|_],
    forall(member(A, All), public_address(A)),
    (   member(Address, All),
        Address = ip(_,_,_,_)
    ->  true
    ;   All = [Address|_]
    ).

resolved(Name, Address) :-
    host_address(Name, Dict, [type(stream)]),
    get_dict(address, Dict, Address).

%!  public_address(+Address) is semidet.
%
%   True for globally routable unicast addresses.  IPv6 is an allow list
%   (2000::/3) so loopback, unique-local, link-local, IPv4-mapped and NAT64
%   ranges are rejected without being named.

public_address(ip(A,B,C,D)) :-
    maplist(integer, [A,B,C,D]),
    \+ special_ipv4(A, B, C).
public_address(ip(A,B,C,D,E,F,G,H)) :-
    maplist(integer, [A,B,C,D,E,F,G,H]),
    A >= 0x2000, A =< 0x3fff,
    \+ special_ipv6(A, B).

special_ipv4(0, _, _).
special_ipv4(10, _, _).
special_ipv4(100, B, _) :- between(64, 127, B).
special_ipv4(127, _, _).
special_ipv4(169, 254, _).
special_ipv4(172, B, _) :- between(16, 31, B).
special_ipv4(192, 0, 0).
special_ipv4(192, 0, 2).
special_ipv4(192, 88, 99).
special_ipv4(192, 168, _).
special_ipv4(198, 18, _).
special_ipv4(198, 19, _).
special_ipv4(198, 51, 100).
special_ipv4(203, 0, 113).
special_ipv4(A, _, _) :- A >= 224.

special_ipv6(0x2001, B) :- B < 0x0200.     % Teredo, ORCHID, benchmarking
special_ipv6(0x2001, 0x0db8).              % documentation
special_ipv6(0x2002, _).                   % 6to4 can embed private IPv4
special_ipv6(0x3fff, B) :- B < 0x1000.     % documentation
