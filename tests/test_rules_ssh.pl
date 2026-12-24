:- module(test_rules_ssh, []).
:- use_module(library(plunit)).
:- use_module('../src/audit_engine').

:- begin_tests(rules_ssh).

test(public_password_login_high, [nondet]) :-
    audit_engine:fires([ssh_password_login_enabled(true), ssh_port_public(true)], high, ssh_bruteforce).

test(public_root_login_high, [nondet]) :-
    audit_engine:fires([ssh_root_login_enabled(true), ssh_port_public(true)], high, ssh_root_public_login).

test(public_key_only_low, [nondet]) :-
    audit_engine:fires([ssh_password_login_enabled(false), ssh_root_login_enabled(false), ssh_port_public(true)], low, ssh_public_reachable).

:- end_tests(rules_ssh).
