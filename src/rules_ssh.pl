:- module(rules_ssh, [rule/3]).

rule(ssh_bruteforce, high,
     [ ssh_password_login_enabled(true), ssh_port_public(true) ]).
rule(ssh_root_public_login, high,
     [ ssh_root_login_enabled(true), ssh_port_public(true) ]).
rule(ssh_password_login_enabled, medium,
     [ ssh_password_login_enabled(true) ]).
rule(ssh_public_reachable, low,
     [ ssh_port_public(true), ssh_password_login_enabled(false), ssh_root_login_enabled(false) ]).
rule(ssh_no_attempt_limit, low,
     [ ssh_port_public(true), ssh_bruteforce_protection(false) ]).
