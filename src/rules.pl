:- module(rules, [rule/4, supersedes/2, topic/2]).

/** <module> The rule base

Each rules_<topic> module lists rule(Id, Severity, Conditions).  A rule fires
when every condition is a known fact.  Rules are plain data so that the audit,
the proofs, the rule pages and the in-browser simulator all read the same ones.
*/

:- use_module(rules_ssh, []).
:- use_module(rules_nginx, []).
:- use_module(rules_tls, []).
:- use_module(rules_cloudflare, []).
:- use_module(rules_app, []).
:- use_module(rules_database, []).
:- use_module(rules_uploads, []).
:- use_module(rules_containers, []).
:- use_module(rules_updates, []).
:- use_module(rules_backups, []).
:- use_module(rules_monitoring, []).
:- use_module(rules_email, []).

%!  topic(?Topic, ?Label)

topic(ssh, 'SSH').
topic(nginx, 'Reverse proxy').
topic(tls, 'HTTPS').
topic(cloudflare, 'Cloudflare').
topic(app, 'Application').
topic(database, 'Databases').
topic(uploads, 'Uploads').
topic(containers, 'Containers').
topic(updates, 'Updates').
topic(backups, 'Backups').
topic(monitoring, 'Monitoring').
topic(email, 'Email').

%!  rule(?Id, ?Severity, ?Topic, ?Conditions)

rule(Id, Severity, Topic, Conditions) :-
    topic(Topic, _),
    atom_concat(rules_, Topic, Module),
    Module:rule(Id, Severity, Conditions).

%!  supersedes(?Specific, ?General)
%
%   When both fire, only Specific is reported: they describe one problem and
%   must not be charged twice.

supersedes(ssh_bruteforce, ssh_password_login_enabled).
supersedes(app_public_bind, missing_reverse_proxy).
supersedes(origin_exposed_without_proxy, cloudflare_proxy_disabled).
supersedes(database_public_weak_firewall, postgres_public_exposure).
