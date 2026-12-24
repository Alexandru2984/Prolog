:- module(rules_database, [rule/3]).

rule(database_public_weak_firewall, critical,
     [ postgres_publicly_exposed(true), weak_firewall_posture(true) ]).
rule(postgres_public_exposure, high,
     [ postgres_publicly_exposed(true) ]).
rule(database_tls_not_required, medium,
     [ public_app(true), database_in_use(true), database_requires_tls(false) ]).
rule(cache_publicly_exposed, critical,
     [ cache_publicly_exposed(true) ]).
