:- module(rules_backups, [rule/3]).

rule(no_backups_production, high,
     [ production_service(true), has_backups(false) ]).
rule(backups_not_tested, medium,
     [ has_backups(true), backups_tested(false) ]).
rule(backups_not_offsite, medium,
     [ has_backups(true), backups_offsite(false) ]).
