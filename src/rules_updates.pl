:- module(rules_updates, [rule/3]).

rule(no_system_updates, medium,
     [ os_auto_updates(false) ]).
rule(dependencies_unchecked, medium,
     [ dependency_scanning(false) ]).
