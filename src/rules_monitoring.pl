:- module(rules_monitoring, [rule/3]).

rule(no_monitoring_production, medium,
     [ production_service(true), has_monitoring(false) ]).
rule(missing_log_rotation, low,
     [ has_log_rotation(false) ]).
