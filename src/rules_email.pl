:- module(rules_email, [rule/3]).

rule(missing_dmarc, low,
     [ sends_email(true), domain_has_dmarc(false) ]).
