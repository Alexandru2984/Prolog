:- module(rules_nginx, [rule/3]).

rule(app_public_bind, critical,
     [ app_bound_to_public_interface(true), nginx_reverse_proxy_enabled(false) ]).
rule(missing_reverse_proxy, high,
     [ public_app(true), nginx_reverse_proxy_enabled(false) ]).
rule(missing_security_headers, medium,
     [ public_app(true), nginx_has_security_headers(false) ]).
rule(missing_csp, medium,
     [ public_app(true), nginx_has_csp(false) ]).
