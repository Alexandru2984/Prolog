:- module(rules_tls, [rule/3]).

rule(missing_https, high,
     [ public_app(true), https_enabled(false) ]).
rule(missing_hsts, medium,
     [ https_enabled(true), nginx_has_hsts(false) ]).
rule(http_not_redirected, medium,
     [ https_enabled(true), http_redirects_to_https(false) ]).
rule(tls_no_auto_renewal, medium,
     [ https_enabled(true), tls_auto_renewal_enabled(false) ]).
rule(legacy_tls_protocols, high,
     [ https_enabled(true), tls_modern_protocols_only(false) ]).
