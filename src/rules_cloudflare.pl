:- module(rules_cloudflare, [rule/3]).

rule(origin_exposed_without_proxy, high,
     [ cloudflare_proxy_enabled(false), origin_ip_exposed(true), public_app(true) ]).
rule(cloudflare_proxy_disabled, medium,
     [ cloudflare_proxy_enabled(false), public_app(true) ]).
rule(origin_ip_exposed, medium,
     [ cloudflare_proxy_enabled(true), origin_ip_exposed(true) ]).
