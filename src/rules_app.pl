:- module(rules_app, [rule/3]).

rule(debug_public_app, critical,
     [ debug_mode_enabled(true), public_app(true) ]).
rule(app_public_interface, high,
     [ app_bound_to_public_interface(true), nginx_reverse_proxy_enabled(true) ]).
rule(default_admin_path, medium,
     [ default_admin_path_enabled(true), public_app(true) ]).
rule(missing_rate_limiting, medium,
     [ app_has_rate_limiting(false), public_app(true) ]).
rule(env_file_exposed, critical,
     [ exposes_env_file(true) ]).
rule(git_directory_exposed, high,
     [ exposes_git_directory(true) ]).
rule(phpmyadmin_exposed, high,
     [ exposes_phpmyadmin(true), public_app(true) ]).
rule(app_runs_as_root, high,
     [ app_runs_as_root(true) ]).
rule(admin_without_mfa, medium,
     [ public_app(true), admin_mfa_enabled(false) ]).
rule(weak_session_cookies, medium,
     [ public_app(true), session_cookies_hardened(false) ]).
rule(secrets_in_repository, high,
     [ secrets_in_repository(true) ]).
