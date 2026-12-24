:- module(facts, [
    fact/5,
    known_fact/2,
    fact_group/2,
    worst_value/2,
    default_facts/1,
    sample_profile/3,
    profile_summary/2,
    facts_from_json/3
]).

:- use_module(library(lists)).
:- use_module(i18n).

%!  fact(?Name, ?Group, ?Label, ?Safe, ?Hint)
%
%   Everything the expert system can be told.  Safe is the value that never
%   raises a risk on its own, or neutral.
%
%   Clause order is part of the public permalink format (see permalink.pl):
%   append new facts at the end, never reorder or remove.

fact(Name, Group, Label, Safe, Hint) :-
    fact_text(Name, Group, Label0, Safe, Hint0),
    tr(Label0, Label),
    tr(Hint0, Hint).

fact_text(ssh_password_login_enabled, ssh, 'SSH password login enabled', false,
     'PasswordAuthentication is yes, or missing, in sshd_config.').
fact_text(ssh_port_public, ssh, 'SSH reachable from the public internet', false,
     'Anyone can open a connection to your SSH port, without a VPN or an address allowlist.').
fact_text(ssh_root_login_enabled, ssh, 'SSH root login enabled', false,
     'PermitRootLogin is yes in sshd_config.').
fact_text(nginx_reverse_proxy_enabled, proxy, 'Nginx reverse proxy enabled', true,
     'Visitors reach the application through Nginx, or a similar proxy, and never directly.').
fact_text(nginx_has_hsts, proxy, 'Nginx sends HSTS', true,
     'Responses carry a Strict-Transport-Security header.').
fact_text(nginx_has_csp, proxy, 'Nginx or the app sends a CSP', true,
     'Responses carry a Content-Security-Policy header.').
fact_text(nginx_has_security_headers, proxy, 'Baseline security headers sent', true,
     'Responses carry X-Content-Type-Options and Referrer-Policy or X-Frame-Options.').
fact_text(https_enabled, tls, 'HTTPS enabled', true,
     'The site loads over https:// with a certificate browsers accept.').
fact_text(tls_auto_renewal_enabled, tls, 'TLS certificates renew automatically', true,
     'Certbot, Caddy, or your provider renews certificates without you.').
fact_text(tls_modern_protocols_only, tls, 'Only TLS 1.2 and 1.3 accepted', true,
     'ssl_protocols does not list TLSv1 or TLSv1.1.').
fact_text(cloudflare_proxy_enabled, edge, 'Cloudflare proxy enabled', true,
     'The DNS record is proxied (orange cloud).').
fact_text(origin_ip_exposed, edge, 'Origin IP exposed', false,
     'The server answers web requests that do not come through Cloudflare.').
fact_text(app_bound_to_public_interface, app, 'App bound to a public interface', false,
     'The application listens on 0.0.0.0 or a public address instead of 127.0.0.1.').
fact_text(public_app, app, 'Application is publicly reachable', neutral,
     'Anyone on the internet can open it.').
fact_text(debug_mode_enabled, app, 'Debug mode enabled', false,
     'Errors show stack traces or an interactive debugger.').
fact_text(default_admin_path_enabled, app, 'Default admin path enabled', false,
     'The admin area sits at a well-known address such as /admin or /wp-admin.').
fact_text(app_has_rate_limiting, app, 'Application has rate limiting', true,
     'Repeated requests from one client get slowed down or refused.').
fact_text(database_in_use, data, 'Application uses a database', neutral,
     'PostgreSQL, MySQL, MongoDB, or similar.').
fact_text(postgres_publicly_exposed, data, 'PostgreSQL publicly exposed', false,
     'Port 5432 answers from the internet.').
fact_text(database_requires_tls, data, 'Database requires TLS', true,
     'The database refuses connections that are not encrypted.').
fact_text(weak_firewall_posture, data, 'Firewall allows more than it should', false,
     'There is no firewall, or it leaves unneeded ports open.').
fact_text(exposes_phpmyadmin, data, 'phpMyAdmin exposed', false,
     'phpMyAdmin, Adminer, or a similar tool opens from the internet.').
fact_text(exposes_env_file, data, '.env file exposed', false,
     'Opening /.env in a browser returns the file.').
fact_text(exposes_git_directory, data, '.git directory exposed', false,
     'Opening /.git/HEAD in a browser returns the file.').
fact_text(uploads_enabled, uploads, 'File uploads enabled', neutral,
     'Users can send files to the application.').
fact_text(upload_extension_validation, uploads, 'Upload types validated', true,
     'The server accepts only an explicit list of file types.').
fact_text(upload_size_limit, uploads, 'Upload size limited', true,
     'Files over a fixed size are refused.').
fact_text(has_backups, backups, 'Backups configured', true,
     'Data is copied automatically on a schedule.').
fact_text(backups_tested, backups, 'Backups tested', true,
     'You have restored from a backup and it worked.').
fact_text(has_monitoring, monitoring, 'Monitoring configured', true,
     'Something tells you when the service goes down.').
fact_text(has_log_rotation, monitoring, 'Log rotation configured', true,
     'Old logs are compressed and deleted on their own.').
fact_text(production_service, monitoring, 'Production service', neutral,
     'Real users or a business depend on it.').
fact_text(http_redirects_to_https, tls, 'HTTP redirects to HTTPS', true,
     'Opening the http:// address lands on https://.').
fact_text(ssh_bruteforce_protection, ssh, 'SSH login attempts limited', true,
     'fail2ban, CrowdSec, or a firewall rule blocks repeated failures.').
fact_text(app_runs_as_root, app, 'App runs as root', false,
     'The process runs as root, on the host or inside its container.').
fact_text(admin_mfa_enabled, app, 'Admin accounts use two factors', true,
     'Admins confirm a login with an app, a passkey, or a hardware key.').
fact_text(session_cookies_hardened, app, 'Session cookies are Secure and HttpOnly', true,
     'The login cookie carries both flags.').
fact_text(cache_publicly_exposed, data, 'Redis or similar publicly exposed', false,
     'Redis, Memcached, MongoDB, or Elasticsearch answers from the internet.').
fact_text(secrets_in_repository, data, 'Secrets committed to the repository', false,
     'Passwords or API keys are in Git, or were in an earlier commit.').
fact_text(docker_in_use, containers, 'Docker in use', neutral,
     'Any part of the service runs in containers.').
fact_text(docker_api_exposed, containers, 'Docker API reachable over the network', false,
     'dockerd listens on TCP port 2375 or 2376.').
fact_text(docker_socket_mounted, containers, 'Docker socket mounted in a container', false,
     'A container has /var/run/docker.sock as a volume.').
fact_text(containers_privileged, containers, 'Privileged containers running', false,
     'A container uses privileged: true or --privileged.').
fact_text(os_auto_updates, updates, 'System security updates install automatically', true,
     'unattended-upgrades, dnf-automatic, or similar is on.').
fact_text(dependency_scanning, updates, 'Dependencies checked for known flaws', true,
     'Dependabot, npm audit, pip-audit, or similar runs regularly.').
fact_text(backups_offsite, backups, 'Backups stored on another machine', true,
     'A copy lives where an intruder on this server cannot delete it.').
fact_text(sends_email, email, 'The domain sends email', neutral,
     'Mail leaves with your domain in the From address.').
fact_text(domain_has_dmarc, email, 'DMARC policy published', true,
     'A TXT record exists at _dmarc.yourdomain.').

known_fact(Name, Label) :- fact(Name, _, Label, _, _).

fact_group(Id, Label) :- group_text(Id, Label0), tr(Label0, Label).

group_text(ssh, 'SSH access').
group_text(proxy, 'Reverse proxy and headers').
group_text(tls, 'HTTPS and certificates').
group_text(edge, 'Cloudflare and origin').
group_text(app, 'Application').
group_text(data, 'Data and secrets').
group_text(uploads, 'File uploads').
group_text(containers, 'Containers').
group_text(updates, 'Updates').
group_text(backups, 'Backups').
group_text(monitoring, 'Monitoring').
group_text(email, 'Email').

%!  worst_value(?Name, -Value)
%
%   The value to assume when judging how bad an unanswered fact could be.

worst_value(Name, Value) :-
    fact(Name, _, _, Safe, _),
    ( Safe == true -> Value = false ; Value = true ).

default_facts([
    ssh_password_login_enabled(false),
    ssh_port_public(false),
    ssh_root_login_enabled(false),
    nginx_reverse_proxy_enabled(true),
    nginx_has_hsts(false),
    nginx_has_csp(false),
    nginx_has_security_headers(false),
    https_enabled(true),
    tls_auto_renewal_enabled(true),
    tls_modern_protocols_only(true),
    cloudflare_proxy_enabled(false),
    origin_ip_exposed(true),
    app_bound_to_public_interface(false),
    public_app(true),
    debug_mode_enabled(false),
    default_admin_path_enabled(false),
    app_has_rate_limiting(false),
    database_in_use(false),
    postgres_publicly_exposed(false),
    database_requires_tls(false),
    weak_firewall_posture(false),
    exposes_phpmyadmin(false),
    exposes_env_file(false),
    exposes_git_directory(false),
    uploads_enabled(false),
    upload_extension_validation(true),
    upload_size_limit(true),
    has_backups(false),
    backups_tested(false),
    has_monitoring(true),
    has_log_rotation(true),
    production_service(true)
]).

%!  sample_profile(?Id, ?Label, -Facts)
%
%   A profile is every safe value plus the exceptions listed for it.

sample_profile(Id, Label, Facts) :-
    profile(Id, Label0, _, Exceptions),
    tr(Label0, Label),
    findall(Fact,
            (   fact(Name, _, _, Safe, _),
                Exception =.. [Name, _],
                (   memberchk(Exception, Exceptions)
                ->  Fact = Exception
                ;   ( Safe == neutral -> Value = false ; Value = Safe ),
                    Fact =.. [Name, Value]
                )
            ),
            Facts).

profile_summary(Id, Summary) :- profile(Id, _, Summary0, _), tr(Summary0, Summary).

profile(generic_hardened_vps, 'Generic hardened VPS',
        'Key-only SSH, headers in place, tested backups.',
        [ ssh_port_public(true), public_app(true), production_service(true) ]).
profile(weak_vps, 'Weak VPS',
        'Everything left open. Useful for seeing how findings chain together.',
        [ ssh_password_login_enabled(true), ssh_port_public(true), ssh_root_login_enabled(true),
          nginx_reverse_proxy_enabled(false), nginx_has_hsts(false), nginx_has_csp(false),
          nginx_has_security_headers(false), https_enabled(false), tls_auto_renewal_enabled(false),
          tls_modern_protocols_only(false), cloudflare_proxy_enabled(false), origin_ip_exposed(true),
          app_bound_to_public_interface(true), public_app(true), debug_mode_enabled(true),
          default_admin_path_enabled(true), app_has_rate_limiting(false), database_in_use(true),
          postgres_publicly_exposed(true), database_requires_tls(false), weak_firewall_posture(true),
          exposes_phpmyadmin(true), exposes_env_file(true), exposes_git_directory(true),
          uploads_enabled(true), upload_extension_validation(false), upload_size_limit(false),
          has_backups(false), backups_tested(false), has_monitoring(false), has_log_rotation(false),
          production_service(true), http_redirects_to_https(false), ssh_bruteforce_protection(false),
          app_runs_as_root(true), admin_mfa_enabled(false), session_cookies_hardened(false),
          cache_publicly_exposed(true), secrets_in_repository(true), docker_in_use(true),
          docker_api_exposed(true), docker_socket_mounted(true), containers_privileged(true),
          os_auto_updates(false), dependency_scanning(false), backups_offsite(false),
          sends_email(true), domain_has_dmarc(false) ]).
profile(django_nginx, 'Django app behind Nginx',
        'A tidy setup with the usual gaps: /admin, no CSP, backups never restored.',
        [ ssh_port_public(true), nginx_has_csp(false), cloudflare_proxy_enabled(false),
          origin_ip_exposed(true), public_app(true), default_admin_path_enabled(true),
          database_in_use(true), database_requires_tls(false), uploads_enabled(true),
          backups_tested(false), production_service(true), admin_mfa_enabled(false),
          dependency_scanning(false), backups_offsite(false), sends_email(true) ]).
profile(shiny_r_nginx, 'Shiny or R app behind Nginx',
        'An internal dashboard that went public: no rate limits, no CSP.',
        [ ssh_port_public(true), nginx_has_csp(false), cloudflare_proxy_enabled(false),
          origin_ip_exposed(true), public_app(true), app_has_rate_limiting(false),
          database_requires_tls(false), backups_tested(false), production_service(true),
          dependency_scanning(false) ]).
profile(static_cloudflare, 'Static site behind Cloudflare',
        'Little to attack. SSH is the only door left.',
        [ ssh_port_public(true), public_app(true), database_requires_tls(false),
          production_service(true) ]).
profile(api_uploads, 'API service with uploads',
        'Takes files from strangers without checking their type.',
        [ ssh_port_public(true), nginx_has_csp(false), public_app(true),
          app_has_rate_limiting(false), database_in_use(true), uploads_enabled(true),
          upload_extension_validation(false), backups_tested(false), production_service(true),
          docker_in_use(true), app_runs_as_root(true) ]).

%!  facts_from_json(+Input, -Facts, -Problem) is semidet.
%
%   Accepts {"name": true} or [{"name": "...", "value": true}].  Names are
%   matched against known_fact/2 as text, so clients cannot create atoms or
%   terms of their own.  Problem is bound to a message for a bad entry.

facts_from_json(Input, Facts, Problem) :-
    (   is_dict(Input)
    ->  dict_pairs(Input, _, Pairs)
    ;   is_list(Input),
        findall(Name-Value,
                ( member(Item, Input), is_dict(Item),
                  get_dict(name, Item, Name), get_dict(value, Item, Value) ),
                Pairs),
        same_length(Pairs, Input)
    ),
    length(Pairs, Count),
    Count =< 200,
    collect_facts(Pairs, [], Facts0, Problem),
    reverse(Facts0, Facts).

collect_facts([], Facts, Facts, _).
collect_facts([Name0-Value0|Rest], Seen, Facts, Problem) :-
    format(string(Name), "~w", [Name0]),
    (   known_fact(Fact, _),
        atom_string(Fact, Name)
    ->  (   truth_value(Value0, Value)
        ->  Term =.. [Fact, Value],
            Opposite =.. [Fact, _],
            (   memberchk(Opposite, Seen)
            ->  tr("~w is given more than once.", [Name], Problem),
                Facts = []
            ;   Value == unknown
            ->  collect_facts(Rest, Seen, Facts, Problem)
            ;   collect_facts(Rest, [Term|Seen], Facts, Problem)
            )
        ;   tr("~w must be true, false or null.", [Name], Problem),
            Facts = []
        )
    ;   sub_string_max(Name, 60, Short),
        tr("Unknown fact: ~w.", [Short], Problem),
        Facts = []
    ).

truth_value(true, true).
truth_value(false, false).
truth_value(null, unknown).

sub_string_max(String, Max, Short) :-
    (   sub_string(String, 0, Max, _, Short) -> true ; Short = String ).
