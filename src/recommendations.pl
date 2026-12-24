:- module(recommendations, [
    remedy/2,
    action/4,
    recommendation/3,
    snippet/4,
    checklist_item/2
]).

:- use_module(i18n).

%!  remedy(?RiskId, ?ActionId)

remedy(ssh_bruteforce, disable_ssh_password_login).
remedy(ssh_password_login_enabled, disable_ssh_password_login).
remedy(ssh_root_public_login, disable_root_ssh_login).
remedy(ssh_public_reachable, restrict_ssh_sources).
remedy(ssh_no_attempt_limit, limit_ssh_attempts).
remedy(app_public_bind, bind_app_to_loopback).
remedy(app_public_interface, bind_app_to_loopback).
remedy(missing_reverse_proxy, add_nginx_reverse_proxy).
remedy(missing_security_headers, add_security_headers).
remedy(missing_csp, enable_csp).
remedy(missing_https, enable_https).
remedy(missing_hsts, enable_hsts).
remedy(http_not_redirected, redirect_http).
remedy(tls_no_auto_renewal, enable_cert_renewal).
remedy(legacy_tls_protocols, disable_legacy_tls).
remedy(origin_exposed_without_proxy, enable_cloudflare_proxy).
remedy(cloudflare_proxy_disabled, enable_cloudflare_proxy).
remedy(origin_ip_exposed, lock_origin_firewall).
remedy(debug_public_app, disable_debug_mode).
remedy(default_admin_path, protect_admin_path).
remedy(missing_rate_limiting, add_rate_limiting).
remedy(env_file_exposed, block_env_files).
remedy(git_directory_exposed, block_git_directory).
remedy(phpmyadmin_exposed, restrict_phpmyadmin).
remedy(app_runs_as_root, run_app_unprivileged).
remedy(admin_without_mfa, require_admin_mfa).
remedy(weak_session_cookies, harden_session_cookies).
remedy(secrets_in_repository, remove_secrets_from_git).
remedy(database_public_weak_firewall, close_database_public_access).
remedy(postgres_public_exposure, close_database_public_access).
remedy(database_tls_not_required, require_database_tls).
remedy(cache_publicly_exposed, close_cache_public_access).
remedy(unsafe_upload_extensions, validate_upload_extensions).
remedy(missing_upload_size_limit, set_upload_size_limit).
remedy(docker_api_exposed, close_docker_api).
remedy(docker_socket_mounted, unmount_docker_socket).
remedy(privileged_containers, drop_container_privileges).
remedy(no_system_updates, enable_system_updates).
remedy(dependencies_unchecked, scan_dependencies).
remedy(no_backups_production, configure_backups).
remedy(backups_not_tested, test_restore_process).
remedy(backups_not_offsite, copy_backups_offsite).
remedy(no_monitoring_production, add_monitoring).
remedy(missing_log_rotation, enable_log_rotation).
remedy(missing_dmarc, publish_dmarc).

%!  action(?ActionId, ?Text, ?Effort, ?Sets)
%
%   Effort is small, medium or large.  Sets lists the facts that become true
%   once the action is done; the planner applies them and audits again.

action(Id, Text, Effort, Sets) :-
    action_text(Id, Text0, Effort, Sets),
    tr(Text0, Text).

action_text(disable_ssh_password_login, 'Disable SSH password login and require key-based authentication.', small,
       [ssh_password_login_enabled(false)]).
action_text(disable_root_ssh_login, 'Disable direct root SSH login and use a named sudo-capable user.', small,
       [ssh_root_login_enabled(false)]).
action_text(restrict_ssh_sources, 'Restrict SSH by firewall allowlist or VPN when practical.', medium,
       [ssh_port_public(false)]).
action_text(limit_ssh_attempts, 'Install fail2ban or CrowdSec to block repeated failed logins.', small,
       [ssh_bruteforce_protection(true)]).
action_text(bind_app_to_loopback, 'Bind the application to 127.0.0.1 and expose it only through Nginx.', small,
       [app_bound_to_public_interface(false)]).
action_text(add_nginx_reverse_proxy, 'Place the application behind Nginx with explicit proxy headers and timeouts.', medium,
       [nginx_reverse_proxy_enabled(true)]).
action_text(add_security_headers, 'Add baseline security headers such as X-Content-Type-Options and Referrer-Policy.', small,
       [nginx_has_security_headers(true)]).
action_text(enable_csp, 'Define a Content Security Policy. Start in report-only mode, then enforce it.', medium,
       [nginx_has_csp(true)]).
action_text(enable_https, 'Enable HTTPS with a free certificate and redirect HTTP to it.', small,
       [https_enabled(true), http_redirects_to_https(true), tls_auto_renewal_enabled(true), tls_modern_protocols_only(true)]).
action_text(enable_hsts, 'Enable HSTS after confirming HTTPS works for all subpaths.', small,
       [nginx_has_hsts(true)]).
action_text(redirect_http, 'Redirect every HTTP request to HTTPS.', small,
       [http_redirects_to_https(true)]).
action_text(enable_cert_renewal, 'Enable automatic certificate renewal and monitor renewal failures.', small,
       [tls_auto_renewal_enabled(true)]).
action_text(disable_legacy_tls, 'Accept only TLS 1.2 and 1.3.', small,
       [tls_modern_protocols_only(true)]).
action_text(enable_cloudflare_proxy, 'Enable Cloudflare proxying, then accept web traffic only from Cloudflare.', medium,
       [cloudflare_proxy_enabled(true), origin_ip_exposed(false)]).
action_text(lock_origin_firewall, 'Restrict origin firewall rules to Cloudflare ranges, or use a tunnel.', medium,
       [origin_ip_exposed(false)]).
action_text(disable_debug_mode, 'Disable debug mode before exposing the application publicly.', small,
       [debug_mode_enabled(false)]).
action_text(protect_admin_path, 'Restrict the admin path to a VPN or known addresses, or put a login proxy in front.', small,
       [default_admin_path_enabled(false)]).
action_text(add_rate_limiting, 'Add rate limiting at Nginx, the application layer, or both.', small,
       [app_has_rate_limiting(true)]).
action_text(block_env_files, 'Block access to .env files and rotate every secret they contained.', small,
       [exposes_env_file(false)]).
action_text(block_git_directory, 'Block access to .git and deploy without it. Rotate any secret in its history.', small,
       [exposes_git_directory(false)]).
action_text(restrict_phpmyadmin, 'Take phpMyAdmin off the internet and reach it through an SSH tunnel.', small,
       [exposes_phpmyadmin(false)]).
action_text(run_app_unprivileged, 'Run the application as its own unprivileged user.', medium,
       [app_runs_as_root(false)]).
action_text(require_admin_mfa, 'Require a second factor for every admin account.', medium,
       [admin_mfa_enabled(true)]).
action_text(harden_session_cookies, 'Set Secure, HttpOnly, and SameSite on session cookies.', small,
       [session_cookies_hardened(true)]).
action_text(remove_secrets_from_git, 'Rotate the exposed secrets first, then move them out of the repository.', medium,
       [secrets_in_repository(false)]).
action_text(close_database_public_access, 'Bind PostgreSQL to localhost or a private network and close port 5432.', small,
       [postgres_publicly_exposed(false)]).
action_text(require_database_tls, 'Require TLS for database connections that cross host or network boundaries.', medium,
       [database_requires_tls(true)]).
action_text(close_cache_public_access, 'Bind the store to localhost, set a password, and close its port.', small,
       [cache_publicly_exposed(false)]).
action_text(validate_upload_extensions, 'Validate upload extensions and content type using an allowlist.', medium,
       [upload_extension_validation(true)]).
action_text(set_upload_size_limit, 'Set strict upload size limits at Nginx and application layers.', small,
       [upload_size_limit(true)]).
action_text(close_docker_api, 'Stop dockerd from listening on TCP. Use SSH for remote access.', small,
       [docker_api_exposed(false)]).
action_text(unmount_docker_socket, 'Remove the Docker socket mount, or put a filtering proxy in front of it.', medium,
       [docker_socket_mounted(false)]).
action_text(drop_container_privileges, 'Remove privileged mode and add back only the capabilities you need.', medium,
       [containers_privileged(false)]).
action_text(enable_system_updates, 'Turn on automatic security updates for the operating system.', small,
       [os_auto_updates(true)]).
action_text(scan_dependencies, 'Check dependencies for known vulnerabilities on every push.', small,
       [dependency_scanning(true)]).
action_text(configure_backups, 'Configure automated backups and store them away from the host.', medium,
       [has_backups(true), backups_offsite(true)]).
action_text(test_restore_process, 'Run and document restore tests on a regular schedule.', medium,
       [backups_tested(true)]).
action_text(copy_backups_offsite, 'Send backups to another provider, with credentials that cannot delete old copies.', medium,
       [backups_offsite(true)]).
action_text(add_monitoring, 'Add uptime, resource, certificate, and application health monitoring.', medium,
       [has_monitoring(true)]).
action_text(enable_log_rotation, 'Enable log rotation and retention limits.', small,
       [has_log_rotation(true)]).
action_text(publish_dmarc, 'Publish SPF, DKIM, and a DMARC policy. Begin with p=none and tighten it.', medium,
       [domain_has_dmarc(true)]).

%!  recommendation(?RiskId, ?ActionId, ?Text)

recommendation(Risk, Action, Text) :-
    remedy(Risk, Action),
    action(Action, Text, _, _).

%!  snippet(?ActionId, ?Language, ?Place, ?Code)
%
%   Place says where the code goes: a file path, or 'Shell'.

snippet(Id, Language, Place, Code) :-
    snippet_text(Id, Language, Place0, Code0),
    tr(Place0, Place),
    localized_code(Code0, Code).

snippet_text(disable_ssh_password_login, ssh, '/etc/ssh/sshd_config.d/10-keys-only.conf',
"PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes

# Before you close this session: sudo sshd -t, reload ssh,
# then confirm a new key login works from a second terminal.").
snippet_text(disable_root_ssh_login, ssh, '/etc/ssh/sshd_config.d/20-no-root.conf',
"PermitRootLogin no").
snippet_text(restrict_ssh_sources, shell, 'Shell',
"# Replace 203.0.113.7 with your own address.
sudo ufw allow from 203.0.113.7 to any port 22 proto tcp
sudo ufw delete allow 22/tcp").
snippet_text(limit_ssh_attempts, ini, '/etc/fail2ban/jail.d/sshd.local',
"[sshd]
enabled  = true
maxretry = 5
findtime = 10m
bantime  = 1h").
snippet_text(bind_app_to_loopback, shell, 'Shell',
"# Find what listens on every interface:
sudo ss -ltnp | grep -E '0\\.0\\.0\\.0|\\[::\\]'

# Then change the bind address, for example:
gunicorn --bind 127.0.0.1:8000 app:app
docker run -p 127.0.0.1:8000:8000 my-app").
snippet_text(add_nginx_reverse_proxy, nginx, '/etc/nginx/sites-available/app.conf',
"location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 5s;
    proxy_read_timeout 60s;
}").
snippet_text(add_security_headers, nginx, 'Nginx server block',
"add_header X-Content-Type-Options \"nosniff\" always;
add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;
add_header X-Frame-Options \"DENY\" always;").
snippet_text(enable_csp, nginx, 'Nginx server block',
"# Reports violations without blocking. Rename the header to
# Content-Security-Policy once the browser console stays quiet.
add_header Content-Security-Policy-Report-Only \"default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'\" always;").
snippet_text(enable_https, shell, 'Shell',
"sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx --redirect -d example.com").
snippet_text(enable_hsts, nginx, 'Nginx server block',
"# Start with five minutes. Raise to 31536000 (a year) when all is well.
add_header Strict-Transport-Security \"max-age=300\" always;").
snippet_text(redirect_http, nginx, 'Nginx port 80 server block',
"server {
    listen 80;
    listen [::]:80;
    server_name example.com;
    return 301 https://$host$request_uri;
}").
snippet_text(enable_cert_renewal, shell, 'Shell',
"systemctl list-timers | grep certbot
sudo certbot renew --dry-run").
snippet_text(disable_legacy_tls, nginx, 'Nginx server block',
"ssl_protocols TLSv1.2 TLSv1.3;").
snippet_text(lock_origin_firewall, shell, 'Shell',
"# Allow HTTPS from Cloudflare only.
for range in $(curl -fsS https://www.cloudflare.com/ips-v4); do
  sudo ufw allow from \"$range\" to any port 443 proto tcp
done
sudo ufw delete allow 443/tcp").
snippet_text(disable_debug_mode, shell, 'Application environment',
"# Django
DEBUG=False
# Flask
FLASK_DEBUG=0
# Laravel
APP_DEBUG=false
# Node.js
NODE_ENV=production").
snippet_text(protect_admin_path, nginx, 'Nginx server block',
"location /admin {
    allow 203.0.113.7;   # your address
    deny all;
    proxy_pass http://127.0.0.1:8000;
}").
snippet_text(add_rate_limiting, nginx, '/etc/nginx/nginx.conf and the server block',
"# In the http block:
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;

# In the server block:
location /login {
    limit_req zone=login burst=5 nodelay;
    limit_req_status 429;
    proxy_pass http://127.0.0.1:8000;
}").
snippet_text(block_env_files, nginx, 'Nginx server block',
"# Hides every dotfile except the ACME challenge folder.
location ~ /\\.(?!well-known) {
    deny all;
}").
snippet_text(block_git_directory, nginx, 'Nginx server block',
"location ~ /\\.(?!well-known) {
    deny all;
}").
snippet_text(restrict_phpmyadmin, shell, 'Your own computer',
"# With phpMyAdmin bound to 127.0.0.1:8081 on the server:
ssh -N -L 8081:127.0.0.1:8081 you@example.com
# Then open http://localhost:8081").
snippet_text(run_app_unprivileged, ini, '/etc/systemd/system/app.service',
"[Service]
User=app
Group=app
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/app").
snippet_text(harden_session_cookies, http, 'Response header',
"Set-Cookie: __Host-session=VALUE; Path=/; Secure; HttpOnly; SameSite=Lax").
snippet_text(remove_secrets_from_git, shell, 'Shell',
"# Rotate the secret with its provider first. Then:
git rm --cached .env
echo '.env' >> .gitignore
git commit -m 'Stop tracking .env'

# Look for others:
gitleaks git .").
snippet_text(close_database_public_access, ini, 'postgresql.conf',
"listen_addresses = 'localhost'").
snippet_text(require_database_tls, sql, 'postgresql.conf and pg_hba.conf',
"# postgresql.conf
ssl = on

# pg_hba.conf: hostssl refuses unencrypted clients
hostssl  appdb  appuser  10.0.0.0/24  scram-sha-256").
snippet_text(close_cache_public_access, ini, '/etc/redis/redis.conf',
"bind 127.0.0.1 -::1
protected-mode yes
requirepass use-a-long-random-value").
snippet_text(set_upload_size_limit, nginx, 'Nginx server block',
"client_max_body_size 5m;").
snippet_text(close_docker_api, shell, 'Shell',
"# Should print nothing:
sudo ss -ltnp | grep dockerd

# Remove tcp:// entries from /etc/docker/daemon.json or the unit file,
# restart Docker, and manage it over SSH instead:
docker context create server --docker 'host=ssh://you@example.com'").
snippet_text(drop_container_privileges, yaml, 'compose.yaml',
"services:
  app:
    # privileged: true   <- remove
    user: \"1000:1000\"
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    read_only: true").
snippet_text(enable_system_updates, shell, 'Shell',
"# Debian and Ubuntu
sudo apt install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades").
snippet_text(scan_dependencies, yaml, '.github/dependabot.yml',
"version: 2
updates:
  - package-ecosystem: npm   # or pip, gomod, composer, docker
    directory: /
    schedule:
      interval: weekly").
snippet_text(configure_backups, shell, 'Shell',
"# restic encrypts, deduplicates, and works with most storage.
restic -r s3:s3.example.com/backups init
pg_dump -Fc appdb > /var/backups/appdb.dump
restic -r s3:s3.example.com/backups backup /var/backups /var/lib/app").
snippet_text(test_restore_process, shell, 'Shell',
"restic -r s3:s3.example.com/backups restore latest --target /tmp/restore
createdb restore_test
pg_restore -d restore_test /tmp/restore/var/backups/appdb.dump").
snippet_text(enable_log_rotation, conf, '/etc/logrotate.d/app',
"/var/log/app/*.log {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
}").
snippet_text(publish_dmarc, dns, 'DNS',
"_dmarc.example.com.  TXT  \"v=DMARC1; p=none; rua=mailto:dmarc@example.com\"").

checklist_item(Id, Text) :- checklist_text(Id, Text0), tr(Text0, Text).

checklist_text(verify_firewall, 'Confirm only intended public ports are open.').
checklist_text(loopback_binding, 'Confirm app processes bind to 127.0.0.1 unless they must be public.').
checklist_text(secret_rotation, 'Rotate secrets after any suspected exposure.').
checklist_text(cert_renewal, 'Monitor TLS certificate renewal.').
checklist_text(restore_drill, 'Schedule recurring backup restore drills.').
checklist_text(logging, 'Verify logs rotate and do not expose secrets.').
