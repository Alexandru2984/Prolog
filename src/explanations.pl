:- module(explanations, [risk_doc/5, explanation/2, risk_title/2]).

:- use_module(i18n).

%!  risk_doc(?Id, ?Title, ?Explanation, ?Why, ?CWE)
%
%   Explanation states what the rule concluded.  Why says what an attacker, or
%   bad luck, does with it.  CWE is an identifier number or none.

risk_doc(Id, Title, Explanation, Why, CWE) :-
    risk_text(Id, Title0, Explanation0, Why0, CWE),
    tr(Title0, Title),
    tr(Explanation0, Explanation),
    tr(Why0, Why).

risk_text(ssh_bruteforce, 'SSH accepts passwords from anywhere',
    'SSH password login is enabled and SSH is reachable publicly.',
    'Bots try common and leaked passwords against every public SSH port all day. One weak or reused password on any account is enough to get a shell.', 307).
risk_text(ssh_root_public_login, 'Root can log in over public SSH',
    'Root SSH login is enabled on a publicly reachable SSH service.',
    'Attackers already know the username, and a successful login gives full control with no second step and no trace of who it was.', 250).
risk_text(ssh_password_login_enabled, 'SSH accepts passwords',
    'SSH password login is enabled even though public reachability was not selected.',
    'Anyone who reaches the network, through a VPN or a neighbouring machine, can guess passwords. Keys cannot be guessed.', 309).
risk_text(ssh_public_reachable, 'SSH is open to the internet',
    'SSH is publicly reachable; key-only login lowers the risk but the service still needs monitoring.',
    'With keys only, guessing is hopeless. What remains is a future flaw in the SSH server itself, which would reach you before the patch does.', 668).
risk_text(ssh_no_attempt_limit, 'Failed SSH logins are never blocked',
    'SSH is publicly reachable and nothing blocks repeated failed logins.',
    'Unlimited attempts help password guessing, fill the logs, and hide the one attempt that matters.', 307).
risk_text(app_public_bind, 'The app faces the internet directly',
    'The application is bound to a public interface and no reverse proxy is enabled.',
    'Application servers are not built to face hostile traffic. Slow connections, malformed requests, and missing TLS all land on your code.', 1327).
risk_text(missing_reverse_proxy, 'No reverse proxy in front of the app',
    'A public application is not protected by the expected Nginx reverse proxy boundary.',
    'There is no single place to terminate TLS, limit request sizes, or slow down abuse, so every app has to do all of it correctly.', 693).
risk_text(missing_security_headers, 'Baseline security headers are missing',
    'The public service does not report baseline security headers.',
    'Browsers fall back to permissive behaviour: guessing content types, leaking full addresses to other sites, and allowing your pages inside hidden frames.', 693).
risk_text(missing_csp, 'No Content Security Policy',
    'The public web application does not report a Content Security Policy.',
    'If someone manages to inject a script, nothing stops it from running and sending data elsewhere. A policy turns many such bugs into harmless ones.', 693).
risk_text(missing_https, 'The site works without HTTPS',
    'A public application is reachable without HTTPS enabled.',
    'Everyone between the visitor and the server can read and change the traffic, including passwords and session cookies.', 319).
risk_text(missing_hsts, 'Browsers may still try plain HTTP',
    'HTTPS is enabled but HSTS is missing, allowing downgrade exposure.',
    'The first visit can still start over http://. An attacker on the same Wi-Fi can answer it before your redirect does.', 319).
risk_text(http_not_redirected, 'HTTP does not redirect to HTTPS',
    'HTTPS is enabled but the plain HTTP address still serves the site.',
    'Old links and typed addresses keep visitors on an unencrypted copy of the site, where logins travel in the clear.', 319).
risk_text(tls_no_auto_renewal, 'Certificates are renewed by hand',
    'HTTPS is enabled but automatic certificate renewal is not configured.',
    'The certificate will expire at some point nobody remembers, and every visitor gets a full-page browser warning.', 324).
risk_text(legacy_tls_protocols, 'Old TLS versions are still accepted',
    'TLS is enabled but legacy protocol versions are still allowed.',
    'TLS 1.0 and 1.1 have known weaknesses and no current browser needs them. Leaving them on only helps someone forcing a downgrade.', 327).
risk_text(origin_exposed_without_proxy, 'The origin server is directly exposed',
    'Cloudflare proxying is disabled and the origin IP is exposed.',
    'Traffic floods and scans hit the server itself, with nothing in front to absorb or filter them.', 668).
risk_text(cloudflare_proxy_disabled, 'No proxy network in front of the site',
    'Cloudflare proxying is disabled for a public application.',
    'The server handles every request on its own, including floods and scans. A proxy network filters most of them first.', 693).
risk_text(origin_ip_exposed, 'Cloudflare can be bypassed',
    'Cloudflare proxying is enabled but the origin IP is still exposed.',
    'Anyone who finds the origin address skips the firewall, the rate limits, and the caching you set up at Cloudflare.', 668).
risk_text(debug_public_app, 'Debug mode is on in public',
    'Debug mode is enabled on a public application.',
    'Error pages reveal code, settings, and secrets. Some debuggers let the visitor run code on the server.', 489).
risk_text(app_public_interface, 'The app can be reached around Nginx',
    'The app is bound to a public interface even though Nginx is present.',
    'Connecting to the application port directly skips TLS, limits, and access rules set in Nginx.', 1327).
risk_text(default_admin_path, 'The admin login is easy to find',
    'A default admin path is enabled on a public application.',
    'Scanners request /admin and /wp-admin on every site they see, then start on passwords.', 668).
risk_text(missing_rate_limiting, 'No limit on repeated requests',
    'A public application lacks rate limiting.',
    'One script can guess passwords, scrape everything, or keep an expensive page busy until the site stops responding.', 770).
risk_text(env_file_exposed, 'The .env file can be downloaded',
    'An environment file is exposed publicly, which can leak secrets.',
    'It usually holds the database password, API keys, and the key that signs sessions. Bots request this file on every site they find.', 552).
risk_text(git_directory_exposed, 'The .git directory can be downloaded',
    'A .git directory is exposed publicly, which can leak source and history.',
    'Tools rebuild the whole repository from it, including secrets that were deleted in later commits.', 527).
risk_text(phpmyadmin_exposed, 'The database admin tool is public',
    'phpMyAdmin is exposed on a public application surface.',
    'It puts a login form for your database on the internet, and its own past flaws are well catalogued.', 668).
risk_text(app_runs_as_root, 'The app runs as root',
    'The application process has root privileges.',
    'Any flaw that lets someone run a command in the app hands over the whole machine instead of one limited account.', 250).
risk_text(admin_without_mfa, 'Admins log in with only a password',
    'Admin accounts on a public application do not use a second factor.',
    'A password reused on a site that was breached opens your admin area. A second factor stops that.', 308).
risk_text(weak_session_cookies, 'Session cookies lack protection',
    'Session cookies on a public application are missing the Secure or HttpOnly flag.',
    'Without HttpOnly an injected script can read the login cookie. Without Secure it can travel over plain HTTP.', 614).
risk_text(secrets_in_repository, 'Secrets are stored in Git',
    'Credentials are committed to the repository.',
    'Everyone with a clone, a fork, or an old laptop has them, and deleting the file later does not remove them from history.', 798).
risk_text(database_public_weak_firewall, 'PostgreSQL is open to the internet',
    'PostgreSQL is publicly exposed and firewall posture is weak.',
    'Nothing stands between the internet and your data except database passwords, and attempts on them are not filtered.', 668).
risk_text(postgres_public_exposure, 'PostgreSQL answers from the internet',
    'PostgreSQL is reachable from the public internet.',
    'Bots guess passwords on port 5432 constantly, and a new PostgreSQL flaw would be usable against you right away.', 668).
risk_text(database_tls_not_required, 'Database traffic may be unencrypted',
    'The database connection does not require TLS for a public production service.',
    'If the database is on another machine, queries and results cross the network readable. On the same machine this matters much less.', 319).
risk_text(cache_publicly_exposed, 'Redis or a similar store is public',
    'An in-memory store or document database is reachable from the internet.',
    'Many of these ship without a password. Attackers read sessions, wipe the data for ransom, or use the store to write files on the server.', 306).
risk_text(unsafe_upload_extensions, 'Any file type can be uploaded',
    'Uploads are enabled without extension validation.',
    'A script uploaded as a profile picture may run when someone opens its address. That is a full takeover of the app.', 434).
risk_text(missing_upload_size_limit, 'Uploads have no size limit',
    'Uploads are enabled without a configured size limit.',
    'A few very large files fill the disk or the memory, and the service goes down with them.', 770).
risk_text(docker_api_exposed, 'The Docker API is open to the network',
    'The Docker daemon accepts connections over the network.',
    'Whoever reaches it can start a container that mounts the whole disk. It is root access without a password.', 306).
risk_text(docker_socket_mounted, 'A container controls Docker',
    'The Docker socket is mounted inside a container.',
    'Code running in that container can start another one with full access to the host. The isolation is gone.', 250).
risk_text(privileged_containers, 'Containers run in privileged mode',
    'At least one container runs with privileged mode enabled.',
    'A privileged container can reach host devices and kernel settings, so breaking into it is close to breaking into the server.', 250).
risk_text(no_system_updates, 'System updates wait for you',
    'Operating system security updates are not installed automatically.',
    'Working exploits often appear days after a fix is published. The gap lasts until someone remembers to log in.', 1395).
risk_text(dependencies_unchecked, 'Dependencies are not checked for flaws',
    'Application dependencies are not checked for known vulnerabilities.',
    'Most of your running code was written by others. Without a check, you learn about a flaw in it from the attacker.', 1395).
risk_text(no_backups_production, 'There are no backups',
    'The service is marked production but backups are not configured.',
    'A failed disk, a wrong command, or ransomware ends the service for good.', none).
risk_text(backups_not_tested, 'Backups have never been restored',
    'Backups exist but restore testing is not confirmed.',
    'Backups fail silently: empty dumps, missing folders, lost keys. The first restore should not happen during an outage.', none).
risk_text(backups_not_offsite, 'Backups live on the same server',
    'Backups exist but are kept only on the server they protect.',
    'Whatever destroys the server destroys them too, and ransomware looks for them first.', none).
risk_text(no_monitoring_production, 'Nobody is told when it breaks',
    'The service is production but monitoring is not configured.',
    'You find out about outages, full disks, and break-ins from users, hours late.', 778).
risk_text(missing_log_rotation, 'Logs grow without limit',
    'Log rotation is not configured.',
    'Logs eventually fill the disk, and a full disk stops databases and logins.', 400).
risk_text(missing_dmarc, 'Anyone can send mail as your domain',
    'The domain sends email but publishes no DMARC policy.',
    'Receivers have no instruction to reject forged mail, so phishing in your name reaches your own customers.', 290).

explanation(Id, Text) :- risk_doc(Id, _, Text, _, _).

risk_title(Id, Title) :- risk_doc(Id, Title, _, _, _).
