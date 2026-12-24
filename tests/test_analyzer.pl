:- module(test_analyzer, []).
:- use_module(library(plunit)).
:- use_module(library(lists)).
:- use_module('../src/analyzer').
:- use_module('../src/analyze_nginx').
:- use_module('../src/facts').

lines(Lines, Text) :- atomic_list_concat(Lines, '\n', Atom), atom_string(Atom, Text).

report(Kind, Lines, Report) :- lines(Lines, Text), analyze(Kind, Text, report(Report)).

issue(Report, Line, Severity, Part) :-
    member(I, Report.issues),
    get_dict(line, I, Line), get_dict(severity, I, Severity), get_dict(title, I, Title),
    sub_string(Title, _, _, _, Part), !.

:- begin_tests(analyze_sshd).

test(weak, [nondet]) :-
    report(sshd, ["Port 22", "PermitRootLogin yes", "#PasswordAuthentication no", "PermitEmptyPasswords yes",
                  "Ciphers aes256-gcm@openssh.com,aes128-cbc"], R),
    assertion(issue(R, 2, high, "Root can log in")),
    assertion(issue(R, 0, high, "Passwords are accepted")),
    assertion(issue(R, 4, critical, "without a password")),
    assertion(issue(R, 5, medium, "Weak algorithms")),
    assertion(R.facts == [ssh_password_login_enabled(true), ssh_root_login_enabled(true)]).
test(first_value_wins) :-
    report(sshd, ["PasswordAuthentication no", "KbdInteractiveAuthentication no", "PasswordAuthentication yes", "PermitRootLogin no"], R),
    assertion(R.issues == []),
    assertion(R.facts == [ssh_password_login_enabled(false), ssh_root_login_enabled(false)]).
test(match_block, [nondet]) :-
    report(sshd, ["PasswordAuthentication no", "KbdInteractiveAuthentication no", "Match User bob", "  PasswordAuthentication yes"], R),
    assertion(issue(R, 4, medium, "Match block")),
    assertion(memberchk(ssh_password_login_enabled(false), R.facts)).

:- end_tests(analyze_sshd).

:- begin_tests(analyze_nginx).

test(tree) :-
    parse_nginx("a 'x;y' \"${z}\"; # c }\nb ${v}q { c; }\n", Parsed),
    assertion(Parsed == config([d(1, "a", ["x;y", "${z}"], none), d(2, "b", ["${v}q"], [d(2, "c", [], none)])])).
test(syntax_errors, [forall(member(Text-Line, ["server {\n listen 80;"-0, "}\n"-1, "a;\nlisten 80\n"-2, "{ a; }"-1]))]) :-
    parse_nginx(Text, error(L, _)),
    assertion(L == Line).
test(weak, [nondet]) :-
    report(nginx, [ "server {", "  listen 80;", "  server_name a.example;", "  root /srv;", "}",
                    "server {", "  listen 443 ssl;", "  ssl_protocols TLSv1 TLSv1.2;",
                    "  add_header X-Content-Type-Options nosniff;",
                    "  location /img { alias /data/img/; }",
                    "  location /x { add_header Cache-Control no-store; proxy_pass http://$http_x_target; }",
                    "  location /go { return 302 https://a.example$uri; }", "  autoindex on;", "}" ], R),
    assertion(issue(R, 1, medium, "without a redirect")),
    assertion(issue(R, 8, high, "Old TLS")),
    assertion(issue(R, 10, high, "outside the folder")),
    assertion(issue(R, 11, medium, "headers disappear")),
    assertion(issue(R, 11, high, "choose where requests go")),
    assertion(issue(R, 12, medium, "Line breaks")),
    assertion(issue(R, 13, medium, "Folder contents")),
    assertion(issue(R, 6, medium, "Content Security Policy")),
    Facts = R.facts,
    assertion(memberchk(tls_modern_protocols_only(false), Facts)),
    assertion(memberchk(http_redirects_to_https(false), Facts)),
    assertion(memberchk(nginx_has_hsts(false), Facts)).
test(good) :-
    report(nginx, [ "http {", "  server_tokens off;", "  add_header Strict-Transport-Security 'max-age=31536000' always;",
                    "  add_header Content-Security-Policy \"default-src 'self'\" always;",
                    "  add_header X-Content-Type-Options nosniff; add_header Referrer-Policy no-referrer;",
                    "  server { listen 80; return 301 https://$host$request_uri; }",
                    "  server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; location / { proxy_pass http://127.0.0.1:3000; limit_req zone=a; } }", "}" ], R),
    assertion(R.issues == []),
    Facts = R.facts,
    forall(member(F, [nginx_has_hsts(true), nginx_has_csp(true), nginx_has_security_headers(true), app_has_rate_limiting(true),
                      http_redirects_to_https(true), tls_modern_protocols_only(true), nginx_reverse_proxy_enabled(true)]),
           assertion(memberchk(F, Facts))).

:- end_tests(analyze_nginx).

:- begin_tests(analyze_headers).

test(last_block_counts, [nondet]) :-
    report(headers, ["HTTP/1.1 301 Moved", "Location: https://a.example/", "", "HTTP/2 200", "server: nginx/1.18.0",
                     "content-security-policy: script-src 'self' 'unsafe-inline'", "set-cookie: sid=1; Path=/"], R),
    assertion(issue(R, 5, low, "version")),
    assertion(issue(R, 6, medium, "inline scripts")),
    assertion(issue(R, 7, medium, "Cookie sid lacks Secure, HttpOnly, SameSite")),
    assertion(issue(R, 0, medium, "Strict-Transport-Security")),
    Facts = R.facts,
    assertion(memberchk(nginx_has_csp(true), Facts)),
    assertion(memberchk(session_cookies_hardened(false), Facts)),
    assertion(\+ memberchk(https_enabled(_), Facts)).
test(nonce_makes_inline_fine) :-
    report(headers, ["content-security-policy: script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"], R),
    assertion(\+ issue(R, _, _, "inline scripts")),
    assertion(\+ issue(R, _, _, "frame this page")).

:- end_tests(analyze_headers).

:- begin_tests(analyze_compose).

test(weak, [nondet]) :-
    report(compose, [ "services:", "  db:", "    image: postgres", "    ports:", "      - \"5432:5432\"",
                      "    environment:", "      - TZ=UTC", "      - POSTGRES_PASSWORD=hunter2",
                      "  agent:", "    image: agent:1.2", "    user: root", "    privileged: true",
                      "    volumes:", "      - /var/run/docker.sock:/var/run/docker.sock" ], R),
    assertion(issue(R, 5, critical, "PostgreSQL")),
    assertion(issue(R, 8, medium, "POSTGRES_PASSWORD")),
    assertion(issue(R, 3, low, "no fixed image version")),
    assertion(issue(R, 12, high, "privileged")),
    assertion(issue(R, 14, high, "control Docker")),
    assertion(issue(R, 11, medium, "root on purpose")),
    Facts = R.facts,
    assertion(memberchk(docker_socket_mounted(true), Facts)),
    assertion(memberchk(postgres_publicly_exposed(true), Facts)).
test(secrets_never_echoed) :-
    report(compose, ["services:", "  a:", "    image: a:1", "    environment:", "      API_TOKEN: hunter2"], R),
    format(string(All), "~q", [R]),
    assertion(\+ sub_string(All, _, _, _, "hunter2")).
test(good) :-
    report(compose, ["services:", "  app:", "    image: app:2.1", "    ports: [\"127.0.0.1:8000:8000\"]",
                     "    environment:", "      DB_PASSWORD: ${DB_PASSWORD}"], R),
    assertion(R.issues == []).
test(not_yaml) :-
    analyze(compose, "a: [", Outcome),
    assertion(Outcome = problem(_)).

:- end_tests(analyze_compose).

:- begin_tests(analyzer).

test(detects, [forall(member(Text-Kind, [ "HTTP/2 200\nserver: x"-headers, "server { listen 80; }"-nginx,
                                          "Port 22\nPermitRootLogin no"-sshd, "services:\n  a: {image: b}"-compose ]))]) :-
    detect_kind(Text, Found), assertion(Found == Kind).
test(refuses, [forall(member(Text, ["", "  \n "]))]) :-
    analyze(auto, Text, Outcome), assertion(Outcome = problem(_)).
test(refuses_large) :-
    length(Codes, 70000), maplist(=(0'a), Codes), string_codes(Text, Codes),
    analyze(auto, Text, Outcome), assertion(Outcome = problem(_)).
test(facts_are_known, [forall(member(Kind-Text, [ headers-"server: x", nginx-"server { listen 443 ssl; listen 80; client_max_body_size 1m; }",
                                                  sshd-"Port 22", compose-"services: {a: {image: postgres}}" ]))]) :-
    analyze(Kind, Text, report(R)),
    forall(member(F, R.facts), ( functor(F, Name, 1), assertion(known_fact(Name, _)) )).
test(survives_noise, [forall(( member(Kind, [headers, nginx, sshd, compose]),
                               member(Text, ["\\", "\"", "'{;", "$", "${", ":", "=", "- - -", "a: &a [*a,*a]", "\u0000x", "services: [1]", "services: {a: 1}"]) ))]) :-
    analyze(Kind, Text, Outcome),
    assertion(( Outcome = report(_) ; Outcome = problem(_) )).

:- end_tests(analyzer).
