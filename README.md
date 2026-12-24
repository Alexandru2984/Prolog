# Prolog Security

A security audit for servers and web applications that shows its reasoning. You describe a setup or paste a configuration file; SWI-Prolog rules infer the risks, prove each one from your answers, and put the fixes in order.

Live at <https://prolog.micutu.com>, and in Romanian at <https://prolog.micutu.com/ro/>. Free, no account needed.

## What it does

| Page | Purpose |
| --- | --- |
| `/audit` | 48 questions answered yes, no, or not sure, with a live score while you answer |
| `/r/CODE` | The report: findings with proof, fix snippets, fix order, attack paths, and open questions. Also as `.json` and `.md` |
| `/analyze` | Line-by-line checks of `sshd_config`, Nginx, HTTP response headers, and Docker Compose files |
| `/rules` | The 45 rules, each with premises, reasons, a fix, and its Prolog clause |
| `/console` | Restricted Prolog queries over the rules and an audit |
| `/compare` | What changed between two reports |
| `/badge/CODE.svg` | A badge with the self-assessed score |
| `/api` | JSON API, described in `/api/openapi.json` |
| `/probe`, `/sessions` | For the administrator: live header and certificate check, saved reports |

Answers are not stored. They are encoded in the report address, so the link is the report. Pages work without JavaScript; the live previews need it.

## How it reasons

Facts are true, false, or unknown. An unknown fact never fires a rule and never lowers the score; the report instead shows how low the score could go and which questions matter most.

A rule is data, not code. This lets one definition drive the audit, the proofs, the fix planner, the rule pages, the console, and the browser preview:

```prolog
rule(env_file_exposed, critical, [exposes_env_file(true)]).
```

The score starts at 100. Findings subtract 25 (critical), 15 (high), 8 (medium), 3 (low), or 0 (info). When a specific rule and a general one describe the same problem, only the specific one counts.

| Score | Posture |
| --- | --- |
| 90 to 100 | strong |
| 75 to 89 | good |
| 50 to 74 | needs attention |
| 25 to 49 | weak |
| 0 to 24 | critical |

The result is only as good as the answers and the rule set. It does not replace a professional audit.

## Run it

You need SWI-Prolog 9.2 or later with its HTTP, SSL, and YAML packages.

```bash
cp .env.example .env && chmod 600 .env
swipl -q -f server.pl -- --port 3050
```

The server listens on `127.0.0.1` and expects a reverse proxy that adds TLS and security headers.

### Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `APP_HOST` | `127.0.0.1` | Address to listen on |
| `APP_PORT` | `3050` | Port, unless `--port` is given |
| `SITE_ORIGIN` | `https://prolog.micutu.com` | Origin used in canonical links, the sitemap, and badges |
| `SECURITY_CONTACT` | none | Contact published in `/.well-known/security.txt`, as a `mailto:` or `https:` address |
| `APP_USERNAME` | `admin` | Admin user name |
| `APP_PASSWORD_HASH` | none | Admin password hash, preferred |
| `APP_PASSWORD` | none | Admin password in plain text, used only when there is no hash |
| `PUBLIC_PROBE` | `false` | Let visitors use the live site check |

### Admin account

Login is off until a password or a hash is set. Create a hash without leaving the password in the shell history:

```bash
read -rsp 'Password: ' P; echo
printf '%s' "$P" | swipl -q -g "use_module(library(crypto)), read_string(user_input, _, P), crypto_password_hash(P, H), writeln(H), halt"; unset P
```

Five failed logins lock an address out for 15 minutes. Sessions end after one hour idle, or 12 hours in any case.

## API

```bash
curl -s https://prolog.micutu.com/api/v1/audit \
  -H 'Content-Type: application/json' \
  -d '{"facts": {"public_app": true, "nginx_has_csp": false}}'
```

The endpoints are `POST /api/v1/audit`, `POST /api/v1/analyze`, `POST /api/v1/query`, and `GET /api/v1/rules`. Each address may send 30 requests a minute. Add `?lang=ro` for texts in Romanian.

## Tests

```bash
./scripts/run_tests.sh                               # Prolog units and HTTP tests on a free local port
node tests/parity.test.js http://127.0.0.1:3050      # browser engine against a running server
node tests/translation.test.js                       # Romanian texts of the browser script
npm ci --prefix tests/browser                        # once, for the browser scenarios
node tests/browser/browser.test.js http://127.0.0.1:3050
```

The browser scenarios use the installed Google Chrome, or the browser named in `CHROME`, at desktop and phone width under the Content Security Policy from the Nginx template. CI runs all of the tests, the Prolog ones in the pinned SWI-Prolog 9.2.9 image, along with ShellCheck.

## Layout

| Path | Contents |
| --- | --- |
| `src/facts.pl`, `src/rules*.pl`, `src/attack_paths.pl` | The knowledge base |
| `src/explanations.pl`, `src/recommendations.pl` | Texts, fixes, and snippets |
| `src/audit_engine.pl`, `src/scoring.pl` | Inference, proofs, planning, and scoring |
| `src/analyzer.pl`, `src/analyze_*.pl` | Configuration checks |
| `src/console.pl` | The restricted query interpreter |
| `src/net_guard.pl`, `src/target_probe.pl` | Live check limited to public addresses |
| `src/request_guard.pl`, `src/rate_limit.pl`, `src/auth.pl` | Request limits, throttling, and login |
| `src/page_*.pl`, `src/api.pl`, `src/html_layout.pl` | Pages and API |
| `src/i18n.pl`, `src/ro_*.pl`, `public/js/ro.js` | Languages and the Romanian texts |
| `public/` | CSS, JavaScript, fonts, and images |
| `data/exports/` | Reports the administrator saved; ignored by Git |

To add a fact, append it to `src/facts.pl`. The order of facts is the report address format, so never reorder or remove one.

### Languages

Every page also exists under `/ro/`. The English text in the source is the key: write `t('Fix:')` in HTML or `tr("Fix:", Text)` elsewhere, use `page('/audit')` for links between pages, and add the Romanian to `src/ro_pages.pl` or `src/ro_knowledge.pl`. The tests fail for a missing or unused translation.

## Deployment

`scripts/` holds the Nginx site, its rate-limit zone, and the systemd units used in production. The service runs as `prolog-security-canary.service`:

```bash
sudo systemctl restart prolog-security-canary
curl -s http://127.0.0.1:3050/healthz
```

Restart after every change. Rules and pages are loaded at startup, and asset addresses carry a content hash computed then.

Run `sudo nginx -t` before reloading Nginx. The application trusts `X-Real-IP` only from a loopback proxy.

## Security

Report a vulnerability to the contact in [security.txt](https://prolog.micutu.com/.well-known/security.txt).

The review from December 2026 is in [docs/audits/2026-12-24-security-audit.md](docs/audits/2026-12-24-security-audit.md).

## License

MIT; see [LICENSE](LICENSE). The bundled Atkinson Hyperlegible fonts are under the SIL Open Font License; see [public/fonts/OFL.txt](public/fonts/OFL.txt).
