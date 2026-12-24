# Security audit, 2026-12-24

## Scope and method

- **Target:** the application at revision `1ae0fe2`, plus its Nginx site, systemd unit, and backup unit.
- **Method:** source review, the existing test suite, and requests against an isolated copy on a loopback port with its own credentials. The live service received only ordinary requests.
- **Not covered:** the host, other sites on it, Cloudflare settings, and a review of SWI-Prolog itself.

"Reproduced" means the problem was triggered on the isolated copy. "From source" means it was read in the code and not triggered.

## Findings

All findings below are fixed. Each fix has a regression test unless noted.

| # | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| 1 | High | A POST without a length blocked a worker | Reproduced |
| 2 | High | The live check could be steered to internal addresses | Reproduced in part |
| 3 | Medium | Unlimited login attempts | From source |
| 4 | Medium | Error pages exposed internals, including a session ID | Reproduced |
| 5 | Medium | Request bodies had no size limit | From source |
| 6 | Medium | API input created arbitrary facts | From source |
| 7 | Low | Sessions had no absolute lifetime | From source |
| 8 | Low | Report files could collide or fail on long names | Reproduced |
| 9 | Low | Idle connections on the server itself blocked all workers | Reproduced |

### 1. A POST without a length blocked a worker

The form reader waited for a body that never came. Five such requests occupied every worker, and the home page stopped answering. `src/request_guard.pl` now answers 411 without a length, 413 above 256 KB, and 405 for unexpected methods. Read timeouts apply to every connection.

### 2. The live check could be steered to internal addresses

The address filter accepted `::1` and IPv4-mapped IPv6 addresses. It also checked a name and then resolved it again to connect, so a changing DNS answer or a redirect could lead elsewhere. `src/net_guard.pl` now resolves once, refuses the target if any address is not public, and connects to the address it checked. At most two redirects are followed, and each hop goes through the same checks.

At the time of the audit the check was also broken: name lookup always failed on this SWI-Prolog version. That limited the practical exposure.

### 3. Unlimited login attempts

Passwords could be guessed at the proxy's request rate, and the comparison was not constant-time. Five failures now lock an address for 15 minutes, before any hashing. A PBKDF2 hash can replace the plain-text password in `.env`.

### 4. Error pages exposed internals

`POST /api/audit` with `{}` returned a 500 page that printed the request, including the session ID. Unexpected errors now go to the log with a reference number, and the visitor sees only that number.

### 5. Request bodies had no size limit

The application relied on the proxy's 2 MB limit. It now enforces its own.

### 6. API input created arbitrary facts

JSON keys became Prolog terms without a check, which allowed unknown facts and unbounded atom creation. Only the known facts are accepted now, and only as true, false, or null.

### 7. Sessions had no absolute lifetime

An active session never expired. It now ends 12 hours after login.

### 8. Report files could collide or fail

Two reports saved in the same second overwrote each other, and a 400-character name caused a 500. Names are now bounded and files are created without overwriting.

### 9. Idle connections blocked all workers

Found during a second round of tests on the same day. An open connection without a request held a worker for five seconds, so twelve of them stopped the site: the next request took 5,006 ms. The port listens on loopback only and Nginx closes its connection after each reply, so this needed access to the server. An idle connection now holds a worker for 0.2 seconds; the same measurement gives 203 ms.

## Correctness problems with security impact

These gave users false assurance:

- Visitors always received the same canned result, whatever they answered. Everyone now gets a real audit.
- For the site's own domain, facts such as "backups exist" were hard-coded and labelled as detected. They were removed.
- The live check inferred a hidden origin address and missing rate limiting from evidence that could not show either. Those inferences were removed.
- The saved reports page always failed with a 500.

## New attack surface

| Feature | Controls |
| --- | --- |
| Query console | Its own interpreter with an allowlist. User input is never passed to `call/1`. Limits on text, inferences, time, and answers |
| Configuration checks | Text only, 64 KB, 3 seconds. Nothing is executed, fetched, or stored |
| Report addresses | Decoded strictly into known facts; anything else is a 404. Marked `noindex` |
| API | Known fields only, 30 requests a minute per address |
| Static files | Fixed list of files; the requested path never reaches the file system |

Cookies are `SameSite=Strict`, and form posts from another origin are refused. All pages work under the production Content Security Policy, which allows no inline code.

## Remaining risks

- **Rate limits are in memory.** They reset on restart and count per address, so a distributed client can exceed them.
- **Report addresses contain the answers.** They appear in browser history and access logs. The site says so.
- **The live check reveals the server's address** to the site it contacts. It is limited to the administrator unless `PUBLIC_PROBE=true`.
- **The plain-text `APP_PASSWORD` still works.** Moving to `APP_PASSWORD_HASH` is recommended.
- **Dependencies are not scanned automatically.** The application uses only libraries that ship with SWI-Prolog, so its updates arrive with the system package. The browser tests add one pinned development dependency, `playwright-core`, which is never deployed.

## Verification

- 162 Prolog unit and HTTP tests pass locally and in the pinned SWI-Prolog 9.2.9 image used by CI.
- 28 random audits give the same findings, scores, and shortest attack path in the browser engine and in Prolog.
- 22 browser scenarios (11 flows at desktop and mobile width) pass under the production Content Security Policy, locally and in CI.
