:- module(http_routes, [start_server/2, open_server/2]).

:- use_module(library(http/thread_httpd)).
:- use_module(library(http/http_dispatch)).
:- use_module(request_guard).
:- use_module(page_home).
:- use_module(page_audit).
:- use_module(page_report).
:- use_module(page_analyze).
:- use_module(page_rules).
:- use_module(page_console).
:- use_module(page_info).
:- use_module(page_admin).
:- use_module(api).
:- use_module(site_files).

:- http_handler('/', home_page, []).
:- http_handler('/audit', audit_page, []).
:- http_handler('/results', results_handler, []).
:- http_handler('/r/', report_handler, [prefix]).
:- http_handler('/badge/', badge_handler, [prefix]).
:- http_handler('/compare', compare_page, []).
:- http_handler('/analyze', analyze_page, []).
:- http_handler('/rules', rules_page, []).
:- http_handler('/rules/', rule_page, [prefix]).
:- http_handler('/console', console_page, []).
:- http_handler('/how-it-works', how_page, []).

:- http_handler('/login', login_page, []).
:- http_handler('/logout', logout_handler, []).
:- http_handler('/sessions', sessions_page, []).
:- http_handler('/sessions/save', save_handler, []).
:- http_handler('/sessions/delete', delete_handler, []).
:- http_handler('/exports/', export_file, [prefix]).
:- http_handler('/probe', probe_page, []).

:- http_handler('/api', api_page, []).
:- http_handler('/api/openapi.json', api_openapi, []).
:- http_handler('/api/audit', api_audit, []).           % address used before v1
:- http_handler('/api/v1/audit', api_audit, []).
:- http_handler('/api/v1/analyze', api_analyze, []).
:- http_handler('/api/v1/query', api_query, []).
:- http_handler('/api/v1/rules', api_rules, []).

:- http_handler('/public/', public_file, [prefix]).
:- http_handler('/robots.txt', robots_txt, []).
:- http_handler('/sitemap.xml', sitemap_xml, []).
:- http_handler('/.well-known/security.txt', security_txt, []).
:- http_handler('/manifest.webmanifest', web_manifest, []).
:- http_handler('/favicon.ico', favicon, []).
:- http_handler('/healthz', health, []).
:- http_handler('/ro', http_redirect(moved, '/ro/'), []).

health(_Request) :-
    format('Cache-Control: no-store~nContent-type: text/plain~n~nok~n').

start_server(Host, Port) :-
    open_server(Host:Port, 12),
    format(user_error, 'Prolog Security listening on http://~w:~w/~n', [Host, Port]),
    thread_get_message(_).

%!  open_server(+Address, +Workers)
%
%   An idle keep-alive connection holds a worker until it times out, so a dozen
%   of them would stop the site.  Nginx opens a new connection per request and
%   loses nothing by the short wait.

open_server(Address, Workers) :-
    http_server(serve, [port(Address), workers(Workers), timeout(15), keep_alive_timeout(0.2), silent(true)]).
