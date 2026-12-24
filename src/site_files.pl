:- module(site_files, [public_file/1, robots_txt/1, security_txt/1, sitemap_xml/1, web_manifest/1, favicon/1]).

/** <module> Static files and what crawlers read */

:- use_module(library(http/http_dispatch), [http_reply_file/3, http_redirect/3]).
:- use_module(library(http/http_json)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(rules).

%   Only these files are served; nothing in the path reaches the file system.
file('css/app.css', 'text/css; charset=UTF-8').
file('js/app.js', 'text/javascript; charset=UTF-8').
file('js/engine.js', 'text/javascript; charset=UTF-8').
file('js/theme.js', 'text/javascript; charset=UTF-8').
file('js/ro.js', 'text/javascript; charset=UTF-8').
file('img/icon.svg', 'image/svg+xml').
file('img/share.png', 'image/png').
file('img/share-ro.png', 'image/png').
file('fonts/hyperlegible-next.woff2', 'font/woff2').
file('fonts/hyperlegible-mono.woff2', 'font/woff2').
file('fonts/hyperlegible-next-ext.woff2', 'font/woff2').
file('fonts/hyperlegible-mono-ext.woff2', 'font/woff2').
file('fonts/OFL.txt', 'text/plain; charset=UTF-8').

public_file(Request) :-
    memberchk(path(Path), Request),
    atom_concat('/public/', Name, Path),
    file(Name, Type),
    !,
    atom_concat('public/', Name, File),
    ( memberchk(search(Search), Request), memberchk(v=_, Search)
    -> Cache = 'public, max-age=31536000, immutable'
    ;  Cache = 'public, max-age=3600'
    ),
    http_reply_file(File, [mime_type(Type), unsafe(true), headers([cache_control(Cache)])], Request).
public_file(Request) :-
    memberchk(path(Path), Request),
    throw(http_reply(not_found(Path))).

favicon(Request) :-
    asset_url('img/icon.svg', Url),
    http_redirect(moved_temporary, Url, Request).

robots_txt(_Request) :-
    site_origin(Origin),
    format('Cache-Control: public, max-age=3600~nContent-type: text/plain; charset=UTF-8~n~n'),
    format('User-agent: *~n'),
    forall(( member(Path, ['/console?', '/compare?', '/audit?']), language_path(_, Path, Local) ), format('Disallow: ~w~n', [Local])),
    format('Allow: /~n~nSitemap: ~w/sitemap.xml~n', [Origin]).

%!  security_txt(+Request)
%
%   Where to report a vulnerability (RFC 9116).  There is no default contact, so
%   a copy of this project never sends its reports to somebody else.

security_txt(Request) :-
    config:env_default('SECURITY_CONTACT', '', Contact),
    (   Contact == ''
    ->  memberchk(path(Path), Request),
        throw(http_reply(not_found(Path)))
    ;   site_origin(Origin),
        get_time(Now),
        Later is Now + 180*24*3600,
        stamp_date_time(Later, Date, 'UTC'),
        format_time(atom(Expires), '%FT00:00:00Z', Date),
        format('Cache-Control: public, max-age=3600~nContent-type: text/plain; charset=UTF-8~n~n'),
        format('Contact: ~w~nExpires: ~w~nPreferred-Languages: en, ro~nCanonical: ~w/.well-known/security.txt~n',
               [Contact, Expires, Origin])
    ).

sitemap_xml(_Request) :-
    site_origin(Origin),
    findall(Path, ( member(Path, ['/', '/audit', '/analyze', '/rules', '/console', '/compare', '/how-it-works', '/api'])
                  ; rule(Id, _, _, _), atom_concat('/rules/', Id, Path) ), Paths),
    format('Cache-Control: public, max-age=3600~nContent-type: application/xml; charset=UTF-8~n~n'),
    format('<?xml version="1.0" encoding="UTF-8"?>~n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">~n'),
    forall(( member(Path, Paths), language_path(_, Path, Local) ), sitemap_entry(Origin, Path, Local)),
    format('</urlset>~n').

sitemap_entry(Origin, Path, Local) :-
    format('  <url><loc>~w~w</loc>', [Origin, Local]),
    forall(language_path(Language, Path, Other),
           format('<xhtml:link rel="alternate" hreflang="~w" href="~w~w"/>', [Language, Origin, Other])),
    format('</url>~n').

web_manifest(_Request) :-
    local_path('/', Start),
    language(Language),
    asset_url('img/icon.svg', Icon),
    format('Cache-Control: public, max-age=3600~n'),
    reply_json_dict(_{name:"Prolog Security", short_name:"Prolog Security", lang:Language, start_url:Start, display:"standalone",
                      background_color:"#eef2ed", theme_color:"#3f35a3",
                      icons:[_{src:Icon, sizes:"any", type:"image/svg+xml"}]},
                    [content_type('application/manifest+json')]).
