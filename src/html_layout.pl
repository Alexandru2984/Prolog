:- module(html_layout, [
    reply_page/2,
    page_html/3,
    asset_url/2,
    asset_version/1,
    site_origin/1,
    severity//1,
    posture_label/2
]).

/** <module> The document around every page */

:- use_module(library(http/html_write)).
:- use_module(library(http/json)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(library(crypto)).
:- use_module(library(readutil)).
:- use_module(config).
:- use_module(auth).

%!  reply_page(+Meta:dict, :Body)
%
%   Meta needs title, description and path.  Optional: nav (the current
%   section), index (false keeps the page out of search engines), scripts and
%   data (a JSON-LD dict).

:- html_meta reply_page(+, html), page_html(+, html, -).

reply_page(Meta, Body) :-
    page_html(Meta, Body, HTML),
    ( is_admin -> Cache = 'no-store' ; Cache = 'no-cache' ),
    format('Cache-Control: ~w~nContent-type: text/html; charset=UTF-8~n~n~s', [Cache, HTML]).

page_html(Meta, Body, HTML) :-
    phrase(html_layout:document(Meta, Body), Tokens),
    with_output_to(string(HTML), ( format('<!DOCTYPE html>~n'), print_html(Tokens) )).

document(Meta, Body) -->
    { site_origin(Origin),
      string_concat(Origin, Meta.path, Canonical),
      string_concat(Origin, '/public/img/share.png', Image),
      asset_url('css/app.css', Css), asset_url('js/theme.js', Theme),
      asset_url('js/engine.js', Engine), asset_url('js/app.js', App),
      asset_url('img/icon.svg', Icon), asset_url('fonts/hyperlegible-next.woff2', Font),
      rules_url(Rules),
      full_title(Meta, FullTitle)
    },
    html(html(lang(en), [
        head([
            meta(charset('utf-8')),
            meta([name(viewport), content('width=device-width, initial-scale=1')]),
            title(FullTitle),
            meta([name(description), content(Meta.description)]),
            \robots(Meta, Canonical),
            meta([property('og:type'), content(website)]),
            meta([property('og:site_name'), content('Prolog Security')]),
            meta([property('og:title'), content(FullTitle)]),
            meta([property('og:description'), content(Meta.description)]),
            meta([property('og:url'), content(Canonical)]),
            meta([property('og:image'), content(Image)]),
            meta([property('og:image:width'), content(1200)]),
            meta([property('og:image:height'), content(630)]),
            meta([property('og:image:alt'), content('Prolog Security: what would an attacker try first?')]),
            meta([name('twitter:card'), content(summary_large_image)]),
            meta([name('theme-color'), content('#eef2ed'), media('(prefers-color-scheme: light)')]),
            meta([name('theme-color'), content('#17201d'), media('(prefers-color-scheme: dark)')]),
            link([rel(icon), href(Icon), type('image/svg+xml')]),
            link([rel(manifest), href('/manifest.webmanifest')]),
            link([rel(preload), href(Font), as(font), type('font/woff2'), crossorigin(anonymous)]),
            link([rel(stylesheet), href(Css)]),
            script(src(Theme), []),
            \structured_data(Meta)
        ]),
        body('data-rules'(Rules), [
            a([class(skip), href('#main')], 'Skip to the content'),
            header(class('site-head'), div(class(frame), [
                a([class(brand), href('/')], [img([src(Icon), alt(''), width(30), height(30)]), 'Prolog Security']),
                nav([class('site-nav'), 'aria-label'('Main')], \navigation(Meta)),
                button([class('plain-button'), type(button), 'data-theme-toggle'(''), hidden(hidden)], 'Dark theme')
            ])),
            main([id(main), class(frame)], Body),
            footer(class('site-foot'), div(class(frame), [
                p('A rule-based check of what you tell it. It does not replace a professional audit.'),
                a(href('/api'), 'API'),
                a(href('/how-it-works'), 'How it works'),
                \account
            ])),
            script([src(Engine), defer(defer)], []),
            script([src(App), defer(defer)], [])
        ])
    ])).

full_title(Meta, Title) :-
    (   Meta.path == "/" -> Title = Meta.title
    ;   format(string(Title), "~w | Prolog Security", [Meta.title])
    ).

robots(Meta, _) -->
    { get_dict(index, Meta, false) }, !,
    html(meta([name(robots), content('noindex, follow')])).
robots(_, Canonical) -->
    html(link([rel(canonical), href(Canonical)])).

structured_data(Meta) -->
    { get_dict(data, Meta, Data) }, !,
    { with_output_to(string(Json), json_write_dict(current_output, Data, [width(0)])),
      escape_script(Json, Safe) },
    html(script(type('application/ld+json'), \[Safe])).
structured_data(_) --> [].

%   "</script>" inside a JSON string must not close the element.
escape_script(Json, Safe) :-
    split_string(Json, "<", "", Parts),
    atomic_list_concat(Parts, '\\u003c', Safe).

navigation(Meta) -->
    { ( get_dict(nav, Meta, Current) -> true ; Current = none ),
      findall(link(Id, Href, Label), nav_link(Id, Href, Label), Links) },
    sequence(nav_item(Current), Links),
    admin_navigation(Current).

nav_link(audit, '/audit', 'Audit').
nav_link(analyze, '/analyze', 'Config check').
nav_link(rules, '/rules', 'Rules').
nav_link(console, '/console', 'Console').

nav_item(Current, link(Id, Href, Label)) -->
    { ( Id == Current -> Attributes = [href(Href), 'aria-current'(page)] ; Attributes = [href(Href)] ) },
    html([a(Attributes, Label), ' ']).

admin_navigation(Current) -->
    { is_admin }, !,
    nav_item(Current, link(probe, '/probe', 'Site check')),
    nav_item(Current, link(sessions, '/sessions', 'Saved reports')).
admin_navigation(Current) -->
    { config:env_bool('PUBLIC_PROBE', false, true) }, !,
    nav_item(Current, link(probe, '/probe', 'Site check')).
admin_navigation(_) --> [].

account -->
    { is_admin }, !,
    html(form([method(post), action('/logout')], button([class('plain-button'), type(submit)], 'Log out'))).
account --> html(a(href('/login'), 'Admin login')).

severity(Severity) -->
    html(span(class([sev, Severity]), Severity)).

posture_label(strong, 'Strong').
posture_label(good, 'Good').
posture_label(needs_attention, 'Needs attention').
posture_label(weak, 'Weak').
posture_label(critical, 'Critical').

site_origin(Origin) :-
    config:env_default('SITE_ORIGIN', 'https://prolog.micutu.com', Origin).

/* ---- Assets ---- */

%!  asset_url(+Path, -Url) is det.
%
%   The hash in the address lets browsers and Cloudflare keep a file forever.

:- dynamic asset_hash/2.

asset_url(Path, Url) :-
    (   asset_hash(Path, Hash)
    ->  true
    ;   atom_concat('public/', Path, File),
        read_file_to_codes(File, Codes, [encoding(octet)]),
        crypto_data_hash(Codes, Hex, [algorithm(sha256), encoding(octet)]),
        sub_atom(Hex, 0, 10, _, Hash),
        assertz(asset_hash(Path, Hash))
    ),
    format(atom(Url), '/public/~w?v=~w', [Path, Hash]).

%   Changes whenever the rules or the engine script change.
asset_version(Version) :-
    asset_url('js/engine.js', Url),
    atomic_list_concat([_, Version], '?v=', Url).

:- multifile rules_url/1.
:- dynamic rules_url/1.
