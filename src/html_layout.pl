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
:- use_module(i18n).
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
    { site_origin(Origin), language(Language),
      local_path(Meta.path, LocalPath), string_concat(Origin, LocalPath, Canonical),
      share_image(Language, ShareImage), string_concat(Origin, ShareImage, Image),
      tr(Meta.description, Description),
      asset_url('css/app.css', Css), asset_url('js/theme.js', Theme),
      asset_url('js/engine.js', Engine), asset_url('js/app.js', App),
      asset_url('img/icon.svg', Icon), asset_url('fonts/hyperlegible-next.woff2', Font),
      rules_url(Rules),
      full_title(Meta, FullTitle)
    },
    html(html(lang(Language), [
        head([
            meta(charset('utf-8')),
            meta([name(viewport), content('width=device-width, initial-scale=1')]),
            title(FullTitle),
            meta([name(description), content(Description)]),
            \robots(Meta, Origin, Canonical),
            meta([property('og:type'), content(website)]),
            meta([property('og:site_name'), content('Prolog Security')]),
            meta([property('og:title'), content(FullTitle)]),
            meta([property('og:description'), content(Description)]),
            meta([property('og:url'), content(Canonical)]),
            meta([property('og:image'), content(Image)]),
            meta([property('og:image:width'), content(1200)]),
            meta([property('og:image:height'), content(630)]),
            meta([property('og:image:alt'), content(t('Prolog Security: what would an attacker try first?'))]),
            meta([name('twitter:card'), content(summary_large_image)]),
            meta([name('theme-color'), content('#eef2ed'), media('(prefers-color-scheme: light)')]),
            meta([name('theme-color'), content('#17201d'), media('(prefers-color-scheme: dark)')]),
            link([rel(icon), href(Icon), type('image/svg+xml')]),
            link([rel(manifest), href(page('/manifest.webmanifest'))]),
            link([rel(preload), href(Font), as(font), type('font/woff2'), crossorigin(anonymous)]),
            link([rel(stylesheet), href(Css)]),
            script(src(Theme), []),
            \structured_data(Meta)
        ]),
        body('data-rules'(Rules), [
            a([class(skip), href('#main')], t('Skip to the content')),
            header(class('site-head'), div(class(frame), [
                a([class(brand), href(page('/'))], [img([src(Icon), alt(''), width(30), height(30)]), 'Prolog Security']),
                nav([class('site-nav'), 'aria-label'(t('Main'))], \navigation(Meta)),
                div(class('site-tools'), [
                    \language_switch(Language, Meta),
                    button([class('plain-button'), type(button), 'data-theme-toggle'(''), hidden(hidden)], t('Dark theme'))
                ])
            ])),
            main([id(main), class(frame)], Body),
            footer(class('site-foot'), div(class(frame), [
                p(t('A rule-based check of what you tell it. It does not replace a professional audit.')),
                a(href(page('/api')), 'API'),
                a(href(page('/how-it-works')), t('How it works')),
                \account
            ])),
            \translation_script(Language),
            script([src(Engine), defer(defer)], []),
            script([src(App), defer(defer)], [])
        ])
    ])).

full_title(Meta, Title) :-
    tr(Meta.title, Local),
    (   Meta.path == "/" -> Title = Local
    ;   format(string(Title), "~w | Prolog Security", [Local])
    ).

share_image(en, '/public/img/share.png').
share_image(ro, '/public/img/share-ro.png').

translation_script(en) --> [].
translation_script(ro) --> { asset_url('js/ro.js', Url) }, html(script([src(Url), defer(defer)], [])).

robots(Meta, _, _) -->
    { get_dict(index, Meta, false) }, !,
    html(meta([name(robots), content('noindex, follow')])).
robots(Meta, Origin, Canonical) -->
    { findall(Tag-Path, ( language_path(Tag, Meta.path, Path) ; Tag = 'x-default', language_path(en, Meta.path, Path) ), Versions) },
    html(link([rel(canonical), href(Canonical)])),
    sequence(alternate(Origin), Versions).

alternate(Origin, Language-Path) -->
    html(link([rel(alternate), hreflang(Language), href(Origin+Path)])).

%   The same page, with the same query, in the other language.
language_switch(Current, Meta) -->
    { other_language(Current, Other, Short, Name),
      language_path(Other, Meta.path, Path),
      request_query(Query) },
    html(a([class('language-switch'), href(Path+Query), hreflang(Other), lang(Other), 'aria-label'(Name)], Short)).

%   Short on screen: one ă would make every English page load the extra font.
other_language(en, ro, 'RO', 'RO, română').
other_language(ro, en, 'EN', 'EN, English').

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

nav_link(audit, '/audit', t('Audit')).
nav_link(analyze, '/analyze', t('Config check')).
nav_link(rules, '/rules', t('Rules')).
nav_link(console, '/console', t('Console')).

nav_item(Current, link(Id, Href, Label)) -->
    { ( Id == Current -> Attributes = [href(page(Href)), 'aria-current'(page)] ; Attributes = [href(page(Href))] ) },
    html([a(Attributes, Label), ' ']).

admin_navigation(Current) -->
    { is_admin }, !,
    nav_item(Current, link(probe, '/probe', t('Site check'))),
    nav_item(Current, link(sessions, '/sessions', t('Saved reports'))).
admin_navigation(Current) -->
    { config:env_bool('PUBLIC_PROBE', false, true) }, !,
    nav_item(Current, link(probe, '/probe', t('Site check'))).
admin_navigation(_) --> [].

account -->
    { is_admin }, !,
    html(form([method(post), action(page('/logout'))], button([class('plain-button'), type(submit)], t('Log out')))).
account --> html(a(href(page('/login')), t('Admin login'))).

severity(Severity) -->
    html(span(class([sev, Severity]), t(Severity))).

posture_label(Posture, Label) :- posture_text(Posture, Label0), tr(Label0, Label).

posture_text(strong, 'Strong').
posture_text(good, 'Good').
posture_text(needs_attention, 'Needs attention').
posture_text(weak, 'Weak').
posture_text(critical, 'Critical').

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
