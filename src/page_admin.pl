:- module(page_admin, [login_page/1, logout_handler/1, sessions_page/1, save_handler/1, delete_handler/1,
                       probe_page/1, export_file/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/http_client), [http_read_data/3]).
:- use_module(library(http/http_dispatch), [http_reply_file/3]).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(config).
:- use_module(auth).
:- use_module(facts).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(views).
:- use_module(request_guard).
:- use_module(rate_limit).
:- use_module(audit_engine).
:- use_module(permalink).
:- use_module(persistence).
:- use_module(target_probe).

field(Form, Name, Value) :- ( memberchk(Name=Value0, Form) -> Value = Value0 ; Value = '' ).

require_admin(Request) :-
    ( is_admin -> true ; redirect_to('/login', Request) ).

/* ---- Login ---- */

login_page(Request) :-
    memberchk(method(post), Request),
    !,
    http_read_data(Request, Form, [form_data(mime)]),
    field(Form, username, Username),
    field(Form, password, Password),
    log_in(Request, Username-Password, Outcome),
    (   Outcome == ok
    ->  redirect_to('/sessions', Request)
    ;   Outcome == locked
    ->  reply_problem(Request, 429, "Too many failed logins from your address. Try again in 15 minutes.")
    ;   login_form(denied)
    ).
login_page(Request) :-
    is_admin,
    !,
    redirect_to('/sessions', Request).
login_page(_Request) :-
    login_form(none).

login_form(State) :-
    reply_page(_{title:"Admin login", path:"/login", index:false, description:"Login for the site administrator."},
    [
        div(class('narrow stack'), [
            h1(t('Admin login')),
            p(t('Only the person who runs this site needs an account. Every tool works without one.')),
            \login_error(State),
            form([class(stack), method(post), action(page('/login'))], [
                div(class(field), [label(for(username), t('Username')), input([type(text), id(username), name(username), autocomplete(username), maxlength(80), required(required)])]),
                div(class(field), [label(for(password), t('Password')), input([type(password), id(password), name(password), autocomplete('current-password'), maxlength(200), required(required)])]),
                button([class(button), type(submit)], t('Log in'))
            ])
        ])
    ]).

login_error(denied) --> html(p([class('note bad'), role(alert)], t('That username and password do not match.'))).
login_error(none) --> [].

logout_handler(Request) :-
    ( memberchk(method(post), Request) -> log_out ; true ),
    redirect_to('/', Request).

/* ---- Saved reports ---- */

sessions_page(Request) :-
    require_admin(Request),
    list_audit_sessions(Sessions),
    reply_page(_{title:"Saved reports", nav:sessions, path:"/sessions", index:false, description:"Reports saved by the administrator."},
    [
        div(class(intro), [h1(t('Saved reports')), p([t('Run an audit, then use Save report on its page.'), ' ', a(href(page('/audit')), t('Start an audit')), '.'])]),
        \saved(Sessions)
    ]).

saved([]) --> html(p(class('note section'), t('There are no saved reports yet.'))).
saved(Sessions) -->
    html(div(class([listing, 'table-wrap', section]), table([
        thead(tr([th(t('Name')), th(t('Saved')), th(t('Score')), th(t('Files')), th(span(class('visually-hidden'), t('Delete')))])),
        tbody(\sequence(saved_row, Sessions))
    ]))).

saved_row(S) -->
    { file_name_extension(Stem, json, S.file), atom_concat('/exports/', S.file, Json), format(atom(Md), '/exports/~w.md', [Stem]),
      stamp_text(S.saved_at, When), ( posture_name(S.posture, Posture) -> true ; Posture = S.posture ) },
    html(tr([
        td(\saved_name(S)),
        td(When),
        td([S.score, ' ', Posture]),
        td([a(href(Json), 'JSON'), ' ', a(href(Md), 'Markdown')]),
        td(form([method(post), action(page('/sessions/delete')), 'data-confirm'(t('Delete this report? This cannot be undone.'))], [
            input([type(hidden), name(file), value(S.file)]),
            button([class([button, danger, small]), type(submit)], t('Delete'))
        ]))
    ])).

%   Saved labels come back from JSON as strings.
posture_name(Posture, Label) :- atom_string(Atom, Posture), posture_label(Atom, Label).

saved_name(S) --> { S.code \== "" }, !, { format(atom(Href), '/r/~w', [S.code]) }, html(a(href(page(Href)), S.label)).
saved_name(S) --> html(S.label).

stamp_text(Stamp, Text) :-
    text_to_string(Stamp, S),
    (   string_length(S, 15),
        sub_string(S, 0, 4, _, Y), sub_string(S, 4, 2, _, M), sub_string(S, 6, 2, _, D),
        sub_string(S, 9, 2, _, H), sub_string(S, 11, 2, _, Min)
    ->  format(string(Text), "~w-~w-~w ~w:~w", [Y, M, D, H, Min])
    ;   Text = S
    ).

save_handler(Request) :-
    post_form(Request, Form),
    field(Form, code, Code),
    field(Form, label, Label),
    (   code_facts(Code, Facts)
    ->  audit(Facts, Result),
        save_audit_session(Label, Facts, Result.put(code, Code), _, _),
        redirect_to('/sessions', Request)
    ;   reply_problem(Request, 400, "That report code is not valid.")
    ).

delete_handler(Request) :-
    post_form(Request, Form),
    field(Form, file, File),
    (   delete_audit_session(File)
    ->  redirect_to('/sessions', Request)
    ;   reply_problem(Request, 404, "That report no longer exists.")
    ).

post_form(Request, Form) :-
    require_admin(Request),
    (   memberchk(method(post), Request)
    ->  http_read_data(Request, Form, [form_data(mime)])
    ;   redirect_to('/sessions', Request)
    ).

export_file(Request) :-
    require_admin(Request),
    memberchk(path(Path), Request),
    atom_concat('/exports/', File, Path),
    file_name_extension(Stem, Extension, File),
    memberchk(Extension, [json, md]),
    file_name_extension(Stem, json, JsonFile),
    persistence:safe_export_file(JsonFile),
    export_path(File, LocalPath),
    exists_file(LocalPath),
    !,
    format(atom(Disposition), 'attachment; filename="~w"', [File]),
    http_reply_file(LocalPath, [unsafe(true), headers([content_disposition(Disposition), cache_control('no-store')])], Request).
export_file(Request) :-
    memberchk(path(Path), Request),
    throw(http_reply(not_found(Path))).

/* ---- Live site check ---- */

%   Off for visitors unless PUBLIC_PROBE=true: each check makes this server
%   contact an address the visitor chose, which shows that address our IP.
probe_allowed(Request) :-
    (   is_admin -> true
    ;   config:env_bool('PUBLIC_PROBE', false, true)
    ->  client_key(Request, Client),
        ( memberchk(method(post), Request)
        ->  (   allow(probe, Client, 5, 600), allow(probe, everyone, 60, 600)
            ->  true
            ;   reply_problem(Request, 429, "Too many site checks. Try again in ten minutes.")
            )
        ;   true
        )
    ;   redirect_to('/login', Request)
    ).

probe_page(Request) :-
    probe_allowed(Request),
    (   memberchk(method(post), Request)
    ->  http_read_data(Request, Form, [form_data(mime)]),
        field(Form, target, Target),
        probe_target(Target, Facts, Observations),
        Outcome = checked(Facts, Observations)
    ;   Target = '',
        Outcome = none
    ),
    reply_page(_{title:"Check a live site", nav:probe, path:"/probe", index:false,
                 description:"Reads the response headers and certificate of a public site."},
    [
        div(class(intro), [h1(t('Check a live site')), p(t('Requests the front page once over HTTP and once over HTTPS, then reads the headers and the certificate. Check only sites you are responsible for.'))]),
        form([class('row section'), method(post), action(page('/probe'))], [
            label([for(target), class('visually-hidden')], t('Domain')),
            div(input([type(text), id(target), name(target), value(Target), maxlength(253), placeholder('example.com'), autocapitalize(off), spellcheck(false), required(required)])),
            button([class(button), type(submit)], t('Check it'))
        ]),
        \probe_outcome(Outcome)
    ]).

probe_outcome(none) --> [].
probe_outcome(checked([], [Problem|_])) --> !,
    html(p([class('note bad section'), role(alert)], [strong([Problem.label, '. ']), Problem.value])).
probe_outcome(checked(Facts, Observations)) -->
    { facts_code(Facts, Code), atom_concat('/audit?code=', Code, Href) },
    html([
        section(class('section stack'), [h2(t('What the site answered')), div(class([listing, 'table-wrap']), table(tbody(\sequence(observation, Observations))))]),
        section(class('section stack'), [
            h2(t('Facts this proves')),
            div(class(listing), ul(class(rows), \sequence(probe_fact, Facts))),
            p(a([class(button), href(page(Href))], t('Continue with the audit')))
        ])
    ]).

observation(O) --> html(tr([th(O.label), td(O.value)])).
probe_fact(Fact) --> { Fact =.. [Name, Value], known_fact(Name, Label) }, html(li([Label, ': ', \fact_value(Value)])).
