:- module(page_audit, [audit_page/1, results_handler/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/http_parameters)).
:- use_module(library(http/http_client), [http_read_data/3]).
:- use_module(library(http/http_dispatch), [http_redirect/3]).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(html_layout).
:- use_module(views).
:- use_module(facts).
:- use_module(permalink).

audit_page(Request) :-
    http_parameters(Request, [ code(Code, [default('')]), profile(Profile, [default('')]) ]),
    (   Code \== '', code_facts(Code, Facts) -> true
    ;   sample_profile(Profile, _, Facts) -> true
    ;   Facts = []
    ),
    findall(Id-Label, fact_group(Id, Label), Groups),
    findall(Id-Label, sample_profile(Id, Label, _), Profiles),
    findall(N, known_fact(N, _), Names),
    length(Names, Count),
    reply_page(_{title:"Audit your server", nav:audit, path:"/audit",
                 description:"Answer yes, no, or not sure about SSH, HTTPS, headers, databases, containers, and backups. Get findings with proof, a fix order, and the ways in."},
    [
        div(class(intro), [
            h1('Audit your server'),
            p(['There are ', Count, ' questions. Skip what you do not know: unknown answers never count against you, but the report shows what they could hide.'])
        ]),
        div(class('note section'), [
            strong('Short on time? '),
            a(href('/analyze'), 'Paste a config file'), ' and its answers are filled in, or load an example:',
            div(class(profiles), \sequence(profile_link, Profiles))
        ]),
        form([class(workspace), method(post), action('/results'), 'data-audit'('')], [
            div([
                \sequence(group(Facts), Groups),
                div(class('submit-bar'), [
                    p([class('live-mini'), 'data-needs-engine'(''), hidden(hidden)],
                      ['Score ', span('data-score'(''), ''), ', ', span('data-posture'(''), '')]),
                    button([class(button), type(submit)], 'See the report')
                ])
            ]),
            aside([class('live-wrap'), 'aria-label'('Live result'), 'data-needs-engine'(''), hidden(hidden)],
                div(class([listing, live]), [
                    div(class(score), [
                        div(class('score-line'), [ span([class('score-number'), 'data-score'('')], ''),
                                                   span([class('score-word'), 'data-posture'('')], '') ]),
                        \score_scale(0, 0),
                        p([class(soft), 'data-answered'('')], '')
                    ]),
                    ul([class('live-list'), 'data-findings'('')], [])
                ]))
        ])
    ]).

profile_link(Id-Label) -->
    { atom_concat('/audit?profile=', Id, Href) },
    html([a(href(Href), Label), ' ']).

group(Facts, Id-Label) -->
    { findall(question(Name, Text, Hint), fact(Name, Id, Text, _, Hint), Questions0),
      lead_first(Questions0, Questions) },
    html(section(class(group), [
        h2(Label),
        div(class(listing), \sequence(question(Facts), Questions))
    ])).

%   "Is Docker in use?" comes before the questions that depend on it.
lead_first(Questions, Ordered) :-
    findall(Q, ( member(Q, Questions), Q = question(N, _, _), \+ depends(N, _) ), Leads),
    findall(Q, ( member(Q, Questions), Q = question(N, _, _), depends(N, _) ), Followers),
    append(Leads, Followers, Ordered).

depends(docker_api_exposed, docker_in_use).
depends(docker_socket_mounted, docker_in_use).
depends(containers_privileged, docker_in_use).
depends(upload_extension_validation, uploads_enabled).
depends(upload_size_limit, uploads_enabled).
depends(database_requires_tls, database_in_use).
depends(domain_has_dmarc, sends_email).
depends(backups_tested, has_backups).
depends(backups_offsite, has_backups).
depends(tls_auto_renewal_enabled, https_enabled).
depends(tls_modern_protocols_only, https_enabled).
depends(http_redirects_to_https, https_enabled).

question(Facts, question(Name, Label, Hint)) -->
    { Yes =.. [Name, true], No =.. [Name, false],
      (   memberchk(Yes, Facts) -> Current = true
      ;   memberchk(No, Facts) -> Current = false
      ;   Current = unknown
      ),
      ( depends(Name, Lead) -> Attributes = [class(question), id(Name), 'data-depends'(Lead)]
      ; Attributes = [class(question), id(Name)] ) },
    html(fieldset(Attributes, [
        legend([Label, span(class(hint), Hint)]),
        div(class(answers), \sequence(answer(Name, Current), [true-'Yes', false-'No', unknown-'Not sure']))
    ])).

answer(Name, Current, Value-Label) -->
    { ( Value == Current -> Checked = [checked(checked)] ; Checked = [] ) },
    html(label([input([type(radio), name(Name), value(Value)|Checked]), span(Label)])).

%!  results_handler(+Request)
%
%   Turn the form into the address of its report.

results_handler(Request) :-
    memberchk(method(post), Request),
    !,
    http_read_data(Request, Form, [form_data(mime)]),
    findall(Fact,
            ( known_fact(Name, _), memberchk(Name=Text, Form),
              member(Text-Value, [true-true, false-false]), Fact =.. [Name, Value] ),
            Facts),
    facts_code(Facts, Code),
    atom_concat('/r/', Code, Location),
    http_redirect(see_other, Location, Request).
results_handler(Request) :-
    http_redirect(see_other, '/audit', Request).
