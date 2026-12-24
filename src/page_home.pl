:- module(page_home, [home_page/1]).

:- use_module(library(http/html_write)).
:- use_module(library(http/json)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(html_layout).
:- use_module(views).
:- use_module(facts).
:- use_module(attack_paths).
:- use_module(permalink).
:- use_module(rules).

home_page(_Request) :-
    site_origin(Origin),
    demo_facts(Facts),
    attack_paths(Facts, [Path|_]),
    demo_fixed(Fixed),
    findall(Name, demo_name(Name), DemoNames),
    atom_json_dict(FixedJson, Fixed, [width(0)]),
    findall(Id, rule(Id, _, _, _), Ids),
    length(Ids, RuleCount),
    findall(profile(Label, Summary, Href),
            ( sample_profile(Id, Label, F), profile_summary(Id, Summary),
              facts_code(F, Code), atom_concat('/r/', Code, Href) ),
            Profiles),
    reply_page(_{title:"Prolog Security: find what to fix first on your server",
                 description:"Answer questions about your server or paste a config file. A Prolog rule base finds the risks, proves each one, and puts the fixes in order. Free, no account, nothing stored.",
                 path:"/",
                 data:_{'@context':"https://schema.org", '@type':"WebApplication", name:"Prolog Security",
                        url:Origin, applicationCategory:"SecurityApplication", operatingSystem:"Any",
                        description:"A rule-based security audit for servers and web applications that explains every conclusion.",
                        offers:_{'@type':"Offer", price:"0", priceCurrency:"EUR"}}},
    [
        section(class(hero), [
            div(class(intro), [
                h1('What would an attacker try first on your server?'),
                p('Describe your setup or paste a config file. A Prolog rule base works out the risks, shows the proof for each one, and puts the fixes in order.'),
                p('Nothing is scanned, and your answers are not stored.'),
                div(class(row), [
                    a([class(button), href('/audit')], 'Start an audit'),
                    a([class([button, quiet]), href('/analyze')], 'Check a config file')
                ])
            ]),
            div([class([listing, punched]), 'data-demo'(FixedJson)], [
                div(class('demo-head'), [strong('Try it on a small server'), span(class(soft), 'Switch the facts below')]),
                ul(class([rows, 'demo-facts']), \sequence(demo_fact(Facts), DemoNames)),
                div([class('demo-result'), 'data-demo-output'(''), 'aria-live'(polite)], [
                    h2('2 moves to full control'),
                    \attack_path(Path)
                ])
            ])
        ]),
        section(class(section), [
            h2('What you can do here'),
            ul(class('links-list'), [
                li([a(href('/audit'), 'Audit a server'),
                    p('Answer yes, no, or not sure. The report shows how low the score could go if the unknowns turn out badly.')]),
                li([a(href('/analyze'), 'Check a config file'),
                    p('Paste sshd_config, an Nginx server block, response headers, or a Compose file. Problems are marked by line.')]),
                li([a(href('/rules'), ['Read the ', RuleCount, ' rules']),
                    p('Each rule has its premises, the reason it matters, and a fix you can copy.')]),
                li([a(href('/console'), 'Query the rule base'),
                    p('Ask in Prolog: which small jobs remove a critical risk, or how the internet connects to root.')]),
                li([a(href('/compare'), 'Compare two reports'),
                    p('See what a week of fixing changed: solved, new, and still open.')]),
                li([a(href('/api'), 'Use the API'),
                    p('Send facts as JSON and get findings, a fix plan, and attack paths back.')])
            ])
        ]),
        section(class(section), [
            h2('Start from an example'),
            ul(class([rows, listing]), \sequence(profile_row, Profiles))
        ])
    ]).

%   Facts the visitor can switch, and what the example assumes besides them.
demo_name(uploads_enabled).
demo_name(upload_extension_validation).
demo_name(docker_socket_mounted).
demo_name(ssh_password_login_enabled).
demo_name(os_auto_updates).

demo_on([uploads_enabled(true), upload_extension_validation(false), docker_socket_mounted(true),
         ssh_password_login_enabled(false), os_auto_updates(true)]).

demo_fixed(_{public_app:true, docker_in_use:true, ssh_port_public:true, https_enabled:true}).

demo_facts([public_app(true), docker_in_use(true), ssh_port_public(true), https_enabled(true)|On]) :-
    demo_on(On).

demo_fact(Facts, Name) -->
    { known_fact(Name, Label), On =.. [Name, true],
      ( memberchk(On, Facts) -> Checked = [checked(checked)] ; Checked = [] ) },
    html(li(label([input([type(checkbox), role(switch), name(Name)|Checked]), span(Label)]))).

profile_row(profile(Label, Summary, Href)) -->
    html(li([a(href(Href), Label), p(class(soft), Summary)])).
