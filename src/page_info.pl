:- module(page_info, [how_page/1, api_page/1]).

:- use_module(library(http/html_write)).
:- use_module(library(dcg/high_order)).
:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(views).
:- use_module(scoring).
:- use_module(facts).

how_page(_Request) :-
    findall(q(Q, A), ( faq(Q0, A0), tr(Q0, Q), tr(A0, A) ), Questions),
    findall(_{'@type':"Question", name:Q, acceptedAnswer:_{'@type':"Answer", text:A}}, member(q(Q, A), Questions), Entities),
    language(Language),
    findall(S-P, severity_penalty(S, P), Penalties),
    reply_page(_{title:"How it works", path:"/how-it-works",
                 description:"How the audit reasons: facts, rules, proofs, scoring, and what it does with answers you are not sure about.",
                 data:_{'@context':"https://schema.org", '@type':"FAQPage", inLanguage:Language, mainEntity:Entities}},
    [
        div(class(intro), [h1(t('How it works')), p(t('An expert system is an old idea: write down what an expert knows as rules, then let a machine apply them. This one is written in Prolog, a language made for that.'))]),
        div(class('two section'), [
            div(class(prose), \sequence(faq_entry, Questions)),
            section(class(stack), [
                h2(t('Points per finding')),
                div(class(listing), table([thead(tr([th(t('Severity')), th(t('Points'))])), tbody(\sequence(penalty_row, Penalties))])),
                p(class(soft), t('From 90 up it is strong, 75 good, 50 needs attention, 25 weak, and anything lower is critical.'))
            ])
        ])
    ]).

penalty_row(Severity-Points) --> html(tr([td(\severity(Severity)), td(Points)])).
faq_entry(q(Question, Answer)) --> html([h2(Question), p(Answer)]).

faq("How does it reach a conclusion?",
    "Your answers become facts. Each rule lists the facts it needs, and it fires when all of them hold. The report shows those facts under every finding, so you can check the reasoning yourself.").
faq("What does Not sure do?",
    "It leaves the fact unknown, which is different from no. Unknown facts never lower the score. The report shows the score you would get if every unknown turned out badly, and lists the questions that matter most.").
faq("How is the score calculated?",
    "It starts at 100 and loses points for each finding. When a specific rule and a general one describe the same problem, only the specific one counts.").
faq("How is the fix order chosen?",
    "The planner removes the most severe risk first and prefers the fix that wins back more points. After each step it audits again, because a fix can raise a new question: once HTTPS is on, HSTS starts to matter.").
faq("Where do the ways in come from?",
    "From a small graph of what an intruder can hold: code running in the app, a password, a shell, root. Your answers decide which moves are possible, and Prolog searches for routes.").
faq("Are my answers stored?",
    "No. The answers are encoded in the address of the report, so the link itself is the report. Like any web address, it can appear in browser history and server logs. Pasted configuration is read once and not kept.").
faq("Does it scan my server?",
    "No. It judges what you tell it, so it is only as right as your answers. It also knows a limited set of rules. Treat a high score as a good start, not as proof.").

api_page(_Request) :-
    site_origin(Origin),
    findall(F-L, known_fact(F, L), Facts),
    format(string(Curl), "curl -s ~w/api/v1/audit \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"facts\": {\"public_app\": true, \"nginx_has_csp\": false}}'", [Origin]),
    format(string(CurlAnalyze), "jq -Rs '{kind: \"sshd\", text: .}' /etc/ssh/sshd_config \\\n  | curl -s ~w/api/v1/analyze \\\n      -H 'Content-Type: application/json' -d @-", [Origin]),
    reply_page(_{title:"API", path:"/api",
                 description:"A free JSON API for rule-based security audits: send facts, get findings with proof, a fix plan, and attack paths."},
    [
        div(class(intro), [h1('API'), p([t('Everything on this site is available as JSON, without a key. Each address may send 30 requests a minute. The full description is in'), ' ', a(href('/api/openapi.json'), t('OpenAPI format')), '.'])]),
        div(class([listing, 'table-wrap', section]), table([
            thead(tr([th(t('Request')), th(t('Result'))])),
            tbody([
                tr([td(code('POST /api/v1/audit')), td(t('Findings with proof, score, fix plan, attack paths, and open questions.'))]),
                tr([td(code('POST /api/v1/analyze')), td(t('Problems in a configuration text, by line, and the facts it proves.'))]),
                tr([td(code('POST /api/v1/query')), td(t('Answers to a Prolog query over the rules and an audit.'))]),
                tr([td(code('GET /api/v1/rules')), td(t('The whole rule base: facts, rules, penalties, and attack steps.'))])
            ])
        ])),
        section(class('section stack'), [
            h2(t('Audit a set of facts')),
            p(t('Facts are true or false. Leave out, or send null for, anything you do not know.')),
            \snippet_block(_{place:t('Shell'), code:Curl, scope:audit})
        ]),
        section(class('section stack'), [
            h2(t('Check a file in a pipeline')),
            p(t('kind is headers, nginx, sshd, compose, or auto.')),
            \snippet_block(_{place:t('Shell'), code:CurlAnalyze, scope:analyze})
        ]),
        section(class('section stack'), [
            h2(t('Fact names')),
            div(class([listing, 'table-wrap']), table(tbody(\sequence(fact_row, Facts))))
        ])
    ]).

fact_row(Name-Label) --> html(tr([td(code(Name)), td(Label)])).
