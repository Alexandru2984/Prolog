:- module(api, [api_audit/1, api_analyze/1, api_query/1, api_rules/1, api_openapi/1, rules_json/1]).

:- use_module(library(http/http_json)).
:- use_module(library(http/json)).
:- use_module(library(lists)).
:- use_module(library(crypto)).
:- use_module(i18n).
:- use_module(html_layout).
:- use_module(request_guard).
:- use_module(rate_limit).
:- use_module(facts).
:- use_module(rules).
:- use_module(scoring).
:- use_module(explanations).
:- use_module(attack_paths).
:- use_module(audit_engine).
:- use_module(permalink).
:- use_module(export).
:- use_module(analyzer).
:- use_module(console).

%!  body(+Request, -Dict) is det.

body(Request, Dict) :-
    client_key(Request, Client),
    ( allow(api, Client, 30, 60) -> true
    ; reply_problem(Request, 429, "The limit is 30 requests a minute.") ),
    ( memberchk(method(post), Request) -> true
    ; reply_problem(Request, 405, "Send a POST request with a JSON body.") ),
    ( memberchk(content_type(Type), Request), sub_atom(Type, 0, _, _, 'application/json') -> true
    ; reply_problem(Request, 415, "Send Content-Type: application/json.") ),
    catch(http_read_json_dict(Request, Dict0), error(_, _), Dict0 = invalid),
    ( is_dict(Dict0) -> Dict = Dict0
    ; reply_problem(Request, 400, "The body must be a JSON object.") ).

facts_of(Request, Body, Required, Facts) :-
    (   get_dict(facts, Body, Input)
    ->  (   facts_from_json(Input, Facts, Problem)
        ->  ( var(Problem) -> true ; reply_problem(Request, 400, Problem) )
        ;   reply_problem(Request, 400, "facts must be an object or a list of {name, value} items.")
        )
    ;   get_dict(code, Body, CodeText), string(CodeText)
    ->  atom_string(Code, CodeText),
        ( code_facts(Code, Facts) -> true ; reply_problem(Request, 400, "That report code is not valid.") )
    ;   Required == required
    ->  reply_problem(Request, 400, "The body needs a facts field.")
    ;   Facts = []
    ).

text_field(Request, Body, Key, Text) :-
    (   get_dict(Key, Body, Text), string(Text) -> true
    ;   tr("The body needs a ~w field with text.", [Key], Message),
        reply_problem(Request, 400, Message)
    ).

api_audit(Request) :-
    body(Request, Body),
    facts_of(Request, Body, required, Facts),
    audit(Facts, Result),
    facts_code(Facts, Code),
    site_origin(Origin),
    atom_concat('/r/', Code, Path),
    local_path(Path, LocalPath),
    string_concat(Origin, LocalPath, Url),
    result_jsonable(Result.put(_{code:Code, url:Url}), Json),
    reply_json_dict(Json).

api_analyze(Request) :-
    body(Request, Body),
    text_field(Request, Body, text, Text),
    (   get_dict(kind, Body, KindText)
    ->  ( member(Kind, [auto, headers, nginx, sshd, compose]), atom_string(Kind, KindText) -> true
        ; reply_problem(Request, 400, "kind must be auto, headers, nginx, sshd, or compose.") )
    ;   Kind = auto
    ),
    analyze(Kind, Text, Outcome),
    (   Outcome = report(Report)
    ->  facts_object(Report.facts, Facts),
        facts_code(Report.facts, Code),
        reply_json_dict(_{kind:Report.kind, issues:Report.issues, facts:Facts, code:Code})
    ;   Outcome = problem(Message),
        reply_problem(Request, 422, Message)
    ).

api_query(Request) :-
    body(Request, Body),
    text_field(Request, Body, query, Query),
    facts_of(Request, Body, optional, Facts),
    run_query(Query, Facts, Outcome),
    (   Outcome = answers(Rows, More)
    ->  findall(Dict, ( member(Row, Rows), dict_pairs(Dict, _, Row) ), Answers),
        ( More == more -> Truncated = true ; Truncated = false ),
        reply_json_dict(_{answers:Answers, truncated:Truncated})
    ;   Outcome = problem(Message),
        reply_problem(Request, 422, Message)
    ).

facts_object(Facts, Object) :-
    findall(Name-Value, ( member(F, Facts), F =.. [Name, Value] ), Pairs),
    dict_pairs(Object, _, Pairs).

/* ---- The rule base as JSON ---- */

%   Kept per language: the labels in it are translated.
:- table rules_text/2.

rules_text(Language, Text) :-
    language(Language),
    rules_json(Json),
    with_output_to(string(Text), json_write_dict(current_output, Json, [width(0)])).

rules_json(_{facts:Facts, rules:Rules, supersedes:Supersedes, penalties:Penalties,
             postures:[[90, strong], [75, good], [50, needs_attention], [25, weak], [0, critical]],
             places:Places, steps:Steps}) :-
    findall(_{name:N, group:G, label:L, hint:H, worst:W}, ( fact(N, G, L, _, H), worst_value(N, W) ), Facts),
    findall(_{id:I, severity:S, topic:T, title:Title, conditions:C},
            ( rule(I, S, T, Cs), risk_title(I, Title), pairs(Cs, C) ), Rules),
    findall([A, B], supersedes(A, B), Supersedes),
    findall(S-P, severity_penalty(S, P), PenaltyPairs),
    dict_pairs(Penalties, _, PenaltyPairs),
    findall(P-L, place(P, L), PlacePairs),
    dict_pairs(Places, _, PlacePairs),
    findall(_{id:I, from:F, to:T, label:L, conditions:C}, ( attack_step(F, T, I, L, Cs), pairs(Cs, C) ), Steps).

pairs(Conditions, Pairs) :-
    findall([Name, Value], ( member(C, Conditions), C =.. [Name, Value] ), Pairs).

html_layout:rules_url(Url) :-
    language(Language),
    api:rules_version(Language, Version),
    format(atom(Url), '/api/v1/rules?lang=~w&v=~w', [Language, Version]).

:- table rules_version/2.

rules_version(Language, Version) :-
    rules_text(Language, Text),
    crypto_data_hash(Text, Hash, [algorithm(sha256)]),
    sub_atom(Hash, 0, 10, _, Version).

api_rules(_Request) :-
    language(Language),
    rules_text(Language, Text),
    format('Cache-Control: public, max-age=86400~nContent-type: application/json; charset=UTF-8~n~n~s', [Text]).

api_openapi(_Request) :-
    site_origin(Origin),
    findall(Name-_{type:[boolean, null], description:Label}, known_fact(Name, Label), FactPairs),
    dict_pairs(FactSchema, _, FactPairs),
    Error = _{description:"The request was refused; error says why.",
              content:_{'application/json':_{schema:_{type:object, properties:_{error:_{type:string}, status:_{type:integer}}}}}},
    Object = _{description:"The result.", content:_{'application/json':_{schema:_{type:object}}}},
    Responses = _{'200':Object, '400':Error, '422':Error, '429':Error},
    FactsRef = _{'$ref':"#/components/schemas/Facts"},
    reply_json_dict(_{
        openapi:"3.1.0",
        info:_{title:"Prolog Security API", version:"1.0.0", description:"Rule-based security audits. No key needed; 30 requests a minute per address. Add ?lang=ro to any address for texts in Romanian."},
        servers:[_{url:Origin}],
        paths:_{
            '/api/v1/audit':_{post:_{summary:"Audit a set of facts", responses:Responses,
                requestBody:_{required:true, content:_{'application/json':_{schema:_{type:object, properties:_{facts:FactsRef, code:_{type:string}}}}}}}},
            '/api/v1/analyze':_{post:_{summary:"Check a configuration text", responses:Responses,
                requestBody:_{required:true, content:_{'application/json':_{schema:_{type:object, required:[text],
                    properties:_{text:_{type:string, maxLength:65536}, kind:_{type:string, enum:[auto, headers, nginx, sshd, compose]}}}}}}}},
            '/api/v1/query':_{post:_{summary:"Query the rule base in Prolog", responses:Responses,
                requestBody:_{required:true, content:_{'application/json':_{schema:_{type:object, required:[query],
                    properties:_{query:_{type:string, maxLength:500}, facts:FactsRef, code:_{type:string}}}}}}}},
            '/api/v1/rules':_{get:_{summary:"Get the whole rule base", responses:_{'200':Object}}}
        },
        components:_{schemas:_{'Facts':_{type:object, additionalProperties:false, properties:FactSchema}}}
    }).
