:- module(request_guard, [serve/1, reply_problem/3]).

/** <module> Checks that run before any handler, and error replies after it

Handlers never see a request without a bounded body, and clients never see a
Prolog exception: unexpected errors are logged under a reference and the reply
carries only that reference.
*/

:- use_module(library(http/http_dispatch)).
:- use_module(library(http/json)).
:- use_module(library(lists)).
:- use_module(library(random)).
:- use_module(library(memfile)).
:- use_module(i18n).
:- use_module(error_pages).

max_body_bytes(262144).

%!  serve(+Request)

serve(Request0) :-
    (   localize_request(Request0, Request)
    ->  catch(guarded(Request), Error, translate(Error, Request))
    ;   reply_problem(Request0, 404, "There is no page at this address.")
    ).

guarded(Request) :-
    memberchk(method(Method), Request),
    check_method(Method, Request),
    check_body(Method, Request),
    check_same_origin(Method, Request),
    (   http_dispatch(Request)
    ->  true
    ;   throw(error(handler_failed, _))
    ).

check_method(Method, _) :-
    memberchk(Method, [get, head, post]),
    !.
check_method(_, Request) :-
    reply_problem(Request, 405, "This address does not support that method.").

%   Without a Content-Length the HTTP library reads until the peer hangs up,
%   which let a handful of idle requests occupy every worker.
check_body(post, Request) :-
    !,
    max_body_bytes(Max),
    (   memberchk(content_length(Length), Request),
        integer(Length)
    ->  (   Length =< Max
        ->  true
        ;   reply_problem(Request, 413, "The request is larger than 256 KB.")
        )
    ;   reply_problem(Request, 411, "The request must declare its length.")
    ).
check_body(_, _).

%   SameSite cookies already stop cross-site form posts; this holds even when a
%   browser or a sibling subdomain gets around them.  The public API uses no
%   cookies and is exempt.
check_same_origin(post, Request) :-
    memberchk(path(Path), Request),
    \+ sub_atom(Path, 0, _, _, '/api/'),
    foreign_origin(Request),
    !,
    reply_problem(Request, 403, "The form was submitted from another site.").
check_same_origin(_, _).

foreign_origin(Request) :-
    memberchk(sec_fetch_site(Site), Request),
    !,
    \+ memberchk(Site, ['same-origin', none]).
foreign_origin(Request) :-
    memberchk(origin(Origin), Request),
    \+ own_origin(Origin, Request).

own_origin(Origin, Request) :-
    memberchk(host(Host), Request),
    (   memberchk(port(Port), Request)
    ->  format(atom(Authority), '~w:~w', [Host, Port])
    ;   Authority = Host
    ),
    member(Name, [Host, Authority]),
    member(Scheme, ['https://', 'http://']),
    atom_concat(Scheme, Name, Origin),
    !.

%!  reply_problem(+Request, +Code, +Message)
%
%   Abort the request with an error page, or JSON for API clients.  The
%   connection is closed because an unread body may still be in flight.

reply_problem(Request, Code, Message) :-
    problem_body(Request, Code, Message, Type, Body),
    throw(http_reply(bytes(Type, Body), [status(Code), connection(close), cache_control('no-store')])).

problem_body(Request, Code, Message0, Type, Body) :-
    tr(Message0, Message),
    (   wants_json(Request)
    ->  Type = 'application/json; charset=UTF-8',
        with_output_to(string(Text),
                       json_write_dict(current_output, _{error:Message, status:Code}, [width(0)]))
    ;   Type = 'text/html; charset=UTF-8',
        error_pages:error_page(Code, Message, Text)
    ),
    string_code_bytes(Text, Body).

string_code_bytes(Text, Bytes) :-
    setup_call_cleanup(
        new_memory_file(File),
        (   setup_call_cleanup(open_memory_file(File, write, Out, [encoding(utf8)]),
                               write(Out, Text), close(Out)),
            memory_file_to_codes(File, Bytes, octet)
        ),
        free_memory_file(File)).

wants_json(Request) :-
    memberchk(path(Path), Request),
    sub_atom(Path, 0, _, _, '/api/'),
    !.

%   Redirects, files and similar replies are control flow; pass them on.
translate(http_reply(Reply), Request) :- !, translate(http_reply(Reply, []), Request).
translate(http_reply(Reply, Header), Request) :- !,
    (   refusal(Reply, Code, Message)
    ->  reply_problem(Request, Code, Message)
    ;   throw(http_reply(Reply, Header))
    ).
translate(http_reply(Reply, Header, Context), _) :- !,
    throw(http_reply(Reply, Header, Context)).
translate(error(existence_error(http_location, _), _), Request) :- !,
    reply_problem(Request, 404, "There is no page at this address.").
translate(error(existence_error(file, _), _), Request) :- !,
    reply_problem(Request, 404, "There is no page at this address.").
translate(error(Formal, _), Request) :-
    client_error(Formal),
    !,
    reply_problem(Request, 400, "The request could not be read. Check its format and try again.").
translate(Error, Request) :-
    random_between(0x10000000, 0xffffffff, N),
    format(string(Reference), "~16r", [N]),
    memberchk(path(Path), Request),
    print_message(error, format("[~s] ~w", [Reference, Path])),
    print_message(error, Error),
    tr("Something failed on the server. Reference: ~w.", [Reference], Message),
    reply_problem(Request, 500, Message).

refusal(not_found(_), 404, "There is no page at this address.").
refusal(forbidden(_), 403, "You do not have access to this page.").
refusal(method_not_allowed(_, _), 405, "This address does not support that method.").
refusal(bad_request(_), 400, "The request could not be read. Check its format and try again.").

%   Raised by the HTTP library while decoding parameters, forms or JSON.
client_error(syntax_error(json(_))).
client_error(syntax_error(illegal_number)).
client_error(syntax_error(url)).
client_error(existence_error(http_parameter, _)).
client_error(type_error(http_parameter, _)).
client_error(existence_error(header, _)).
client_error(domain_error(form_data, _)).
client_error(domain_error(content_type, _)).
client_error(domain_error(mimetype, _)).
client_error(type_error(mimetype(_), _)).
