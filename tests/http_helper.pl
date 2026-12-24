:- module(http_helper, [start/0, stop/0, get/3, idle_connection/1, post_form/4, post_json/4, raw/2, reply_contains/2]).

/* Runs the real server on a free loopback port with a temporary data dir. */

:- use_module(library(http/thread_httpd)).
:- use_module(library(http/json)).
:- use_module(library(socket)).
:- use_module(library(uri)).
:- use_module(library(filesex)).
:- use_module(library(readutil)).
:- use_module(library(utf8)).
:- use_module('../src/http_routes').
:- use_module('../src/persistence').
:- use_module('../src/rate_limit').

:- dynamic running/2.

start :-
    setenv('APP_USERNAME', admin),
    setenv('APP_PASSWORD', 'correct horse'),
    unsetenv('APP_PASSWORD_HASH'),
    retractall(rate_limit:window(_, _, _, _)),
    tmp_file(prolog_security, Dir),
    make_directory_path(Dir),
    set_exports_dir(Dir),
    open_server(localhost:Port, 4),
    assertz(running(Port, Dir)).

stop :-
    forall(retract(running(Port, Dir)),
           ( http_stop_server(Port, []), delete_directory_and_contents(Dir) )).

get(Path, Headers, Reply) :-
    request("GET", Path, Headers, "", Reply).
post_form(Path, Fields, Headers, Reply) :-
    uri_query_components(Query, Fields),
    request("POST", Path, ["Content-Type: application/x-www-form-urlencoded"|Headers], Query, Reply).
post_json(Path, Dict, Headers, Reply) :-
    with_output_to(string(Body), json_write_dict(current_output, Dict, [width(0)])),
    request("POST", Path, ["Content-Type: application/json"|Headers], Body, Reply).

request(Method, Path, Headers, Body, Reply) :-
    string_length(Body, Length),
    ( Method == "POST" -> format(string(L), "Content-Length: ~w", [Length]), All = [L|Headers] ; All = Headers ),
    with_output_to(string(Text), (
        format("~w ~w HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n", [Method, Path]),
        forall(member(H, All), format("~w\r\n", [H])),
        format("\r\n~w", [Body]))),
    raw(Text, Reply).

%   Reply is reply(Status, Text) with Text the full response.
raw(Text, reply(Status, Response)) :-
    running(Port, _),
    setup_call_cleanup(
        tcp_connect(localhost:Port, Stream, []),
        (   set_stream(Stream, encoding(utf8)),
            set_stream(Stream, timeout(8)),
            write(Stream, Text),
            flush_output(Stream),
            set_stream(Stream, encoding(octet)),
            read_string(Stream, _, Bytes),
            decoded(Bytes, Response)
        ),
        close(Stream, [force(true)])),
    split_string(Response, " ", "", [_, Code|_]),
    number_string(Status, Code).

%!  idle_connection(-Stream)
%
%   A connection that got its reply and now stays open without a request.

idle_connection(Stream) :-
    running(Port, _),
    tcp_connect(localhost:Port, Stream, []),
    set_stream(Stream, timeout(8)),
    format(Stream, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n", []),
    flush_output(Stream),
    peek_string(Stream, 15, _).

reply_contains(reply(_, Text), Part) :-
    sub_string(Text, _, _, _, Part),
    !.

%   Fonts and images stay as bytes; everything else is checked UTF-8.
decoded(Bytes, Text) :-
    (   sub_string(Bytes, _, _, _, "charset=UTF-8")
    ->  string_codes(Bytes, Codes),
        phrase(utf8_codes(TextCodes), Codes),
        string_codes(Text, TextCodes)
    ;   Text = Bytes
    ).
