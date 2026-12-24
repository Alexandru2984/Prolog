:- module(analyzer, [analyze/3, analyzer_kind/2, detect_kind/2]).

/** <module> Review of pasted configuration

Each analyzer reads text only.  It returns issues tied to line numbers and the
audit facts the text proves.  Nothing is fetched, stored, or logged.
*/

:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(time)).
:- use_module(i18n).
:- use_module(scoring).
:- use_module(analyze_sshd).
:- use_module(analyze_nginx).
:- use_module(analyze_headers).
:- use_module(analyze_compose).

max_chars(65536).
max_seconds(3).

%!  analyzer_kind(?Kind, ?Label)

analyzer_kind(Kind, Label) :- kind_text(Kind, Label0), tr(Label0, Label).

kind_text(headers, 'HTTP response headers').
kind_text(nginx, 'Nginx configuration').
kind_text(sshd, 'sshd_config').
kind_text(compose, 'Docker Compose file').

%!  analyze(+Kind, +Text:string, -Outcome) is det.
%
%   Outcome is report(Dict) or problem(Message).  Kind may be auto.

analyze(Kind, Text, Outcome) :-
    outcome(Kind, Text, Outcome0),
    ( Outcome0 = problem(Message0) -> tr(Message0, Message), Outcome = problem(Message) ; Outcome = Outcome0 ).

outcome(Kind0, Text, Outcome) :-
    string_length(Text, Length),
    max_chars(Max),
    (   normalize_space(string(""), Text)
    ->  Outcome = problem("Paste a configuration first.")
    ;   Length > Max
    ->  Outcome = problem("The text is longer than 64 KB. Paste the relevant part.")
    ;   ( Kind0 == auto -> detect_kind(Text, Kind) ; Kind = Kind0 ),
        analyzer_kind(Kind, Label)
    ->  max_seconds(Seconds),
        catch(call_with_time_limit(Seconds, once(run(Kind, Text, Result))), Error, true),
        (   Error == time_limit_exceeded
        ->  Outcome = problem("The text took too long to read. Paste a smaller part.")
        ;   nonvar(Error)
        ->  throw(Error)
        ;   Result = syntax(Message)
        ->  Outcome = problem(Message)
        ;   Result = result(Issues0, Facts),
            order_issues(Issues0, Issues),
            Outcome = report(_{kind:Kind, label:Label, issues:Issues, facts:Facts})
        )
    ;   Outcome = problem("This is not a format the analyzer knows.")
    ).

run(sshd, Text, Result) :- analyze_sshd(Text, Result).
run(nginx, Text, Result) :- analyze_nginx(Text, Result).
run(headers, Text, Result) :- analyze_headers(Text, Result).
run(compose, Text, Result) :- analyze_compose(Text, Result).

%   issue(Line, Severity, Title, Detail); Line 0 means something is missing.
order_issues(Issues0, Issues) :-
    findall(Rank-Line-_{line:Line, severity:Severity, title:Title, detail:Detail},
            ( member(issue(Line, Severity, Title0, Detail0), Issues0), severity_rank(Severity, R), Rank is -R,
              tr(Title0, Title), tr(Detail0, Detail) ),
            Keyed0),
    sort(1, @=<, Keyed0, Keyed),
    findall(Issue, member(_-Issue, Keyed), Issues).

%!  detect_kind(+Text, -Kind) is det.

detect_kind(Text, Kind) :-
    string_lower(Text, Lower),
    split_string(Lower, "\n", " \t\r", Lines),
    (   member(Line, Lines), string_concat("http/", _, Line)
    ->  Kind = headers
    ;   memberchk("services:", Lines)
    ->  Kind = compose
    ;   sub_string(Lower, _, _, _, "{"),
        sub_string(Lower, _, _, _, ";")
    ->  Kind = nginx
    ;   member(Line, Lines),
        member(Word, ["permitrootlogin", "passwordauthentication", "pubkeyauthentication", "authorizedkeysfile", "usepam", "subsystem"]),
        ( string_concat(Word, _, Line) ; string_concat("#", Rest, Line), string_concat(Word, _, Rest) )
    ->  Kind = sshd
    ;   member(Line, Lines), sub_string(Line, _, _, _, ": ")
    ->  Kind = headers
    ;   Kind = nginx
    ).
