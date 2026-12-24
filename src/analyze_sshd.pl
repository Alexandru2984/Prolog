:- module(analyze_sshd, [analyze_sshd/2]).

:- use_module(library(lists)).
:- use_module(i18n).
:- use_module(library(apply)).

%!  analyze_sshd(+Text, -Result) is det.
%
%   sshd uses the first value it finds, and lines after Match apply only to
%   some connections, so only the global part decides the facts.

analyze_sshd(Text, Result) :-
    split_string(Text, "\n", "", Lines),
    settings(Lines, 1, global, Settings),
    (   Settings == []
    ->  Result = syntax("No sshd_config settings were found in the text.")
    ;   findall(Issue, issue(Settings, Issue), Issues),
        findall(Fact, fact(Settings, Fact), Facts),
        Result = result(Issues, Facts)
    ).

%   Settings are set(Line, Scope, Keyword, Arguments), all lowercase.
settings([], _, _, []).
settings([Raw|Rest], N, Scope0, Settings) :-
    N1 is N + 1,
    string_lower(Raw, Lower),
    split_string(Lower, " \t=", " \t\r\"", Parts0),
    exclude(==(""), Parts0, Parts),
    (   Parts = [Keyword|Arguments],
        Arguments = [_|_],
        \+ string_concat("#", _, Keyword)
    ->  ( Keyword == "match" -> Scope = match ; Scope = Scope0 ),
        Settings = [set(N, Scope, Keyword, Arguments)|More]
    ;   Scope = Scope0,
        Settings = More
    ),
    settings(Rest, N1, Scope, More).

setting(Settings, Keyword, Line, Value) :-
    alias(Keyword, Name),
    memberchk(set(Line, global, Name, [Value|_]), Settings).

alias("kbdinteractiveauthentication", Name) :- !,
    member(Name, ["kbdinteractiveauthentication", "challengeresponseauthentication"]).
alias(Keyword, Keyword).

effective(Settings, Keyword, Default, Line, Value) :-
    (   setting(Settings, Keyword, Line0, Value0)
    ->  Line = Line0, Value = Value0
    ;   Line = 0, Value = Default
    ).

issue(S, issue(L, high, "Passwords are accepted", Detail)) :-
    effective(S, "passwordauthentication", "yes", L, "yes"),
    (   L =:= 0
    ->  Detail = "PasswordAuthentication is not set, and the default is yes. Add: PasswordAuthentication no"
    ;   Detail = "Set PasswordAuthentication no and log in with keys."
    ).
issue(S, issue(L, medium, "Passwords may still work through PAM", "Set KbdInteractiveAuthentication no. It is a separate way to type a password, and its default is yes.")) :-
    effective(S, "passwordauthentication", "yes", _, "no"),
    effective(S, "kbdinteractiveauthentication", "yes", L, "yes"),
    effective(S, "usepam", "no", _, "yes").
issue(S, issue(L, high, "Root can log in with a password", "Set PermitRootLogin no and use a named account with sudo.")) :-
    setting(S, "permitrootlogin", L, "yes").
issue(S, issue(L, low, "Root can still log in with a key", "PermitRootLogin no is stricter, and leaves a record of which person logged in.")) :-
    effective(S, "permitrootlogin", "prohibit-password", L, Value),
    memberchk(Value, ["prohibit-password", "without-password", "forced-commands-only"]).
issue(S, issue(L, critical, "Accounts without a password can log in", "Set PermitEmptyPasswords no.")) :-
    member(set(L, _, "permitemptypasswords", ["yes"|_]), S).
issue(S, issue(L, critical, "SSH protocol 1 is allowed", "Protocol 1 is broken. Remove the line; current servers support only version 2.")) :-
    member(set(L, _, "protocol", [Value|_]), S),
    split_string(Value, ",", " ", Versions),
    memberchk("1", Versions).
issue(S, issue(L, medium, "A Match block turns passwords back on", "Connections that match this block can use a password again.")) :-
    member(set(L, match, "passwordauthentication", ["yes"|_]), S).
issue(S, issue(L, low, "Many password attempts per connection", "MaxAuthTries 3 or 4 is enough for people.")) :-
    setting(S, "maxauthtries", L, Value),
    catch(number_string(N, Value), _, fail),
    N > 6.
issue(S, issue(L, low, "X11 forwarding is on", "Set X11Forwarding no unless you run graphical programs over SSH.")) :-
    setting(S, "x11forwarding", L, "yes").
issue(S, issue(L, medium, "Weak algorithms are enabled", Detail)) :-
    member(set(L, _, Keyword, [List|_]), S),
    memberchk(Keyword, ["ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"]),
    \+ string_concat("-", _, List),
    split_string(List, ",", "+^ ", Names),
    include(weak_algorithm, Names, Weak),
    Weak = [_|_],
    atomic_list_concat(Weak, ', ', Joined),
    tr("Remove ~w.", [Joined], Detail).
issue(S, issue(L, info, "Included files are not checked", "Settings from other files apply too. Run sudo sshd -T and paste its output to check the final result.")) :-
    once(member(set(L, _, "include", _), S)).

weak_algorithm(Name) :-
    member(Mark, ["cbc", "arcfour", "3des", "blowfish", "md5", "hmac-sha1", "umac-64", "group1-", "group14-sha1", "group-exchange-sha1", "ssh-dss"]),
    sub_string(Name, _, _, _, Mark),
    !.
weak_algorithm("ssh-rsa").

fact(S, ssh_password_login_enabled(Value)) :-
    effective(S, "passwordauthentication", "yes", _, Setting),
    yes_no(Setting, Value).
fact(S, ssh_root_login_enabled(Value)) :-
    effective(S, "permitrootlogin", "prohibit-password", _, Setting),
    ( Setting == "yes" -> Value = true ; Value = false ).

yes_no("yes", true).
yes_no("no", false).
