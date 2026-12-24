:- module(auth, [
    is_admin/0,
    log_in/3,
    log_out/0,
    password_matches/2
]).

/** <module> Admin login

One account, configured by APP_USERNAME and either APP_PASSWORD_HASH
(preferred, PBKDF2) or APP_PASSWORD.
*/

:- use_module(library(http/http_session)).
:- use_module(library(crypto)).
:- use_module(library(apply)).
:- use_module(library(yall)).
:- use_module(library(lists)).
:- use_module(config).
:- use_module(rate_limit).

max_failures(5).
failure_window(900).
max_session_age(43200).

:- http_set_session_options([
    create(noauto),
    timeout(3600),
    cookie(prolog_security_session),
    path(/),
    samesite(strict)
]).

%!  is_admin is semidet.
%
%   True inside a request that carries a live admin session.  Sessions end
%   after an hour idle and in any case 12 hours after login.

is_admin :-
    http_in_session(_),
    catch(http_session_data(admin_since(Since)), _, fail),
    get_time(Now),
    max_session_age(Max),
    Now - Since < Max,
    !.

%!  log_in(+Request, +Credentials, -Outcome) is det.
%
%   Outcome is ok, denied or locked.  The lock is checked before the password
%   is hashed, so guessing cannot be used to burn CPU either.

log_in(Request, Username-Password, Outcome) :-
    client_key(Request, Client),
    max_failures(Max),
    failure_window(Window),
    (   over_limit(login_failure, Client, Max)
    ->  Outcome = locked
    ;   valid_credentials(Username, Password)
    ->  clear_hits(login_failure, Client),
        http_open_session(_, [renew(true)]),
        http_session_retractall(admin_since(_)),
        get_time(Now),
        http_session_assert(admin_since(Now)),
        Outcome = ok
    ;   record_hit(login_failure, Client, Window),
        Outcome = denied
    ).

log_out :-
    (   http_in_session(Session)
    ->  http_close_session(Session)
    ;   true
    ).

valid_credentials(Username, Password) :-
    config:env_default('APP_USERNAME', admin, ExpectedUser),
    ( same_text(Username, ExpectedUser) -> UserOk = true ; UserOk = false ),
    ( stored_password(Stored), password_matches(Password, Stored) -> PasswordOk = true ; PasswordOk = false ),
    UserOk == true,
    PasswordOk == true.

stored_password(hash(Hash)) :-
    config:env_default('APP_PASSWORD_HASH', '', Hash),
    Hash \== '',
    !.
stored_password(plain(Password)) :-
    config:env_default('APP_PASSWORD', '', Password),
    \+ memberchk(Password, ['', change_me]).

%!  password_matches(+Password, +Stored) is semidet.

password_matches(Password, hash(Hash)) :-
    text_to_string(Password, Text),
    catch(once(crypto_password_hash(Text, Hash)), _, fail).
password_matches(Password, plain(Expected)) :-
    same_text(Password, Expected).

%   Digests have equal length, so the comparison reveals neither the length of
%   the secret nor the position of the first difference.
same_text(A, B) :-
    digest(A, DigestA),
    digest(B, DigestB),
    foldl([X,Y,Acc0,Acc]>>(Acc is Acc0 \/ (X xor Y)), DigestA, DigestB, 0, 0).

digest(Text0, Bytes) :-
    text_to_string(Text0, Text),
    crypto_data_hash(Text, Hex, [algorithm(sha256), encoding(utf8)]),
    hex_bytes(Hex, Bytes).
