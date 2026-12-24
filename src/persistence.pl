:- module(persistence, [
    save_audit_session/5,
    list_audit_sessions/1,
    load_audit_session/2,
    delete_audit_session/1,
    export_path/2,
    set_exports_dir/1
]).

:- use_module(library(http/json)).
:- use_module(library(date)).
:- use_module(library(filesex)).
:- use_module(library(random)).
:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(export).

:- dynamic exports_dir/1.

exports_dir('data/exports').

%!  set_exports_dir(+Dir)
%
%   Tests point this at a temporary directory.

set_exports_dir(Dir) :-
    retractall(exports_dir(_)),
    assertz(exports_dir(Dir)).

listed_max(200).

save_audit_session(Label, Facts, Result, JsonPath, MarkdownPath) :-
    exports_dir(Dir),
    make_directory_path(Dir),
    get_time(Now),
    format_time(atom(Stamp), '%Y%m%d-%H%M%S', Now),
    safe_label(Label, SafeLabel),
    random_between(0x100000, 0xffffff, Nonce),
    format(atom(Base), '~w-~16r-~w', [Stamp, Nonce, SafeLabel]),
    directory_file_path(Dir, Base, Stem),
    atom_concat(Stem, '.json', JsonPath),
    atom_concat(Stem, '.md', MarkdownPath),
    Saved = Result.put(_{label:Label, saved_at:Stamp, facts:Facts}),
    export:audit_json_atom(Saved, Json),
    export:audit_markdown(Saved, Markdown),
    write_atomically(MarkdownPath, Markdown),
    write_atomically(JsonPath, Json).

%   A crash or full disk leaves a stray .tmp file, never a truncated report.
write_atomically(Path, Text) :-
    atom_concat(Path, '.tmp', Temporary),
    setup_call_cleanup(
        open(Temporary, write, Out, [encoding(utf8)]),
        write(Out, Text),
        close(Out)),
    rename_file(Temporary, Path).

%!  list_audit_sessions(-Sessions:list(dict)) is det.
%
%   Newest first.  A file that cannot be read is listed without details
%   instead of hiding every other report.

list_audit_sessions(Sessions) :-
    exports_dir(Dir),
    (   exists_directory(Dir)
    ->  directory_files(Dir, Files0),
        include(safe_export_file, Files0, Files),
        sort(0, @>=, Files, Sorted),
        listed_max(Max),
        ( length(Newest, Max), append(Newest, _, Sorted) -> true ; Newest = Sorted ),
        maplist(session_summary, Newest, Sessions)
    ;   Sessions = []
    ).

session_summary(File, _{file:File, label:Label, saved_at:SavedAt, score:Score, posture:Posture, code:Code}) :-
    (   catch(load_audit_session(File, Saved), _, fail),
        is_dict(Saved)
    ->  true
    ;   Saved = _{}
    ),
    default_value(Saved, label, File, Label),
    default_value(Saved, saved_at, "", SavedAt),
    default_value(Saved, score, "", Score),
    default_value(Saved, posture, "unreadable", Posture),
    default_value(Saved, code, "", Code).

default_value(Dict, Key, Default, Value) :-
    ( get_dict(Key, Dict, Value0) -> Value = Value0 ; Value = Default ).

load_audit_session(File, Dict) :-
    safe_export_file(File),
    export_path(File, Path),
    setup_call_cleanup(open(Path, read, In, [encoding(utf8)]), json_read_dict(In, Dict), close(In)).

delete_audit_session(File) :-
    safe_export_file(File),
    export_path(File, JsonPath),
    exists_file(JsonPath),
    file_name_extension(Stem, json, JsonPath),
    file_name_extension(Stem, md, MarkdownPath),
    delete_file(JsonPath),
    ( exists_file(MarkdownPath) -> delete_file(MarkdownPath) ; true ).

export_path(File, Path) :-
    exports_dir(Dir),
    directory_file_path(Dir, File, Path).

safe_export_file(File) :-
    atom(File),
    file_name_extension(_, json, File),
    atom_codes(File, Codes),
    Codes = [First|_],
    First =\= 0'.,
    forall(member(C, Codes), file_code(C)).

file_code(C) :- between(0'a, 0'z, C), !.
file_code(C) :- between(0'0, 0'9, C), !.
file_code(C) :- memberchk(C, `-.`).

safe_label(Label, Safe) :-
    text_to_string(Label, Text),
    string_lower(Text, Lower),
    string_codes(Lower, Codes),
    maplist([C,S]>>( file_code(C), C =\= 0'. -> S = C ; S = 0'- ), Codes, Mapped),
    string_codes(Dashed, Mapped),
    split_string(Dashed, "-", "-", Parts0),
    exclude(==(""), Parts0, Parts),
    atomic_list_concat(Parts, '-', Joined),
    (   Joined == '' -> Safe = audit
    ;   sub_atom(Joined, 0, 60, _, Short) -> Safe = Short
    ;   Safe = Joined
    ).
