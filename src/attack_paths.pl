:- module(attack_paths, [attack_paths/2, attack_step/5, place/2]).

/** <module> How findings chain together

A small graph of what an intruder can hold, with edges that exist only when
the audited facts allow them.  Paths come from ordinary Prolog search.
*/

:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(i18n).

%!  place(?Id, ?Label)

place(Id, Label) :- place_text(Id, Label0), tr(Label0, Label).

place_text(internet, 'The internet').
place_text(source, 'Your source code').
place_text(secrets, 'Your passwords and keys').
place_text(admin, 'The admin area').
place_text(app, 'Code running in the app').
place_text(shell, 'A user shell on the server').
place_text(database, 'The database').
place_text(root, 'Full control of the server').
place_text(data_stolen, 'Your data is copied').
place_text(data_lost, 'Your data is gone for good').

goal(root).
goal(data_stolen).
goal(data_lost).

%!  attack_step(?From, ?To, ?Id, ?Label, ?Conditions)

attack_step(From, To, Id, Label, Conditions) :-
    step_text(From, To, Id, Label0, Conditions),
    tr(Label0, Label).

step_text(internet, shell, guess_ssh_password, 'Guess an SSH password',
            [ssh_port_public(true), ssh_password_login_enabled(true)]).
step_text(internet, root, guess_root_password, 'Guess the root password over SSH',
            [ssh_port_public(true), ssh_password_login_enabled(true), ssh_root_login_enabled(true)]).
step_text(internet, secrets, download_env, 'Download the exposed .env file',
            [exposes_env_file(true)]).
step_text(internet, source, clone_git, 'Rebuild the repository from the exposed .git directory',
            [exposes_git_directory(true)]).
step_text(source, secrets, read_committed_secrets, 'Read the credentials committed to it',
            [secrets_in_repository(true)]).
step_text(internet, app, upload_script, 'Upload a script and open its address',
            [uploads_enabled(true), upload_extension_validation(false)]).
step_text(internet, app, use_debugger, 'Run code through the public debugger',
            [public_app(true), debug_mode_enabled(true)]).
step_text(internet, app, exploit_dependency, 'Exploit a known flaw in an outdated dependency',
            [public_app(true), dependency_scanning(false)]).
step_text(internet, app, abuse_open_cache, 'Write files on the server through the open Redis',
            [cache_publicly_exposed(true)]).
step_text(internet, root, use_docker_api, 'Start a container on the open Docker API with the disk mounted',
            [docker_in_use(true), docker_api_exposed(true)]).
step_text(internet, admin, guess_admin_password, 'Guess the admin password with unlimited attempts',
            [public_app(true), default_admin_path_enabled(true), app_has_rate_limiting(false), admin_mfa_enabled(false)]).
step_text(internet, admin, intercept_login, 'Read an admin login sent over plain HTTP',
            [public_app(true), https_enabled(false)]).
step_text(internet, database, guess_database_password, 'Guess the password on the public PostgreSQL port',
            [postgres_publicly_exposed(true)]).
step_text(secrets, database, reuse_credentials, 'Log in to the public PostgreSQL port with the leaked password',
            [postgres_publicly_exposed(true)]).
step_text(secrets, database, reuse_credentials_in_phpmyadmin, 'Log in to phpMyAdmin with the leaked password',
            [exposes_phpmyadmin(true)]).
step_text(admin, database, export_from_admin, 'Export records from the admin area',
            [database_in_use(true)]).
step_text(app, database, use_app_connection, 'Use the database connection the app already has',
            [database_in_use(true)]).
step_text(app, root, app_is_root, 'Nothing more to do: the app runs as root',
            [app_runs_as_root(true)]).
step_text(app, root, use_docker_socket, 'Start a privileged container through the mounted Docker socket',
            [docker_in_use(true), docker_socket_mounted(true)]).
step_text(app, root, escape_privileged_container, 'Break out of the privileged container',
            [docker_in_use(true), containers_privileged(true)]).
step_text(shell, root, exploit_unpatched_system, 'Use a known flaw the system was never patched for',
            [os_auto_updates(false)]).
step_text(root, data_stolen, copy_disk, 'Copy everything on the disk', []).
step_text(database, data_stolen, dump_database, 'Dump the tables', []).
step_text(root, data_lost, encrypt_without_backup, 'Encrypt the disk; there is no backup to restore',
            [has_backups(false)]).
step_text(root, data_lost, delete_local_backups, 'Encrypt the disk and the backups stored on it',
            [has_backups(true), backups_offsite(false)]).

%!  attack_paths(+Facts, -Paths:list(dict)) is det.
%
%   The shortest way to each goal, plus up to two more that start differently.

attack_paths(Facts, Paths) :-
    findall(Step, ( Step = attack_step(_, _, _, _, Conditions), Step, subset(Conditions, Facts) ), Edges),
    findall(Path,
            ( goal(Goal), goal_paths(Goal, Edges, Chosen), member(Steps, Chosen),
              path_dict(Goal, Steps, Path) ),
            Paths).

goal_paths(Goal, Edges, Chosen) :-
    findall(Length-Steps,
            ( walk(internet, Goal, [internet], Edges, Steps), length(Steps, Length) ),
            All),
    keysort(All, Sorted),
    different_starts(Sorted, [], 3, Chosen).

walk(Goal, Goal, _, _, []) :- !.
walk(From, Goal, Visited, Edges, [Id|Rest]) :-
    member(attack_step(From, To, Id, _, _), Edges),
    \+ memberchk(To, Visited),
    ( To == Goal -> true ; \+ goal_only(To) ),
    walk(To, Goal, [To|Visited], Edges, Rest).

goal_only(data_stolen).
goal_only(data_lost).

different_starts(_, _, 0, []) :- !.
different_starts([], _, _, []).
different_starts([_-[First|Rest]|More], Seen, Left, Chosen) :-
    (   memberchk(First, Seen)
    ->  different_starts(More, Seen, Left, Chosen)
    ;   Left1 is Left - 1,
        Chosen = [[First|Rest]|Others],
        different_starts(More, [First|Seen], Left1, Others)
    ).

path_dict(Goal, Ids, _{goal:Goal, goal_label:GoalLabel, steps:Steps}) :-
    place(Goal, GoalLabel),
    maplist(step_dict, Ids, Steps).

step_dict(Id, _{id:Id, label:Label, reaches:To, reaches_label:ToLabel, because:Because}) :-
    attack_step(_, To, Id, Label, Conditions),
    place(To, ToLabel),
    findall(_{fact:Name, value:Value}, ( member(C, Conditions), C =.. [Name, Value] ), Because).
