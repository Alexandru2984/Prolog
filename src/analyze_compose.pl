:- module(analyze_compose, [analyze_compose/2]).

:- use_module(library(lists)).
:- use_module(library(apply)).
:- use_module(library(yaml)).

%!  analyze_compose(+Text, -Result) is det.

analyze_compose(Text, Result) :-
    (   catch(yaml_read(string(Text), Document), error(_, _), fail),
        is_dict(Document),
        lookup(Document, services, Services),
        is_dict(Services)
    ->  split_string(Text, "\n", "\r", Lines),
        dict_pairs(Services, _, Pairs0),
        include(service_pair, Pairs0, Pairs),
        findall(Issue, ( member(Name-Service, Pairs), issue(Service, Name, Lines, Issue) ), Issues0),
        sort(Issues0, Issues),
        findall(Fact, fact(Pairs, Fact), Facts0),
        sort(Facts0, Facts),
        Result = result(Issues, Facts)
    ;   Result = syntax("This is not valid YAML with a services section.")
    ).

service_pair(_-Service) :- is_dict(Service).

lookup(Dict, Key, Value) :- get_dict(Key, Dict, Value).

items(Service, Key, Item) :-
    lookup(Service, Key, List),
    is_list(List),
    member(Item, List).

text(Value, Text) :-
    ( atomic(Value) -> format(string(Text), "~w", [Value]) ; fail ).

%   The YAML library reports no positions, so find the text inside the service.
line_of(Lines, Service, Needle, Line) :-
    format(string(Head), "~w:", [Service]),
    (   nth1(Start, Lines, L0), split_string(L0, "", " ", [Head])
    ->  true
    ;   Start = 1
    ),
    (   nth1(Line, Lines, L), Line >= Start, \+ comment(L), sub_string(L, _, _, _, Needle)
    ->  true
    ;   Line = Start
    ).

comment(Line) :- split_string(Line, "", " \t", [T]), string_concat("#", _, T).

issue(S, Name, Lines, issue(Line, high, Title, "It can reach host devices and kernel settings. Remove privileged and add single capabilities if needed.")) :-
    lookup(S, privileged, true),
    line_of(Lines, Name, "privileged", Line),
    format(string(Title), "~w runs in privileged mode", [Name]).
issue(S, Name, Lines, issue(Line, high, Title, "Whoever controls this container controls the server. Remove the mount or use a filtering socket proxy.")) :-
    mount(S, "docker.sock", Line, Lines, Name),
    format(string(Title), "~w can control Docker", [Name]).
issue(S, Name, Lines, issue(Line, high, Title, "Mount only the folders it needs, read-only where possible.")) :-
    items(S, volumes, Volume),
    volume_source(Volume, Source),
    memberchk(Source, ["/", "/etc", "/root", "/var", "/home"]),
    line_of(Lines, Name, Source, Line),
    format(string(Title), "~w mounts ~w from the host", [Name, Source]).
issue(S, Name, Lines, issue(Line, medium, Title, "Containers on the host network or process space lose that isolation.")) :-
    member(Key, [network_mode, pid, ipc]),
    lookup(S, Key, Value), text(Value, "host"),
    atom_string(Key, KeyText),
    line_of(Lines, Name, KeyText, Line),
    format(string(Title), "~w shares the host ~w", [Name, Key]).
issue(S, Name, Lines, issue(Line, high, Title, "This capability is close to full root on the host. Drop it.")) :-
    items(S, cap_add, Capability0), text(Capability0, Capability1), string_upper(Capability1, Capability),
    member(Bad, ["ALL", "SYS_ADMIN", "CAP_SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"]), Capability == Bad,
    line_of(Lines, Name, Capability1, Line),
    format(string(Title), "~w adds the ~w capability", [Name, Capability]).
issue(S, Name, Lines, issue(Line, Severity, Title, Detail)) :-
    items(S, ports, Port),
    published(Port, Host, ContainerPort, Needle),
    \+ loopback(Host),
    line_of(Lines, Name, Needle, Line),
    (   data_port(ContainerPort, Store)
    ->  Severity = critical,
        format(string(Title), "~w publishes ~w to every network", [Name, Store]),
        Detail = "Remove the ports entry; other services reach it by name. Docker rules also bypass ufw."
    ;   Severity = low,
        format(string(Title), "~w publishes port ~w on every interface", [Name, ContainerPort]),
        format(string(Detail), "Behind a reverse proxy, write 127.0.0.1:~w. Docker rules bypass ufw.", [Needle])
    ).
issue(S, Name, Lines, issue(Line, medium, Title, "Move it to an env_file outside Git, or to a Docker secret.")) :-
    environment(S, Key, Value),
    secret_name(Key),
    Value \== "",
    \+ sub_string(Value, _, _, _, "${"),
    \+ string_concat("/run/secrets/", _, Value),
    line_of(Lines, Name, Key, Line),
    format(string(Title), "~w has ~w written in the file", [Name, Key]).
issue(S, Name, Lines, issue(Line, low, Title, "Pin a version, so a restart never installs something new by surprise.")) :-
    lookup(S, image, Image0), text(Image0, Image),
    \+ sub_string(Image, _, _, _, "@sha256:"),
    \+ sub_string(Image, _, _, _, "$"),
    split_string(Image, "/", "", Parts), last(Parts, Last),
    once(( \+ sub_string(Last, _, _, _, ":") ; string_concat(_, ":latest", Last) )),
    line_of(Lines, Name, "image", Line),
    format(string(Title), "~w has no fixed image version", [Name]).
issue(S, Name, Lines, issue(Line, medium, Title, "Use an unprivileged numeric user, such as 1000:1000.")) :-
    lookup(S, user, User0), text(User0, User),
    split_string(User, ":", "", [Id|_]), memberchk(Id, ["0", "root"]),
    line_of(Lines, Name, "user", Line),
    format(string(Title), "~w runs as root on purpose", [Name]).

mount(S, Needle, Line, Lines, Name) :-
    items(S, volumes, Volume),
    volume_source(Volume, Source),
    sub_string(Source, _, _, _, Needle),
    !,
    line_of(Lines, Name, Needle, Line).

volume_source(Volume, Source) :-
    (   is_dict(Volume) -> lookup(Volume, source, V), text(V, Source)
    ;   text(Volume, Text), split_string(Text, ":", "", [Source|_])
    ).

%   Short syntax: [host:]published:container[/protocol]; long syntax: a dict.
published(Port, Host, ContainerPort, Needle) :-
    is_dict(Port), !,
    lookup(Port, published, P0), text(P0, Needle),
    lookup(Port, target, T0), text(T0, Target), number_string(ContainerPort, Target),
    ( lookup(Port, host_ip, H0) -> text(H0, Host) ; Host = "" ).
published(Port, Host, ContainerPort, Text) :-
    text(Port, Text),
    split_string(Text, "/", "", [Mapping|_]),
    split_string(Mapping, ":", "", Parts),
    last(Parts, Container0),
    split_string(Container0, "-", "", [Container|_]),
    catch(number_string(ContainerPort, Container), _, fail),
    (   Parts = [_] -> Host = ""
    ;   Parts = [_, _] -> Host = ""
    ;   append(HostParts, [_, _], Parts), atomic_list_concat(HostParts, ':', HostAtom), atom_string(HostAtom, Host)
    ).

loopback("127.0.0.1").
loopback("[::1]").
loopback("::1").
loopback("localhost").

data_port(5432, "PostgreSQL").
data_port(3306, "MySQL").
data_port(6379, "Redis").
data_port(27017, "MongoDB").
data_port(9200, "Elasticsearch").
data_port(11211, "Memcached").
data_port(1433, "SQL Server").

environment(S, Key, Value) :-
    lookup(S, environment, Environment),
    (   is_dict(Environment)
    ->  get_dict(Key0, Environment, Value0),
        text(Key0, Key), text(Value0, Value1), ( Value1 == "null" -> Value = "" ; Value = Value1 )
    ;   is_list(Environment),
        member(Item, Environment), text(Item, Text),
        once(sub_string(Text, B, 1, A, "=")),
        sub_string(Text, 0, B, _, Key), sub_string(Text, _, A, 0, Value)
    ).

secret_name(Key) :-
    string_upper(Key, Upper),
    \+ string_concat(_, "_FILE", Upper),
    member(Mark, ["PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY"]),
    sub_string(Upper, _, _, _, Mark),
    !.

fact(_, docker_in_use(true)).
fact(Pairs, containers_privileged(Value)) :-
    ( member(_-S, Pairs), lookup(S, privileged, true) -> Value = true ; Value = false ).
fact(Pairs, docker_socket_mounted(Value)) :-
    ( member(N-S, Pairs), mount(S, "docker.sock", _, [""], N) -> Value = true ; Value = false ).
fact(Pairs, database_in_use(true)) :-
    once(( member(_-S, Pairs), lookup(S, image, I), text(I, Image),
           member(Db, ["postgres", "mysql", "mariadb", "mongo"]), sub_string(Image, _, _, _, Db) )).
fact(Pairs, postgres_publicly_exposed(true)) :- exposes(Pairs, [5432]).
fact(Pairs, cache_publicly_exposed(true)) :- exposes(Pairs, [6379, 11211, 27017, 9200]).

exposes(Pairs, Ports) :-
    member(_-S, Pairs), items(S, ports, P), published(P, Host, Port, _), \+ loopback(Host), memberchk(Port, Ports), !.
