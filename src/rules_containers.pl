:- module(rules_containers, [rule/3]).

rule(docker_api_exposed, critical,
     [ docker_in_use(true), docker_api_exposed(true) ]).
rule(docker_socket_mounted, high,
     [ docker_in_use(true), docker_socket_mounted(true) ]).
rule(privileged_containers, high,
     [ docker_in_use(true), containers_privileged(true) ]).
