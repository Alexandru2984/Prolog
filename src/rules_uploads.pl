:- module(rules_uploads, [rule/3]).

rule(unsafe_upload_extensions, high,
     [ uploads_enabled(true), upload_extension_validation(false) ]).
rule(missing_upload_size_limit, medium,
     [ uploads_enabled(true), upload_size_limit(false) ]).
