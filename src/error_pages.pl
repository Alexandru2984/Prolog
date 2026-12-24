:- module(error_pages, [error_page/3]).

:- use_module(library(http/html_write)).

%!  error_page(+Code, +Message, -HTML:string) is det.

error_page(Code, Message, HTML) :-
    title(Code, Title),
    phrase(page([title(Title)], [h1(Title), p(Message), p(a(href('/'), 'Go to the start page'))]), Tokens),
    with_output_to(string(HTML), print_html(Tokens)).

title(400, "Bad request").
title(403, "Not allowed").
title(404, "Page not found").
title(405, "Method not allowed").
title(411, "Length required").
title(413, "Request too large").
title(429, "Too many requests").
title(500, "Server error").
