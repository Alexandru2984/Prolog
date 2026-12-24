:- module(error_pages, [error_page/3]).

:- use_module(library(http/html_write)).
:- use_module(html_layout).

%!  error_page(+Code, +Message, -HTML:string) is det.

error_page(Code, Message, HTML) :-
    title(Code, Title),
    page_html(_{title:Title, path:"/", index:false, description:Message},
              [ div(class('intro stack'), [
                    h1(Title), p(Message),
                    p([a(href('/'), 'Go to the start page'), ' or ', a(href('/rules'), 'browse the rules'), '.'])
                ]) ],
              HTML).

title(400, "The request was not understood") :- !.
title(403, "Not allowed") :- !.
title(404, "Page not found") :- !.
title(405, "Method not allowed") :- !.
title(411, "Length required") :- !.
title(413, "Request too large") :- !.
title(429, "Too many requests") :- !.
title(500, "Something failed") :- !.
title(_, "The request failed").
