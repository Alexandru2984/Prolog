:- module(ro_pages, [ro/2]).

/** <module> Romanian texts of the pages, the console and the API */

%!  ro(?English, ?Romanian)

% views.pl
ro('yes',
   'da').
ro('no',
   'nu').
ro('of 100',
   'din 100').
ro('Score ~w of 100, at worst ~w',
   'Scor ~w din 100, în cel mai rău caz ~w').
ro('You answered ~w of ~w. The rest could bring the score down to ~w.',
   'Ai răspuns la ~w din ~w. Restul ar putea coborî scorul la ~w.').
ro('Based on all ~w.',
   'Pe baza tuturor celor ~w.').
ro('Based on ~w of ~w. The rest cannot lower it.',
   'Pe baza a ~w din ~w. Restul nu îl pot coborî.').
ro('Read more about this rule',
   'Citește mai mult despre regulă').
ro('because',
   'pentru că').
ro('also covers',
   'acoperă și').
ro('Fix:',
   'Remediu:').
ro('A small change.',
   'O schimbare mică.').
ro('Plan some time for it.',
   'Rezervă-ți puțin timp.').
ro('A project of its own.',
   'Un proiect în sine.').
ro('Copy',
   'Copiază').

% target_probe.pl
ro('Target not reachable',
   'Ținta nu poate fi contactată').
ro('The name does not resolve to a public address.',
   'Numele nu duce la o adresă publică.').
ro('Invalid target',
   'Țintă nevalidă').
ro('Enter a public domain name or IPv4 address, such as example.com.',
   'Scrie un domeniu public sau o adresă IPv4, de exemplu example.com.').
ro('timed out',
   'timpul a expirat').
ro('TLS handshake failed',
   'negocierea TLS a eșuat').
ro('connection closed',
   'conexiunea s-a închis').
ro('invalid response',
   'răspuns nevalid').
ro('Detected',
   'Detectat').
ro('Not detected',
   'Nedetectat').
ro('Target',
   'Țintă').
ro('Certificate',
   'Certificat').
ro('Cloudflare proxy',
   'Proxy Cloudflare').
ro('Security headers',
   'Antete de securitate').
ro('~w, redirects to HTTPS',
   '~w, redirecționează spre HTTPS').
ro('No response: ~w',
   'Niciun răspuns: ~w').
ro('Not trusted: ~w',
   'Nu e de încredere: ~w').
ro('Valid for another ~w',
   'Valabil încă ~w').
ro('Valid',
   'Valabil').
ro('Not checked',
   'Neverificat').
ro('None found',
   'Niciunul găsit').

% request_guard.pl
ro('There is no page at this address.',
   'Nu există nicio pagină la această adresă.').
ro('This address does not support that method.',
   'Această adresă nu acceptă metoda folosită.').
ro('The request is larger than 256 KB.',
   'Cererea depășește 256 KB.').
ro('The request must declare its length.',
   'Cererea trebuie să își declare lungimea.').
ro('The form was submitted from another site.',
   'Formularul a fost trimis de pe alt site.').
ro('The request could not be read. Check its format and try again.',
   'Cererea nu a putut fi citită. Verifică formatul și încearcă din nou.').
ro('Something failed on the server. Reference: ~w.',
   'Ceva nu a mers pe server. Referință: ~w.').
ro('You do not have access to this page.',
   'Nu ai acces la această pagină.').

% page_rules.pl
ro('~w for servers and web apps: SSH, HTTPS, headers, databases, Docker, and backups. Each with premises, reasons, and a fix.',
   '~w pentru servere și aplicații web: SSH, HTTPS, antete, baze de date, Docker și copii de rezervă. Fiecare cu premise, motive și remediu.').
ro('Security rules',
   'Reguli de securitate').
ro('Everything the audit can conclude. Open a rule to see its premises, why it matters, and how to fix it.',
   'Tot ce poate conchide auditul. Deschide o regulă ca să vezi premisele, de ce contează și cum repari.').
ro('Find a rule',
   'Caută o regulă').
ro('Topic',
   'Subiect').
ro('All topics',
   'Toate subiectele').
ro('Breadcrumb',
   'Ești aici').
ro('Rules',
   'Reguli').
ro('takes ~w off the score',
   'scade ~w din scor').
ro('How to fix it',
   'Cum repari').
ro('When it fires',
   'Când se aplică').
ro('The rule in Prolog',
   'Regula în Prolog').
ro('Catalogued as',
   'În catalog:').
ro('What it opens up',
   'Ce deschide').
ro('In the attack graph, the same facts allow these moves:',
   'În graful de atac, aceleași răspunsuri permit pașii:').
ro('Related rules',
   'Reguli înrudite').

% page_report.pl
ro('Report: ~w of 100',
   'Raport: ~w din 100').
ro('A shared security audit with findings, proof, and a fix order.',
   'Un audit de securitate partajat, cu probleme, dovezi și ordinea reparațiilor.').
ro('The address of this page holds the answers. Anyone you send it to sees the same report.',
   'Adresa paginii conține răspunsurile. Oricine o primește vede același raport.').
ro('Findings',
   'Probleme găsite').
ro('Nothing answered yet',
   'Încă niciun răspuns').
ro('No rule found a problem',
   'Nicio regulă nu a găsit probleme').
ro('No problem in what you answered',
   'Nicio problemă în ce ai răspuns').
ro('~w, and a way in is open',
   '~w, cu o cale de atac deschisă').
ro('~w to look at',
   '~w de verificat').
ro('Security self-check',
   'Autotest securitate').
ro('Copy link',
   'Copiază linkul').
ro('Change answers',
   'Schimbă răspunsurile').
ro('Compare',
   'Compară').
ro('Query in Prolog',
   'Întreabă în Prolog').
ro('Print',
   'Tipărește').
ro('Badge for a README',
   'Insignă pentru README').
ro('The badge shows a self-assessment. It proves nothing to others about your server.',
   'Insigna arată o autoevaluare. Nu dovedește altora nimic despre serverul tău.').
ro('Report name',
   'Numele raportului').
ro('Name, such as web-01 weekly',
   'Nume, de exemplu web-01 săptămânal').
ro('Save report',
   'Salvează raportul').
ro('There are no answers to judge.',
   'Nu există răspunsuri de evaluat.').
ro('Start the audit',
   'Începe auditul').
ro('Your answers do not trigger any rule.',
   'Răspunsurile tale nu declanșează nicio regulă.').
ro('Ways in',
   'Căi de atac').
ro('These are moves your answers allow, one after another. Breaking any link stops that route.',
   'Sunt pașii pe care îi permit răspunsurile tale, unul după altul. Dacă rupi orice verigă, calea se închide.').
ro('Fix in this order',
   'Repară în ordinea aceasta').
ro('The most serious risk goes first; between equals, the fix that wins back more. You start at ~w.',
   'Riscul cel mai grav e primul; la egalitate, câștigă reparația care aduce mai multe puncte. Pornești de la ~w.').
ro('Resolves:',
   'Rezolvă:').
ro('Still unanswered',
   'Fără răspuns').
ro('~w could still reveal more. These matter most:',
   '~w ar putea scoate la iveală ceva. Cele mai importante:').
ro('could reveal a ~w risk',
   'ar putea scoate la iveală un risc ~w').
ro('Compare two reports',
   'Compară două rapoarte').
ro('Put two security reports side by side: what was fixed, what is new, and what is still open.',
   'Pune două rapoarte de securitate alături: ce s-a reparat, ce e nou și ce a rămas deschis.').
ro('Paste the address or the code of an earlier report and of a newer one.',
   'Lipește adresa sau codul unui raport mai vechi și al unuia mai nou.').
ro('Earlier report',
   'Raportul mai vechi').
ro('Newer report',
   'Raportul mai nou').
ro('Reports you opened on this device',
   'Rapoarte deschise pe acest dispozitiv').
ro('This list is kept in your browser only.',
   'Lista se păstrează doar în browserul tău.').
ro('Clear the list',
   'Golește lista').
ro('Up ~w',
   'Cu ~w mai mult').
ro('Down ~w',
   'Cu ~w mai puțin').
ro('The score did not change',
   'Scorul nu s-a schimbat').
ro('Earlier',
   'Mai vechi').
ro('Newer',
   'Mai nou').
ro('Fixed',
   'Reparate').
ro('Nothing was fixed between these two.',
   'Nu s-a reparat nimic între cele două.').
ro('New',
   'Noi').
ro('No new findings.',
   'Nicio problemă nouă.').
ro('Still open',
   'Încă deschise').
ro('Nothing is left open.',
   'Nu a rămas nimic deschis.').
ro('The earlier report was not recognised. Its address looks like /r/1VqqpV.',
   'Raportul mai vechi nu a fost recunoscut. Adresa lui arată ca /r/1VqqpV.').
ro('Now add the newer report.',
   'Adaugă acum raportul mai nou.').
ro('The newer report was not recognised. Its address looks like /r/1VqqpV.',
   'Raportul mai nou nu a fost recunoscut. Adresa lui arată ca /r/1VqqpV.').
ro('not sure',
   'nu știu').
ro('Changed answers',
   'Răspunsuri schimbate').
ro('Question',
   'Întrebare').
ro('~w: ~w of 100',
   '~w: ~w din 100').

% page_info.pl
ro('How it works',
   'Cum funcționează').
ro('How the audit reasons: facts, rules, proofs, scoring, and what it does with answers you are not sure about.',
   'Cum gândește auditul: fapte, reguli, dovezi, scor și ce face cu răspunsurile de care nu ești sigur.').
ro('An expert system is an old idea: write down what an expert knows as rules, then let a machine apply them. This one is written in Prolog, a language made for that.',
   'Sistemul expert e o idee veche: scrii ca reguli ce știe un expert, apoi lași o mașină să le aplice. Acesta e scris în Prolog, un limbaj făcut pentru asta.').
ro('Points per finding',
   'Puncte pe problemă').
ro('Severity',
   'Gravitate').
ro('Points',
   'Puncte').
ro('From 90 up it is strong, 75 good, 50 needs attention, 25 weak, and anything lower is critical.',
   'De la 90 în sus scorul e solid, de la 75 bun, de la 50 cere atenție, de la 25 slab, iar sub 25 e critic.').
ro('How does it reach a conclusion?',
   'Cum ajunge la o concluzie?').
ro('Your answers become facts. Each rule lists the facts it needs, and it fires when all of them hold. The report shows those facts under every finding, so you can check the reasoning yourself.',
   'Răspunsurile tale devin fapte. Fiecare regulă spune de ce fapte are nevoie și se aplică atunci când toate sunt adevărate. Raportul arată faptele sub fiecare problemă, ca să poți verifica singur raționamentul.').
ro('What does Not sure do?',
   'Ce face „Nu știu”?').
ro('It leaves the fact unknown, which is different from no. Unknown facts never lower the score. The report shows the score you would get if every unknown turned out badly, and lists the questions that matter most.',
   'Lasă faptul necunoscut, ceea ce e altceva decât nu. Faptele necunoscute nu scad niciodată scorul. Raportul arată ce scor ai avea dacă toate s-ar dovedi rele și ce întrebări contează cel mai mult.').
ro('How is the score calculated?',
   'Cum se calculează scorul?').
ro('It starts at 100 and loses points for each finding. When a specific rule and a general one describe the same problem, only the specific one counts.',
   'Pornește de la 100 și pierde puncte pentru fiecare problemă. Când o regulă specifică și una generală descriu aceeași problemă, se numără doar cea specifică.').
ro('How is the fix order chosen?',
   'Cum se alege ordinea reparațiilor?').
ro('The planner removes the most severe risk first and prefers the fix that wins back more points. After each step it audits again, because a fix can raise a new question: once HTTPS is on, HSTS starts to matter.',
   'Planul elimină întâi riscul cel mai grav și preferă reparația care aduce mai multe puncte. După fiecare pas auditează din nou, fiindcă o reparație poate ridica o întrebare nouă: odată pornit HTTPS, începe să conteze HSTS.').
ro('Where do the ways in come from?',
   'De unde vin căile de atac?').
ro('From a small graph of what an intruder can hold: code running in the app, a password, a shell, root. Your answers decide which moves are possible, and Prolog searches for routes.',
   'Dintr-un graf mic cu ce poate obține un atacator: cod care rulează în aplicație, o parolă, un shell, root. Răspunsurile tale decid ce pași sunt posibili, iar Prolog caută traseele.').
ro('Are my answers stored?',
   'Se păstrează răspunsurile mele?').
ro('No. The answers are encoded in the address of the report, so the link itself is the report. Like any web address, it can appear in browser history and server logs. Pasted configuration is read once and not kept.',
   'Nu. Răspunsurile sunt codate în adresa raportului, deci linkul este chiar raportul. Ca orice adresă web, poate apărea în istoricul browserului și în logurile serverului. Configurația lipită e citită o dată și nu se păstrează.').
ro('Does it scan my server?',
   'Îmi scanează serverul?').
ro('No. It judges what you tell it, so it is only as right as your answers. It also knows a limited set of rules. Treat a high score as a good start, not as proof.',
   'Nu. Judecă ce îi spui, deci are dreptate doar cât au și răspunsurile tale. Știe și un număr limitat de reguli. Ia un scor mare ca pe un început bun, nu ca pe o dovadă.').
ro('A free JSON API for rule-based security audits: send facts, get findings with proof, a fix plan, and attack paths.',
   'Un API JSON gratuit pentru audituri de securitate bazate pe reguli: trimiți fapte și primești probleme cu dovezi, un plan de remediere și căi de atac.').
ro('Everything on this site is available as JSON, without a key. Each address may send 30 requests a minute. The full description is in',
   'Tot ce e pe site e disponibil ca JSON, fără cheie. Fiecare adresă poate trimite 30 de cereri pe minut. Descrierea completă e în').
ro('OpenAPI format',
   'format OpenAPI').
ro('Request',
   'Cerere').
ro('Result',
   'Rezultat').
ro('Findings with proof, score, fix plan, attack paths, and open questions.',
   'Probleme cu dovezi, scor, plan de remediere, căi de atac și întrebări deschise.').
ro('Problems in a configuration text, by line, and the facts it proves.',
   'Problemele dintr-un text de configurare, pe linii, și faptele pe care le dovedește.').
ro('Answers to a Prolog query over the rules and an audit.',
   'Răspunsuri la o interogare Prolog peste reguli și un audit.').
ro('The whole rule base: facts, rules, penalties, and attack steps.',
   'Toată baza de reguli: fapte, reguli, penalizări și pași de atac.').
ro('Audit a set of facts',
   'Auditează un set de fapte').
ro('Facts are true or false. Leave out, or send null for, anything you do not know.',
   'Faptele sunt true sau false. Omite sau trimite null pentru ce nu știi.').
ro('Check a file in a pipeline',
   'Verifică un fișier într-un pipeline').
ro('kind is headers, nginx, sshd, compose, or auto.',
   'kind poate fi headers, nginx, sshd, compose sau auto.').
ro('Fact names',
   'Numele faptelor').

% page_home.pl
ro('A rule-based security audit for servers and web applications that explains every conclusion.',
   'Un audit de securitate bazat pe reguli pentru servere și aplicații web, care explică fiecare concluzie.').
ro('Prolog Security: find what to fix first on your server',
   'Prolog Security: află ce să repari primul pe serverul tău').
ro('Answer questions about your server or paste a config file. A Prolog rule base finds the risks, proves each one, and puts the fixes in order. Free, no account, nothing stored.',
   'Răspunde la întrebări despre serverul tău sau lipește un fișier de configurare. Reguli scrise în Prolog găsesc riscurile, le dovedesc și ordonează reparațiile. Gratuit, fără cont.').
ro('What would an attacker try first on your server?',
   'Ce ar încerca primul un atacator pe serverul tău?').
ro('Describe your setup or paste a config file. A Prolog rule base works out the risks, shows the proof for each one, and puts the fixes in order.',
   'Descrie-ți serverul sau lipește un fișier de configurare. Reguli scrise în Prolog găsesc riscurile, arată dovada pentru fiecare și pun reparațiile în ordine.').
ro('Nothing is scanned, and your answers are not stored.',
   'Nu se scanează nimic, iar răspunsurile nu sunt stocate.').
ro('Start an audit',
   'Începe un audit').
ro('Check a config file',
   'Verifică un fișier').
ro('Try it on a small server',
   'Încearcă pe un server mic').
ro('Switch the facts below',
   'Schimbă răspunsurile de mai jos').
ro('2 moves to full control',
   '2 pași până la control total').
ro('What you can do here',
   'Ce poți face aici').
ro('Audit a server',
   'Auditează un server').
ro('Answer yes, no, or not sure. The report shows how low the score could go if the unknowns turn out badly.',
   'Răspunzi da, nu sau nu știu. Raportul arată cât de jos ar putea ajunge scorul dacă necunoscutele se dovedesc rele.').
ro('Paste sshd_config, an Nginx server block, response headers, or a Compose file. Problems are marked by line.',
   'Lipești sshd_config, un bloc server din Nginx, antetele unui răspuns sau un fișier Compose. Problemele sunt marcate pe linii.').
ro('Read the ~w',
   'Citește cele ~w').
ro('Each rule has its premises, the reason it matters, and a fix you can copy.',
   'Fiecare regulă are premisele ei, motivul pentru care contează și un remediu pe care îl poți copia.').
ro('Query the rule base',
   'Interoghează regulile').
ro('Ask in Prolog: which small jobs remove a critical risk, or how the internet connects to root.',
   'Întreabă în Prolog: ce reparații mici elimină un risc critic sau cum se ajunge de pe internet la root.').
ro('See what a week of fixing changed: solved, new, and still open.',
   'Vezi ce a schimbat o săptămână de reparații: rezolvate, noi și încă deschise.').
ro('Use the API',
   'Folosește API-ul').
ro('Send facts as JSON and get findings, a fix plan, and attack paths back.',
   'Trimiți fapte ca JSON și primești probleme, un plan de remediere și căi de atac.').
ro('Start from an example',
   'Pornește de la un exemplu').

% page_console.pl
ro('That is a lot of queries. Wait a minute and try again.',
   'Prea multe interogări. Așteaptă un minut și încearcă din nou.').
ro('Your report',
   'Raportul tău').
ro('Prolog console',
   'Consolă Prolog').
ro('Query a security rule base in Prolog from your browser. Ask which fixes are small, which rules depend on HTTPS, or how an attacker reaches root.',
   'Interoghează în Prolog, din browser, o bază de reguli de securitate. Află ce reparații sunt mici, ce reguli depind de HTTPS sau cum ajunge un atacator la root.').
ro('The rules and the loaded audit are plain Prolog facts. Ask anything about them; variables start with a capital letter.',
   'Regulile și auditul încărcat sunt fapte Prolog obișnuite. Întreabă orice despre ele; variabilele încep cu literă mare.').
ro('Prolog query',
   'Interogare Prolog').
ro('About',
   'Despre').
ro('Run the query',
   'Rulează interogarea').
ro('Try one of these',
   'Încearcă una dintre acestea').
ro('What you can ask',
   'Ce poți întreba').
ro('Also available:',
   'Mai poți folosi:').
ro('Nothing else runs.',
   'Nimic altceva nu rulează.').
ro('Nothing matches the query.',
   'Nimic nu se potrivește cu interogarea.').
ro('The first 50 answers',
   'Primele 50 de răspunsuri').
ro('One answer',
   'Un răspuns').

% page_audit.pl
ro('Audit your server',
   'Auditează-ți serverul').
ro('Answer yes, no, or not sure about SSH, HTTPS, headers, databases, containers, and backups. Get findings with proof, a fix order, and the ways in.',
   'Răspunde da, nu sau nu știu despre SSH, HTTPS, antete, baze de date, containere și copii de rezervă. Primești probleme cu dovezi, ordinea reparațiilor și căile de atac.').
ro('There are ~w. Skip what you do not know: unknown answers never count against you, but the report shows what they could hide.',
   'Sunt ~w. Sari peste ce nu știi: răspunsurile necunoscute nu te penalizează, dar raportul arată ce ar putea ascunde.').
ro('Short on time?',
   'Ai puțin timp?').
ro('Paste a config file',
   'Lipește un fișier de configurare').
ro('and its answers are filled in, or load an example:',
   'și răspunsurile lui se completează singure, sau încarcă un exemplu:').
ro('Score',
   'Scor').
ro('See the report',
   'Vezi raportul').
ro('Live result',
   'Rezultat pe loc').
ro('Yes',
   'Da').
ro('No',
   'Nu').
ro('Not sure',
   'Nu știu').

% page_analyze.pl
ro('That is a lot of checks. Wait a minute and try again.',
   'Prea multe verificări. Așteaptă un minut și încearcă din nou.').
ro('Paste sshd_config, an Nginx server block, HTTP response headers, or a Docker Compose file. See the security problems line by line, with fixes.',
   'Lipește sshd_config, un bloc server din Nginx, antetele unui răspuns HTTP sau un fișier Docker Compose. Vezi problemele de securitate linie cu linie, cu remedii.').
ro('Paste sshd_config, an Nginx configuration, response headers, or a Compose file. The text is read once and not kept. Remove passwords first anyway.',
   'Lipește sshd_config, o configurație Nginx, antetele unui răspuns sau un fișier Compose. Textul e citit o dată și nu se păstrează. Scoate totuși parolele înainte.').
ro('Configuration',
   'Configurație').
ro('Detect it',
   'Detectează-l').
ro('Check it',
   'Verifică').
ro('or open a file',
   'sau deschide un fișier').
ro('Where to find the text',
   'De unde iei textul').
ro('Response headers',
   'Antetele răspunsului').
ro('SSH server',
   'Server SSH').
ro('Your text',
   'Textul tău').
ro('Your text with line numbers',
   'Textul tău, cu linii numerotate').
ro('~w: nothing to report',
   '~w: nimic de semnalat').
ro('The checks for this format all passed. They cover common mistakes, not every possible one.',
   'Toate verificările pentru acest format au trecut. Acoperă greșelile obișnuite, nu pe toate.').
ro('Line ~w',
   'Linia ~w').
ro('The text answers ~w from the audit',
   'Textul răspunde la ~w din audit').
ro('Continue with the audit',
   'Continuă cu auditul').

% page_admin.pl
ro('Too many failed logins from your address. Try again in 15 minutes.',
   'Prea multe încercări eșuate de la adresa ta. Încearcă din nou peste 15 minute.').
ro('Admin login',
   'Login admin').
ro('Login for the site administrator.',
   'Login pentru administratorul site-ului.').
ro('Only the person who runs this site needs an account. Every tool works without one.',
   'Doar cine administrează site-ul are nevoie de cont. Toate uneltele merg fără.').
ro('Username',
   'Utilizator').
ro('Password',
   'Parolă').
ro('Log in',
   'Intră').
ro('That username and password do not match.',
   'Utilizatorul și parola nu se potrivesc.').
ro('Saved reports',
   'Rapoarte salvate').
ro('Reports saved by the administrator.',
   'Rapoarte salvate de administrator.').
ro('Run an audit, then use Save report on its page.',
   'Rulează un audit, apoi folosește „Salvează raportul” pe pagina lui.').
ro('There are no saved reports yet.',
   'Încă nu există rapoarte salvate.').
ro('Name',
   'Nume').
ro('Saved',
   'Salvat').
ro('Files',
   'Fișiere').
ro('Delete',
   'Șterge').
ro('Delete this report? This cannot be undone.',
   'Ștergi raportul? Nu se poate anula.').
ro('That report code is not valid.',
   'Codul de raport nu este valid.').
ro('That report no longer exists.',
   'Raportul nu mai există.').
ro('Too many site checks. Try again in ten minutes.',
   'Prea multe verificări de site-uri. Încearcă din nou peste zece minute.').
ro('Check a live site',
   'Verifică un site live').
ro('Reads the response headers and certificate of a public site.',
   'Citește antetele de răspuns și certificatul unui site public.').
ro('Requests the front page once over HTTP and once over HTTPS, then reads the headers and the certificate. Check only sites you are responsible for.',
   'Cere prima pagină o dată prin HTTP și o dată prin HTTPS, apoi citește antetele și certificatul. Verifică doar site-uri de care răspunzi.').
ro('Domain',
   'Domeniu').
ro('What the site answered',
   'Ce a răspuns site-ul').
ro('Facts this proves',
   'Ce dovedește').

% html_layout.pl
ro('Prolog Security: what would an attacker try first?',
   'Prolog Security: ce ar încerca primul un atacator?').
ro('Skip to the content',
   'Sari la conținut').
ro('Main',
   'Principal').
ro('Dark theme',
   'Mod întunecat').
ro('A rule-based check of what you tell it. It does not replace a professional audit.',
   'O verificare pe bază de reguli a ceea ce îi spui. Nu înlocuiește un audit profesionist.').
ro('Config check',
   'Verificare fișier').
ro('Console',
   'Consolă').
ro('Site check',
   'Verificare site').
ro('Log out',
   'Ieși din cont').
ro('Strong',
   'Solid').
ro('Good',
   'Bun').
ro('Needs attention',
   'Cere atenție').
ro('Weak',
   'Slab').
ro('Critical',
   'Critic').

% export.pl
ro('Security report',
   'Raport de securitate').
ro('Score: **~w of 100** (~w)',
   'Scor: **~w din 100** (~w)').
ro('Answered ~w of ~w. At worst, the unanswered ones bring the score down to ~w.',
   'Răspunsuri: ~w din ~w. În cel mai rău caz, cele lipsă coboară scorul la ~w.').
ro('No rule fired.',
   'Nicio regulă nu s-a aplicat.').
ro('Recommendations',
   'Recomandări').
ro('Because:',
   'Pentru că:').
ro('; then ',
   '; apoi').
ro('Score after: ~w.',
   'Scor după: ~w.').

% error_pages.pl
ro('Go to the start page',
   'Mergi la prima pagină').
ro('browse the rules',
   'răsfoiește regulile').
ro('The request was not understood',
   'Cererea nu a fost înțeleasă').
ro('Not allowed',
   'Nu e permis').
ro('Page not found',
   'Pagina nu există').
ro('Method not allowed',
   'Metodă nepermisă').
ro('Length required',
   'Lipsește lungimea').
ro('Request too large',
   'Cerere prea mare').
ro('Too many requests',
   'Prea multe cereri').
ro('Something failed',
   'Ceva nu a mers').
ro('The request failed',
   'Cererea a eșuat').

% console.pl
ro('An answer in the loaded audit.',
   'Un răspuns din auditul încărcat.').
ro('A finding in the loaded audit.',
   'O problemă din auditul încărcat.').
ro('A risk that depends on a question you have not answered.',
   'Un risc care depinde de o întrebare la care nu ai răspuns.').
ro('The score of the loaded audit.',
   'Scorul auditului încărcat.').
ro('Any rule in the knowledge base.',
   'Orice regulă din baza de cunoștințe.').
ro('One premise of a rule.',
   'O premisă a unei reguli.').
ro('The general rule stays silent when the specific one fires.',
   'Regula generală tace când se aplică cea specifică.').
ro('The action that removes a risk.',
   'Acțiunea care elimină un risc.').
ro('small, medium or large.',
   'small, medium sau large.').
ro('Points a severity takes off the score.',
   'Câte puncte scade din scor o gravitate.').
ro('The rule in plain words.',
   'Regula, în cuvinte simple.').
ro('The fact in plain words.',
   'Faptul, în cuvinte simple.').
ro('One move in the attack graph, possible or not.',
   'Un pas din graful de atac, posibil sau nu.').
ro('A move the loaded audit allows.',
   'Un pas pe care îl permite auditul încărcat.').
ro('Critical findings in this audit',
   'Problemele critice din audit').
ro('Small jobs that remove a risk',
   'Reparații mici care elimină un risc').
ro('Rules that depend on HTTPS',
   'Reguli care depind de HTTPS').
ro('Two moves from the internet to root',
   'Doi pași de pe internet la root').
ro('How many critical rules exist',
   'Câte reguli critice există').
ro('Rules this audit does not trigger',
   'Reguli pe care auditul nu le declanșează').
ro('Type a query first.',
   'Scrie întâi o interogare.').
ro('The query is longer than 500 characters.',
   'Interogarea depășește 500 de caractere.').
ro('Quasi quotations are not supported here.',
   'Aici nu se pot folosi quasi quotations.').
ro('Syntax error: ~w.',
   'Eroare de sintaxă: ~w.').
ro('The query could not be read.',
   'Interogarea nu a putut fi citită.').
ro('The query needs too many steps. Make it more specific.',
   'Interogarea cere prea mulți pași. Fă-o mai precisă.').
ro('The query took too long. Make it more specific.',
   'Interogarea a durat prea mult. Fă-o mai precisă.').
ro('The query needs too much memory.',
   'Interogarea cere prea multă memorie.').
ro('~w cannot be calculated here.',
   '~w nu se poate calcula aici.').
ro('Prolog reported: ~w.',
   'Prolog a raportat: ~w.').
ro('A variable cannot be used as a goal.',
   'O variabilă nu poate fi folosită ca scop.').
ro('~w/~w is not available here. The list of predicates is on this page.',
   '~w/~w nu e disponibil aici. Lista predicatelor e pe pagină.').
ro('A variable has no value yet.',
   'O variabilă nu are încă valoare.').
ro('The number is too large.',
   'Numărul e prea mare.').
ro('This predicate needs a complete list.',
   'Predicatul are nevoie de o listă completă.').
ro('The answer grew too large.',
   'Răspunsul a devenit prea mare.').

% api.pl
ro('The limit is 30 requests a minute.',
   'Limita e de 30 de cereri pe minut.').
ro('Send a POST request with a JSON body.',
   'Trimite o cerere POST cu un corp JSON.').
ro('Send Content-Type: application/json.',
   'Trimite Content-Type: application/json.').
ro('The body must be a JSON object.',
   'Corpul trebuie să fie un obiect JSON.').
ro('facts must be an object or a list of {name, value} items.',
   'facts trebuie să fie un obiect sau o listă de elemente {name, value}.').
ro('The body needs a facts field.',
   'Corpul are nevoie de câmpul facts.').
ro('The body needs a ~w field with text.',
   'Corpul are nevoie de câmpul ~w, cu text.').
ro('kind must be auto, headers, nginx, sshd, or compose.',
   'kind trebuie să fie auto, headers, nginx, sshd sau compose.').
