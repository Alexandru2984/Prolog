:- module(ro_knowledge, [ro/2]).

/** <module> Romanian texts of the facts, rules, fixes, attack steps and analyzers */

%!  ro(?English, ?Romanian)

% scoring.pl
ro('critical',
   'critic').
ro('high',
   'ridicat').
ro('medium',
   'mediu').
ro('low',
   'scăzut').

% rules.pl
ro('Application',
   'Aplicație').
ro('Databases',
   'Baze de date').
ro('Uploads',
   'Încărcări').
ro('Containers',
   'Containere').
ro('Updates',
   'Actualizări').
ro('Backups',
   'Copii de rezervă').
ro('Monitoring',
   'Monitorizare').

% recommendations.pl
ro('Disable SSH password login and require key-based authentication.',
   'Dezactivează loginul SSH cu parolă și cere autentificare cu cheie.').
ro('Disable direct root SSH login and use a named sudo-capable user.',
   'Dezactivează loginul SSH direct ca root și folosește un utilizator cu nume propriu și drept de sudo.').
ro('Restrict SSH by firewall allowlist or VPN when practical.',
   'Limitează SSH la adrese permise în firewall sau la un VPN, unde se poate.').
ro('Install fail2ban or CrowdSec to block repeated failed logins.',
   'Instalează fail2ban sau CrowdSec ca să blochezi încercările eșuate repetate.').
ro('Bind the application to 127.0.0.1 and expose it only through Nginx.',
   'Leagă aplicația de 127.0.0.1 și expune-o doar prin Nginx.').
ro('Place the application behind Nginx with explicit proxy headers and timeouts.',
   'Pune aplicația în spatele Nginx, cu antete de proxy și timeout-uri explicite.').
ro('Add baseline security headers such as X-Content-Type-Options and Referrer-Policy.',
   'Adaugă antetele de securitate de bază, cum sunt X-Content-Type-Options și Referrer-Policy.').
ro('Define a Content Security Policy. Start in report-only mode, then enforce it.',
   'Definește o politică Content Security Policy. Începe în modul de raportare, apoi aplic-o.').
ro('Enable HTTPS with a free certificate and redirect HTTP to it.',
   'Activează HTTPS cu un certificat gratuit și redirecționează HTTP spre el.').
ro('Enable HSTS after confirming HTTPS works for all subpaths.',
   'Activează HSTS după ce verifici că HTTPS merge pe toate căile.').
ro('Redirect every HTTP request to HTTPS.',
   'Redirecționează toate cererile HTTP spre HTTPS.').
ro('Enable automatic certificate renewal and monitor renewal failures.',
   'Activează reînnoirea automată a certificatelor și urmărește eșecurile.').
ro('Accept only TLS 1.2 and 1.3.',
   'Acceptă doar TLS 1.2 și 1.3.').
ro('Enable Cloudflare proxying, then accept web traffic only from Cloudflare.',
   'Activează proxy-ul Cloudflare, apoi acceptă trafic web doar de la Cloudflare.').
ro('Restrict origin firewall rules to Cloudflare ranges, or use a tunnel.',
   'Limitează firewall-ul serverului la adresele Cloudflare sau folosește un tunel.').
ro('Disable debug mode before exposing the application publicly.',
   'Oprește modul de depanare înainte să expui aplicația public.').
ro('Restrict the admin path to a VPN or known addresses, or put a login proxy in front.',
   'Limitează calea de administrare la un VPN sau la adrese cunoscute, ori pune un login în fața ei.').
ro('Add rate limiting at Nginx, the application layer, or both.',
   'Adaugă limitarea cererilor în Nginx, în aplicație sau în ambele.').
ro('Block access to .env files and rotate every secret they contained.',
   'Blochează accesul la fișierele .env și schimbă toate secretele din ele.').
ro('Block access to .git and deploy without it. Rotate any secret in its history.',
   'Blochează accesul la .git și publică aplicația fără el. Schimbă orice secret din istoric.').
ro('Take phpMyAdmin off the internet and reach it through an SSH tunnel.',
   'Scoate phpMyAdmin de pe internet și folosește-l printr-un tunel SSH.').
ro('Run the application as its own unprivileged user.',
   'Rulează aplicația cu propriul utilizator, fără privilegii.').
ro('Require a second factor for every admin account.',
   'Cere un al doilea factor pentru fiecare cont de administrator.').
ro('Set Secure, HttpOnly, and SameSite on session cookies.',
   'Pune Secure, HttpOnly și SameSite pe cookie-urile de sesiune.').
ro('Rotate the exposed secrets first, then move them out of the repository.',
   'Schimbă întâi secretele expuse, apoi mută-le din repository.').
ro('Bind PostgreSQL to localhost or a private network and close port 5432.',
   'Leagă PostgreSQL de localhost sau de o rețea privată și închide portul 5432.').
ro('Require TLS for database connections that cross host or network boundaries.',
   'Cere TLS pentru conexiunile la baza de date care trec de pe o mașină sau rețea pe alta.').
ro('Bind the store to localhost, set a password, and close its port.',
   'Leagă serviciul de localhost, pune o parolă și închide-i portul.').
ro('Validate upload extensions and content type using an allowlist.',
   'Validează extensia și tipul fișierelor încărcate după o listă de valori permise.').
ro('Set strict upload size limits at Nginx and application layers.',
   'Pune limite stricte pentru mărimea fișierelor încărcate, în Nginx și în aplicație.').
ro('Stop dockerd from listening on TCP. Use SSH for remote access.',
   'Oprește dockerd să mai asculte pe TCP. Pentru acces de la distanță folosește SSH.').
ro('Remove the Docker socket mount, or put a filtering proxy in front of it.',
   'Scoate socketul Docker din container sau pune un proxy de filtrare în fața lui.').
ro('Remove privileged mode and add back only the capabilities you need.',
   'Renunță la modul privilegiat și adaugă înapoi doar drepturile necesare.').
ro('Turn on automatic security updates for the operating system.',
   'Activează actualizările automate de securitate ale sistemului.').
ro('Check dependencies for known vulnerabilities on every push.',
   'Verifică la fiecare push dacă dependențele au vulnerabilități cunoscute.').
ro('Configure automated backups and store them away from the host.',
   'Configurează copii de rezervă automate și ține-le pe altă mașină.').
ro('Run and document restore tests on a regular schedule.',
   'Testează restaurarea după un program regulat și notează pașii.').
ro('Send backups to another provider, with credentials that cannot delete old copies.',
   'Trimite copiile de rezervă la alt furnizor, cu un cont care nu le poate șterge pe cele vechi.').
ro('Add uptime, resource, certificate, and application health monitoring.',
   'Adaugă monitorizare pentru disponibilitate, resurse, certificate și starea aplicației.').
ro('Enable log rotation and retention limits.',
   'Activează rotația logurilor și limitează cât timp le păstrezi.').
ro('Publish SPF, DKIM, and a DMARC policy. Begin with p=none and tighten it.',
   'Publică SPF, DKIM și o politică DMARC. Începe cu p=none, apoi înăsprește-o.').
ro('Before you close this session: sudo sshd -t, reload ssh,',
   'Înainte să închizi sesiunea: sudo sshd -t, reîncarcă ssh,').
ro('then confirm a new key login works from a second terminal.',
   'apoi verifică dintr-un al doilea terminal că intri cu cheia.').
ro('Shell',
   'Terminal').
ro('Replace 203.0.113.7 with your own address.',
   'Înlocuiește 203.0.113.7 cu adresa ta.').
ro('Find what listens on every interface:',
   'Vezi ce ascultă pe toate interfețele:').
ro('Then change the bind address, for example:',
   'Apoi schimbă adresa de ascultare, de exemplu:').
ro('Nginx server block',
   'Blocul server din Nginx').
ro('Reports violations without blocking. Rename the header to',
   'Raportează încălcările fără să blocheze. Redenumește antetul în').
ro('Content-Security-Policy once the browser console stays quiet.',
   'Content-Security-Policy când consola browserului nu mai arată nimic.').
ro('Start with five minutes. Raise to 31536000 (a year) when all is well.',
   'Începe cu cinci minute. Urcă la 31536000 (un an) când totul e în regulă.').
ro('Nginx port 80 server block',
   'Blocul server din Nginx pentru portul 80').
ro('Allow HTTPS from Cloudflare only.',
   'Permite HTTPS doar de la Cloudflare.').
ro('Application environment',
   'Mediul aplicației').
ro('your address',
   'adresa ta').
ro('/etc/nginx/nginx.conf and the server block',
   '/etc/nginx/nginx.conf și blocul server').
ro('In the http block:',
   'În blocul http:').
ro('In the server block:',
   'În blocul server:').
ro('Hides every dotfile except the ACME challenge folder.',
   'Ascunde toate fișierele care încep cu punct, în afară de dosarul ACME.').
ro('Your own computer',
   'Calculatorul tău').
ro('With phpMyAdmin bound to 127.0.0.1:8081 on the server:',
   'Cu phpMyAdmin legat de 127.0.0.1:8081 pe server:').
ro('Then open http://localhost:8081',
   'Apoi deschide http://localhost:8081').
ro('Response header',
   'Antet de răspuns').
ro('Rotate the secret with its provider first. Then:',
   'Întâi schimbă secretul la furnizor. Apoi:').
ro('Look for others:',
   'Caută și altele:').
ro('postgresql.conf and pg_hba.conf',
   'postgresql.conf și pg_hba.conf').
ro('pg_hba.conf: hostssl refuses unencrypted clients',
   'pg_hba.conf: hostssl refuză clienții necriptați').
ro('Should print nothing:',
   'Nu ar trebui să afișeze nimic:').
ro('Remove tcp:// entries from /etc/docker/daemon.json or the unit file,',
   'Șterge intrările tcp:// din /etc/docker/daemon.json sau din unitatea systemd,').
ro('restart Docker, and manage it over SSH instead:',
   'repornește Docker și administrează-l prin SSH:').
ro('privileged: true   <- remove',
   'privileged: true   <- șterge').
ro('Debian and Ubuntu',
   'Debian și Ubuntu').
ro('or pip, gomod, composer, docker',
   'sau pip, gomod, composer, docker').
ro('restic encrypts, deduplicates, and works with most storage.',
   'restic criptează, elimină duplicatele și merge cu aproape orice spațiu de stocare.').
ro('Confirm only intended public ports are open.',
   'Verifică să fie deschise doar porturile publice de care ai nevoie.').
ro('Confirm app processes bind to 127.0.0.1 unless they must be public.',
   'Verifică să asculte aplicațiile pe 127.0.0.1, dacă nu trebuie să fie publice.').
ro('Rotate secrets after any suspected exposure.',
   'Schimbă secretele după orice bănuială de scurgere.').
ro('Monitor TLS certificate renewal.',
   'Urmărește reînnoirea certificatelor TLS.').
ro('Schedule recurring backup restore drills.',
   'Programează periodic exerciții de restaurare.').
ro('Verify logs rotate and do not expose secrets.',
   'Verifică dacă logurile se rotesc și nu conțin secrete.').

% facts.pl
ro('SSH password login enabled',
   'Login SSH cu parolă activat').
ro('PasswordAuthentication is yes, or missing, in sshd_config.',
   'PasswordAuthentication este yes sau lipsește din sshd_config.').
ro('SSH reachable from the public internet',
   'SSH accesibil de pe internet').
ro('Anyone can open a connection to your SSH port, without a VPN or an address allowlist.',
   'Oricine se poate conecta la portul SSH, fără VPN sau listă de adrese permise.').
ro('SSH root login enabled',
   'Login SSH ca root activat').
ro('PermitRootLogin is yes in sshd_config.',
   'PermitRootLogin este yes în sshd_config.').
ro('Nginx reverse proxy enabled',
   'Reverse proxy Nginx activat').
ro('Visitors reach the application through Nginx, or a similar proxy, and never directly.',
   'Vizitatorii ajung la aplicație doar prin Nginx sau un proxy asemănător, niciodată direct.').
ro('Nginx sends HSTS',
   'Nginx trimite HSTS').
ro('Responses carry a Strict-Transport-Security header.',
   'Răspunsurile au antetul Strict-Transport-Security.').
ro('Nginx or the app sends a CSP',
   'Nginx sau aplicația trimite un CSP').
ro('Responses carry a Content-Security-Policy header.',
   'Răspunsurile au antetul Content-Security-Policy.').
ro('Baseline security headers sent',
   'Antete de securitate de bază trimise').
ro('Responses carry X-Content-Type-Options and Referrer-Policy or X-Frame-Options.',
   'Răspunsurile au X-Content-Type-Options și Referrer-Policy sau X-Frame-Options.').
ro('HTTPS enabled',
   'HTTPS activat').
ro('The site loads over https:// with a certificate browsers accept.',
   'Site-ul se deschide prin https:// cu un certificat acceptat de browsere.').
ro('TLS certificates renew automatically',
   'Certificatele TLS se reînnoiesc automat').
ro('Certbot, Caddy, or your provider renews certificates without you.',
   'Certbot, Caddy sau furnizorul tău reînnoiește certificatele fără tine.').
ro('Only TLS 1.2 and 1.3 accepted',
   'Se acceptă doar TLS 1.2 și 1.3').
ro('ssl_protocols does not list TLSv1 or TLSv1.1.',
   'ssl_protocols nu conține TLSv1 sau TLSv1.1.').
ro('Cloudflare proxy enabled',
   'Proxy Cloudflare activat').
ro('The DNS record is proxied (orange cloud).',
   'Înregistrarea DNS trece prin proxy (norul portocaliu).').
ro('Origin IP exposed',
   'IP-ul serverului e expus').
ro('The server answers web requests that do not come through Cloudflare.',
   'Serverul răspunde la cereri web care nu vin prin Cloudflare.').
ro('App bound to a public interface',
   'Aplicația ascultă pe o interfață publică').
ro('The application listens on 0.0.0.0 or a public address instead of 127.0.0.1.',
   'Aplicația ascultă pe 0.0.0.0 sau pe o adresă publică, nu pe 127.0.0.1.').
ro('Application is publicly reachable',
   'Aplicația e accesibilă public').
ro('Anyone on the internet can open it.',
   'Oricine de pe internet o poate deschide.').
ro('Debug mode enabled',
   'Mod de depanare activat').
ro('Errors show stack traces or an interactive debugger.',
   'Erorile arată stack trace-uri sau un debugger interactiv.').
ro('Default admin path enabled',
   'Cale de administrare implicită activată').
ro('The admin area sits at a well-known address such as /admin or /wp-admin.',
   'Zona de administrare e la o adresă cunoscută, cum ar fi /admin sau /wp-admin.').
ro('Application has rate limiting',
   'Aplicația limitează cererile').
ro('Repeated requests from one client get slowed down or refused.',
   'Cererile repetate de la același client sunt încetinite sau refuzate.').
ro('Application uses a database',
   'Aplicația folosește o bază de date').
ro('PostgreSQL, MySQL, MongoDB, or similar.',
   'PostgreSQL, MySQL, MongoDB sau alta asemănătoare.').
ro('PostgreSQL publicly exposed',
   'PostgreSQL expus public').
ro('Port 5432 answers from the internet.',
   'Portul 5432 răspunde de pe internet.').
ro('Database requires TLS',
   'Baza de date cere TLS').
ro('The database refuses connections that are not encrypted.',
   'Baza de date refuză conexiunile necriptate.').
ro('Firewall allows more than it should',
   'Firewall-ul permite mai mult decât ar trebui').
ro('There is no firewall, or it leaves unneeded ports open.',
   'Nu există firewall sau lasă deschise porturi inutile.').
ro('phpMyAdmin exposed',
   'phpMyAdmin expus').
ro('phpMyAdmin, Adminer, or a similar tool opens from the internet.',
   'phpMyAdmin, Adminer sau o unealtă asemănătoare se deschide de pe internet.').
ro('.env file exposed',
   'Fișierul .env e expus').
ro('Opening /.env in a browser returns the file.',
   'Dacă deschizi /.env în browser, primești fișierul.').
ro('.git directory exposed',
   'Directorul .git e expus').
ro('Opening /.git/HEAD in a browser returns the file.',
   'Dacă deschizi /.git/HEAD în browser, primești fișierul.').
ro('File uploads enabled',
   'Încărcare de fișiere activată').
ro('Users can send files to the application.',
   'Utilizatorii pot trimite fișiere către aplicație.').
ro('Upload types validated',
   'Tipul fișierelor încărcate e verificat').
ro('The server accepts only an explicit list of file types.',
   'Serverul acceptă doar o listă explicită de tipuri de fișiere.').
ro('Upload size limited',
   'Mărimea fișierelor încărcate e limitată').
ro('Files over a fixed size are refused.',
   'Fișierele peste o anumită mărime sunt refuzate.').
ro('Backups configured',
   'Copii de rezervă configurate').
ro('Data is copied automatically on a schedule.',
   'Datele sunt copiate automat, după un program.').
ro('Backups tested',
   'Copii de rezervă testate').
ro('You have restored from a backup and it worked.',
   'Ai restaurat dintr-o copie și a mers.').
ro('Monitoring configured',
   'Monitorizare configurată').
ro('Something tells you when the service goes down.',
   'Ceva te anunță când serviciul cade.').
ro('Log rotation configured',
   'Rotația logurilor configurată').
ro('Old logs are compressed and deleted on their own.',
   'Logurile vechi sunt comprimate și șterse automat.').
ro('Production service',
   'Serviciu de producție').
ro('Real users or a business depend on it.',
   'Utilizatori reali sau o afacere depind de el.').
ro('HTTP redirects to HTTPS',
   'HTTP redirecționează spre HTTPS').
ro('Opening the http:// address lands on https://.',
   'Adresa cu http:// ajunge pe https://.').
ro('SSH login attempts limited',
   'Încercările de login SSH sunt limitate').
ro('fail2ban, CrowdSec, or a firewall rule blocks repeated failures.',
   'fail2ban, CrowdSec sau o regulă de firewall blochează eșecurile repetate.').
ro('App runs as root',
   'Aplicația rulează ca root').
ro('The process runs as root, on the host or inside its container.',
   'Procesul rulează ca root, pe server sau în containerul lui.').
ro('Admin accounts use two factors',
   'Conturile de administrator folosesc doi factori').
ro('Admins confirm a login with an app, a passkey, or a hardware key.',
   'Administratorii confirmă loginul cu o aplicație, un passkey sau o cheie hardware.').
ro('Session cookies are Secure and HttpOnly',
   'Cookie-urile de sesiune sunt Secure și HttpOnly').
ro('The login cookie carries both flags.',
   'Cookie-ul de login are ambele atribute.').
ro('Redis or similar publicly exposed',
   'Redis sau ceva asemănător expus public').
ro('Redis, Memcached, MongoDB, or Elasticsearch answers from the internet.',
   'Redis, Memcached, MongoDB sau Elasticsearch răspunde de pe internet.').
ro('Secrets committed to the repository',
   'Secrete puse în repository').
ro('Passwords or API keys are in Git, or were in an earlier commit.',
   'Parole sau chei API sunt în Git ori au fost într-un commit mai vechi.').
ro('Docker in use',
   'Se folosește Docker').
ro('Any part of the service runs in containers.',
   'Orice parte a serviciului rulează în containere.').
ro('Docker API reachable over the network',
   'API-ul Docker e accesibil prin rețea').
ro('dockerd listens on TCP port 2375 or 2376.',
   'dockerd ascultă pe portul TCP 2375 sau 2376.').
ro('Docker socket mounted in a container',
   'Socketul Docker e montat într-un container').
ro('A container has /var/run/docker.sock as a volume.',
   'Un container are /var/run/docker.sock ca volum.').
ro('Privileged containers running',
   'Rulează containere privilegiate').
ro('A container uses privileged: true or --privileged.',
   'Un container folosește privileged: true sau --privileged.').
ro('System security updates install automatically',
   'Actualizările de securitate ale sistemului se instalează automat').
ro('unattended-upgrades, dnf-automatic, or similar is on.',
   'unattended-upgrades, dnf-automatic sau ceva asemănător e pornit.').
ro('Dependencies checked for known flaws',
   'Dependențele sunt verificate pentru vulnerabilități cunoscute').
ro('Dependabot, npm audit, pip-audit, or similar runs regularly.',
   'Dependabot, npm audit, pip-audit sau ceva asemănător rulează regulat.').
ro('Backups stored on another machine',
   'Copiile de rezervă sunt pe altă mașină').
ro('A copy lives where an intruder on this server cannot delete it.',
   'O copie stă unde un intrus de pe server nu o poate șterge.').
ro('The domain sends email',
   'Domeniul trimite email').
ro('Mail leaves with your domain in the From address.',
   'Mesajele pleacă cu domeniul tău în adresa From.').
ro('DMARC policy published',
   'Politică DMARC publicată').
ro('A TXT record exists at _dmarc.yourdomain.',
   'Există o înregistrare TXT la _dmarc.domeniul-tau.').
ro('SSH access',
   'Acces SSH').
ro('Reverse proxy and headers',
   'Reverse proxy și antete').
ro('HTTPS and certificates',
   'HTTPS și certificate').
ro('Cloudflare and origin',
   'Cloudflare și serverul din spate').
ro('Data and secrets',
   'Date și secrete').
ro('File uploads',
   'Încărcare de fișiere').
ro('Generic hardened VPS',
   'VPS securizat, generic').
ro('Key-only SSH, headers in place, tested backups.',
   'SSH doar cu cheie, antete puse, copii de rezervă testate.').
ro('Weak VPS',
   'VPS vulnerabil').
ro('Everything left open. Useful for seeing how findings chain together.',
   'Totul lăsat deschis. Bun ca să vezi cum se leagă problemele între ele.').
ro('Django app behind Nginx',
   'Aplicație Django în spatele Nginx').
ro('A tidy setup with the usual gaps: /admin, no CSP, backups never restored.',
   'Un server îngrijit, cu lipsurile obișnuite: /admin, fără CSP, copii de rezervă nerestaurate niciodată.').
ro('Shiny or R app behind Nginx',
   'Aplicație Shiny sau R în spatele Nginx').
ro('An internal dashboard that went public: no rate limits, no CSP.',
   'Un panou intern ajuns public: fără limitarea cererilor, fără CSP.').
ro('Static site behind Cloudflare',
   'Site static în spatele Cloudflare').
ro('Little to attack. SSH is the only door left.',
   'Puține de atacat. SSH e singura ușă rămasă.').
ro('API service with uploads',
   'Serviciu API cu încărcare de fișiere').
ro('Takes files from strangers without checking their type.',
   'Primește fișiere de la necunoscuți fără să le verifice tipul.').
ro('~w is given more than once.',
   '~w apare de mai multe ori.').
ro('~w must be true, false or null.',
   '~w trebuie să fie true, false sau null.').
ro('Unknown fact: ~w.',
   'Fapt necunoscut: ~w.').

% explanations.pl
ro('SSH accepts passwords from anywhere',
   'SSH acceptă parole de oriunde').
ro('SSH password login is enabled and SSH is reachable publicly.',
   'Loginul SSH cu parolă e activat, iar SSH e accesibil public.').
ro('Bots try common and leaked passwords against every public SSH port all day. One weak or reused password on any account is enough to get a shell.',
   'Boții încearcă toată ziua parole comune și scurse pe fiecare port SSH public. O singură parolă slabă sau refolosită, pe orice cont, ajunge pentru un shell.').
ro('Root can log in over public SSH',
   'Root poate intra prin SSH-ul public').
ro('Root SSH login is enabled on a publicly reachable SSH service.',
   'Loginul SSH ca root e activat pe un serviciu SSH accesibil public.').
ro('Attackers already know the username, and a successful login gives full control with no second step and no trace of who it was.',
   'Atacatorii știu deja numele de utilizator, iar un login reușit dă control total, fără un al doilea pas și fără urmă despre cine a fost.').
ro('SSH accepts passwords',
   'SSH acceptă parole').
ro('SSH password login is enabled even though public reachability was not selected.',
   'Loginul SSH cu parolă e activat, chiar dacă nu ai spus că e accesibil public.').
ro('Anyone who reaches the network, through a VPN or a neighbouring machine, can guess passwords. Keys cannot be guessed.',
   'Oricine ajunge în rețea, printr-un VPN sau de pe o mașină vecină, poate ghici parole. Cheile nu se pot ghici.').
ro('SSH is open to the internet',
   'SSH e deschis spre internet').
ro('SSH is publicly reachable; key-only login lowers the risk but the service still needs monitoring.',
   'SSH e accesibil public; loginul doar cu cheie scade riscul, dar serviciul tot trebuie urmărit.').
ro('With keys only, guessing is hopeless. What remains is a future flaw in the SSH server itself, which would reach you before the patch does.',
   'Doar cu chei, ghicitul nu are șanse. Rămâne o vulnerabilitate viitoare chiar în serverul SSH, care ar ajunge la tine înaintea actualizării.').
ro('Failed SSH logins are never blocked',
   'Loginurile SSH eșuate nu sunt blocate niciodată').
ro('SSH is publicly reachable and nothing blocks repeated failed logins.',
   'SSH e accesibil public și nimic nu blochează încercările eșuate repetate.').
ro('Unlimited attempts help password guessing, fill the logs, and hide the one attempt that matters.',
   'Încercările nelimitate ajută la ghicirea parolelor, umplu logurile și ascund singura încercare care contează.').
ro('The app faces the internet directly',
   'Aplicația stă direct în internet').
ro('The application is bound to a public interface and no reverse proxy is enabled.',
   'Aplicația ascultă pe o interfață publică și nu e activat niciun reverse proxy.').
ro('Application servers are not built to face hostile traffic. Slow connections, malformed requests, and missing TLS all land on your code.',
   'Serverele de aplicații nu sunt făcute pentru trafic ostil. Conexiunile lente, cererile malformate și lipsa TLS cad toate pe codul tău.').
ro('No reverse proxy in front of the app',
   'Niciun reverse proxy în fața aplicației').
ro('A public application is not protected by the expected Nginx reverse proxy boundary.',
   'O aplicație publică nu e protejată de reverse proxy-ul Nginx așteptat.').
ro('There is no single place to terminate TLS, limit request sizes, or slow down abuse, so every app has to do all of it correctly.',
   'Nu există un singur loc în care să închei TLS, să limitezi mărimea cererilor sau să încetinești abuzul, așa că fiecare aplicație trebuie să le facă pe toate corect.').
ro('Baseline security headers are missing',
   'Lipsesc antetele de securitate de bază').
ro('The public service does not report baseline security headers.',
   'Serviciul public nu raportează antetele de securitate de bază.').
ro('Browsers fall back to permissive behaviour: guessing content types, leaking full addresses to other sites, and allowing your pages inside hidden frames.',
   'Browserele revin la un comportament permisiv: ghicesc tipul conținutului, trimit altor site-uri adresele complete și permit paginilor tale să apară în cadre ascunse.').
ro('No Content Security Policy',
   'Nicio politică Content Security Policy').
ro('The public web application does not report a Content Security Policy.',
   'Aplicația web publică nu raportează o politică Content Security Policy.').
ro('If someone manages to inject a script, nothing stops it from running and sending data elsewhere. A policy turns many such bugs into harmless ones.',
   'Dacă cineva reușește să injecteze un script, nimic nu îl oprește să ruleze și să trimită date în altă parte. O politică face inofensive multe astfel de greșeli.').
ro('The site works without HTTPS',
   'Site-ul merge fără HTTPS').
ro('A public application is reachable without HTTPS enabled.',
   'O aplicație publică e accesibilă fără HTTPS activat.').
ro('Everyone between the visitor and the server can read and change the traffic, including passwords and session cookies.',
   'Oricine se află între vizitator și server poate citi și modifica traficul, inclusiv parole și cookie-uri de sesiune.').
ro('Browsers may still try plain HTTP',
   'Browserele pot încerca în continuare HTTP simplu').
ro('HTTPS is enabled but HSTS is missing, allowing downgrade exposure.',
   'HTTPS e activat, dar lipsește HSTS, ceea ce permite coborârea la HTTP.').
ro('The first visit can still start over http://. An attacker on the same Wi-Fi can answer it before your redirect does.',
   'Prima vizită poate începe tot pe http://. Un atacator din aceeași rețea Wi-Fi poate răspunde înaintea redirecționării tale.').
ro('HTTP does not redirect to HTTPS',
   'HTTP nu redirecționează spre HTTPS').
ro('HTTPS is enabled but the plain HTTP address still serves the site.',
   'HTTPS e activat, dar adresa HTTP simplă încă servește site-ul.').
ro('Old links and typed addresses keep visitors on an unencrypted copy of the site, where logins travel in the clear.',
   'Linkurile vechi și adresele scrise de mână țin vizitatorii pe o copie necriptată a site-ului, unde loginurile circulă la vedere.').
ro('Certificates are renewed by hand',
   'Certificatele se reînnoiesc manual').
ro('HTTPS is enabled but automatic certificate renewal is not configured.',
   'HTTPS e activat, dar reînnoirea automată a certificatelor nu e configurată.').
ro('The certificate will expire at some point nobody remembers, and every visitor gets a full-page browser warning.',
   'Certificatul va expira într-o zi pe care nu o ține minte nimeni, iar fiecare vizitator va primi un avertisment pe toată pagina.').
ro('Old TLS versions are still accepted',
   'Încă se acceptă versiuni TLS vechi').
ro('TLS is enabled but legacy protocol versions are still allowed.',
   'TLS e activat, dar versiunile vechi ale protocolului sunt încă permise.').
ro('TLS 1.0 and 1.1 have known weaknesses and no current browser needs them. Leaving them on only helps someone forcing a downgrade.',
   'TLS 1.0 și 1.1 au slăbiciuni cunoscute și niciun browser actual nu are nevoie de ele. Dacă rămân active, ajută doar pe cineva care forțează o versiune mai slabă.').
ro('The origin server is directly exposed',
   'Serverul e expus direct').
ro('Cloudflare proxying is disabled and the origin IP is exposed.',
   'Proxy-ul Cloudflare e dezactivat, iar IP-ul serverului e expus.').
ro('Traffic floods and scans hit the server itself, with nothing in front to absorb or filter them.',
   'Valurile de trafic și scanările lovesc chiar serverul, fără nimic în față care să le absoarbă sau să le filtreze.').
ro('No proxy network in front of the site',
   'Nicio rețea proxy în fața site-ului').
ro('Cloudflare proxying is disabled for a public application.',
   'Proxy-ul Cloudflare e dezactivat pentru o aplicație publică.').
ro('The server handles every request on its own, including floods and scans. A proxy network filters most of them first.',
   'Serverul se ocupă singur de fiecare cerere, inclusiv de valuri de trafic și scanări. O rețea proxy le filtrează întâi pe cele mai multe.').
ro('Cloudflare can be bypassed',
   'Cloudflare poate fi ocolit').
ro('Cloudflare proxying is enabled but the origin IP is still exposed.',
   'Proxy-ul Cloudflare e activat, dar IP-ul serverului e încă expus.').
ro('Anyone who finds the origin address skips the firewall, the rate limits, and the caching you set up at Cloudflare.',
   'Cine găsește adresa serverului sare peste firewall-ul, limitele și cache-ul puse de tine în Cloudflare.').
ro('Debug mode is on in public',
   'Modul de depanare e pornit în public').
ro('Debug mode is enabled on a public application.',
   'Modul de depanare e activat pe o aplicație publică.').
ro('Error pages reveal code, settings, and secrets. Some debuggers let the visitor run code on the server.',
   'Paginile de eroare dezvăluie cod, setări și secrete. Unele debuggere lasă vizitatorul să ruleze cod pe server.').
ro('The app can be reached around Nginx',
   'Se poate ajunge la aplicație pe lângă Nginx').
ro('The app is bound to a public interface even though Nginx is present.',
   'Aplicația ascultă pe o interfață publică, deși există Nginx.').
ro('Connecting to the application port directly skips TLS, limits, and access rules set in Nginx.',
   'O conexiune directă la portul aplicației sare peste TLS, limitele și regulile de acces din Nginx.').
ro('The admin login is easy to find',
   'Loginul de administrator e ușor de găsit').
ro('A default admin path is enabled on a public application.',
   'O cale de administrare implicită e activată pe o aplicație publică.').
ro('Scanners request /admin and /wp-admin on every site they see, then start on passwords.',
   'Scanerele cer /admin și /wp-admin pe fiecare site întâlnit, apoi trec la parole.').
ro('No limit on repeated requests',
   'Nicio limită pentru cererile repetate').
ro('A public application lacks rate limiting.',
   'O aplicație publică nu limitează cererile.').
ro('One script can guess passwords, scrape everything, or keep an expensive page busy until the site stops responding.',
   'Un singur script poate ghici parole, copia tot conținutul sau ține ocupată o pagină costisitoare până când site-ul nu mai răspunde.').
ro('The .env file can be downloaded',
   'Fișierul .env poate fi descărcat').
ro('An environment file is exposed publicly, which can leak secrets.',
   'Un fișier de mediu e expus public, ceea ce poate scurge secrete.').
ro('It usually holds the database password, API keys, and the key that signs sessions. Bots request this file on every site they find.',
   'De obicei conține parola bazei de date, chei API și cheia care semnează sesiunile. Boții cer acest fișier pe fiecare site găsit.').
ro('The .git directory can be downloaded',
   'Directorul .git poate fi descărcat').
ro('A .git directory is exposed publicly, which can leak source and history.',
   'Un director .git e expus public, ceea ce poate scurge codul și istoricul.').
ro('Tools rebuild the whole repository from it, including secrets that were deleted in later commits.',
   'Există unelte care refac din el tot repository-ul, inclusiv secretele șterse în commituri ulterioare.').
ro('The database admin tool is public',
   'Unealta de administrare a bazei de date e publică').
ro('phpMyAdmin is exposed on a public application surface.',
   'phpMyAdmin e expus pe o aplicație publică.').
ro('It puts a login form for your database on the internet, and its own past flaws are well catalogued.',
   'Pune pe internet un formular de login pentru baza ta de date, iar vulnerabilitățile lui din trecut sunt bine catalogate.').
ro('The app runs as root',
   'Aplicația rulează ca root').
ro('The application process has root privileges.',
   'Procesul aplicației are privilegii de root.').
ro('Any flaw that lets someone run a command in the app hands over the whole machine instead of one limited account.',
   'Orice vulnerabilitate care permite o comandă în aplicație predă toată mașina, nu doar un cont limitat.').
ro('Admins log in with only a password',
   'Administratorii intră doar cu parolă').
ro('Admin accounts on a public application do not use a second factor.',
   'Conturile de administrator ale unei aplicații publice nu folosesc un al doilea factor.').
ro('A password reused on a site that was breached opens your admin area. A second factor stops that.',
   'O parolă refolosită pe un site spart îți deschide zona de administrare. Un al doilea factor oprește asta.').
ro('Session cookies lack protection',
   'Cookie-urile de sesiune nu sunt protejate').
ro('Session cookies on a public application are missing the Secure or HttpOnly flag.',
   'Cookie-urilor de sesiune ale unei aplicații publice le lipsește atributul Secure sau HttpOnly.').
ro('Without HttpOnly an injected script can read the login cookie. Without Secure it can travel over plain HTTP.',
   'Fără HttpOnly, un script injectat poate citi cookie-ul de login. Fără Secure, acesta poate circula prin HTTP simplu.').
ro('Secrets are stored in Git',
   'Secretele sunt ținute în Git').
ro('Credentials are committed to the repository.',
   'Datele de acces sunt puse în repository.').
ro('Everyone with a clone, a fork, or an old laptop has them, and deleting the file later does not remove them from history.',
   'Le are oricine are o clonă, un fork sau un laptop vechi, iar ștergerea ulterioară a fișierului nu le scoate din istoric.').
ro('PostgreSQL is open to the internet',
   'PostgreSQL e deschis spre internet').
ro('PostgreSQL is publicly exposed and firewall posture is weak.',
   'PostgreSQL e expus public, iar firewall-ul e slab.').
ro('Nothing stands between the internet and your data except database passwords, and attempts on them are not filtered.',
   'Între internet și datele tale nu stă nimic în afară de parolele bazei de date, iar încercările de a le ghici nu sunt filtrate.').
ro('PostgreSQL answers from the internet',
   'PostgreSQL răspunde de pe internet').
ro('PostgreSQL is reachable from the public internet.',
   'PostgreSQL e accesibil de pe internet.').
ro('Bots guess passwords on port 5432 constantly, and a new PostgreSQL flaw would be usable against you right away.',
   'Boții ghicesc parole pe portul 5432 fără oprire, iar o vulnerabilitate nouă în PostgreSQL ar putea fi folosită imediat împotriva ta.').
ro('Database traffic may be unencrypted',
   'Traficul cu baza de date poate fi necriptat').
ro('The database connection does not require TLS for a public production service.',
   'Conexiunea la baza de date nu cere TLS pentru un serviciu public de producție.').
ro('If the database is on another machine, queries and results cross the network readable. On the same machine this matters much less.',
   'Dacă baza de date e pe altă mașină, interogările și rezultatele trec prin rețea la vedere. Pe aceeași mașină contează mult mai puțin.').
ro('Redis or a similar store is public',
   'Redis sau un serviciu asemănător e public').
ro('An in-memory store or document database is reachable from the internet.',
   'Un serviciu de date în memorie sau o bază de documente e accesibilă de pe internet.').
ro('Many of these ship without a password. Attackers read sessions, wipe the data for ransom, or use the store to write files on the server.',
   'Multe dintre ele vin fără parolă. Atacatorii citesc sesiuni, șterg datele și cer răscumpărare sau le folosesc ca să scrie fișiere pe server.').
ro('Any file type can be uploaded',
   'Se poate încărca orice tip de fișier').
ro('Uploads are enabled without extension validation.',
   'Încărcarea de fișiere e activată fără verificarea extensiei.').
ro('A script uploaded as a profile picture may run when someone opens its address. That is a full takeover of the app.',
   'Un script încărcat ca poză de profil poate rula când cineva îi deschide adresa. Asta înseamnă preluarea completă a aplicației.').
ro('Uploads have no size limit',
   'Fișierele încărcate nu au limită de mărime').
ro('Uploads are enabled without a configured size limit.',
   'Încărcarea de fișiere e activată fără o limită de mărime.').
ro('A few very large files fill the disk or the memory, and the service goes down with them.',
   'Câteva fișiere foarte mari umplu discul sau memoria, iar serviciul cade odată cu ele.').
ro('The Docker API is open to the network',
   'API-ul Docker e deschis în rețea').
ro('The Docker daemon accepts connections over the network.',
   'Daemonul Docker acceptă conexiuni prin rețea.').
ro('Whoever reaches it can start a container that mounts the whole disk. It is root access without a password.',
   'Cine ajunge la el poate porni un container care montează tot discul. E acces de root fără parolă.').
ro('A container controls Docker',
   'Un container controlează Docker').
ro('The Docker socket is mounted inside a container.',
   'Socketul Docker e montat într-un container.').
ro('Code running in that container can start another one with full access to the host. The isolation is gone.',
   'Codul din acel container poate porni altul cu acces complet la server. Izolarea nu mai există.').
ro('Containers run in privileged mode',
   'Containerele rulează în mod privilegiat').
ro('At least one container runs with privileged mode enabled.',
   'Cel puțin un container rulează în mod privilegiat.').
ro('A privileged container can reach host devices and kernel settings, so breaking into it is close to breaking into the server.',
   'Un container privilegiat ajunge la dispozitivele și setările de kernel ale serverului, deci cine intră în el e foarte aproape să intre în server.').
ro('System updates wait for you',
   'Actualizările sistemului te așteaptă pe tine').
ro('Operating system security updates are not installed automatically.',
   'Actualizările de securitate ale sistemului de operare nu se instalează automat.').
ro('Working exploits often appear days after a fix is published. The gap lasts until someone remembers to log in.',
   'Metodele de atac apar des la câteva zile după publicarea unei reparații. Fereastra rămâne deschisă până când își amintește cineva să intre pe server.').
ro('Dependencies are not checked for flaws',
   'Dependențele nu sunt verificate').
ro('Application dependencies are not checked for known vulnerabilities.',
   'Dependențele aplicației nu sunt verificate pentru vulnerabilități cunoscute.').
ro('Most of your running code was written by others. Without a check, you learn about a flaw in it from the attacker.',
   'Cea mai mare parte din codul care rulează e scris de alții. Fără o verificare, afli de o vulnerabilitate din el de la atacator.').
ro('There are no backups',
   'Nu există copii de rezervă').
ro('The service is marked production but backups are not configured.',
   'Serviciul e marcat ca fiind de producție, dar copiile de rezervă nu sunt configurate.').
ro('A failed disk, a wrong command, or ransomware ends the service for good.',
   'Un disc defect, o comandă greșită sau un ransomware încheie serviciul definitiv.').
ro('Backups have never been restored',
   'Copiile de rezervă nu au fost restaurate niciodată').
ro('Backups exist but restore testing is not confirmed.',
   'Există copii de rezervă, dar restaurarea nu e confirmată printr-un test.').
ro('Backups fail silently: empty dumps, missing folders, lost keys. The first restore should not happen during an outage.',
   'Copiile de rezervă eșuează în tăcere: exporturi goale, dosare lipsă, chei pierdute. Prima restaurare nu ar trebui să aibă loc în timpul unei căderi.').
ro('Backups live on the same server',
   'Copiile de rezervă stau pe același server').
ro('Backups exist but are kept only on the server they protect.',
   'Există copii de rezervă, dar sunt ținute doar pe serverul pe care îl protejează.').
ro('Whatever destroys the server destroys them too, and ransomware looks for them first.',
   'Orice distruge serverul le distruge și pe ele, iar ransomware-ul le caută întâi pe ele.').
ro('Nobody is told when it breaks',
   'Nimeni nu e anunțat când se strică').
ro('The service is production but monitoring is not configured.',
   'Serviciul e de producție, dar monitorizarea nu e configurată.').
ro('You find out about outages, full disks, and break-ins from users, hours late.',
   'Afli de la utilizatori, cu ore întârziere, despre căderi, discuri pline și intruziuni.').
ro('Logs grow without limit',
   'Logurile cresc fără limită').
ro('Log rotation is not configured.',
   'Rotația logurilor nu e configurată.').
ro('Logs eventually fill the disk, and a full disk stops databases and logins.',
   'Logurile ajung să umple discul, iar un disc plin oprește bazele de date și loginurile.').
ro('Anyone can send mail as your domain',
   'Oricine poate trimite email în numele domeniului tău').
ro('The domain sends email but publishes no DMARC policy.',
   'Domeniul trimite email, dar nu publică o politică DMARC.').
ro('Receivers have no instruction to reject forged mail, so phishing in your name reaches your own customers.',
   'Destinatarii nu au nicio instrucțiune să respingă mesajele falsificate, așa că phishingul în numele tău ajunge la proprii tăi clienți.').

% attack_paths.pl
ro('The internet',
   'Internetul').
ro('Your source code',
   'Codul tău sursă').
ro('Your passwords and keys',
   'Parolele și cheile tale').
ro('The admin area',
   'Zona de administrare').
ro('Code running in the app',
   'Cod care rulează în aplicație').
ro('A user shell on the server',
   'Un shell de utilizator pe server').
ro('The database',
   'Baza de date').
ro('Full control of the server',
   'Control total asupra serverului').
ro('Your data is copied',
   'Datele tale sunt copiate').
ro('Your data is gone for good',
   'Datele tale sunt pierdute definitiv').
ro('Guess an SSH password',
   'Ghicește o parolă SSH').
ro('Guess the root password over SSH',
   'Ghicește parola de root prin SSH').
ro('Download the exposed .env file',
   'Descarcă fișierul .env expus').
ro('Rebuild the repository from the exposed .git directory',
   'Reface repository-ul din directorul .git expus').
ro('Read the credentials committed to it',
   'Citește datele de acces puse în el').
ro('Upload a script and open its address',
   'Încarcă un script și îi deschide adresa').
ro('Run code through the public debugger',
   'Rulează cod prin debuggerul public').
ro('Exploit a known flaw in an outdated dependency',
   'Folosește o vulnerabilitate cunoscută dintr-o dependență veche').
ro('Write files on the server through the open Redis',
   'Scrie fișiere pe server prin Redis-ul deschis').
ro('Start a container on the open Docker API with the disk mounted',
   'Pornește un container cu discul montat, prin API-ul Docker deschis').
ro('Guess the admin password with unlimited attempts',
   'Ghicește parola de administrator prin încercări nelimitate').
ro('Read an admin login sent over plain HTTP',
   'Citește un login de administrator trimis prin HTTP simplu').
ro('Guess the password on the public PostgreSQL port',
   'Ghicește parola pe portul PostgreSQL public').
ro('Log in to the public PostgreSQL port with the leaked password',
   'Intră pe portul PostgreSQL public cu parola scursă').
ro('Log in to phpMyAdmin with the leaked password',
   'Intră în phpMyAdmin cu parola scursă').
ro('Export records from the admin area',
   'Exportă înregistrări din zona de administrare').
ro('Use the database connection the app already has',
   'Folosește conexiunea la baza de date pe care o are deja aplicația').
ro('Nothing more to do: the app runs as root',
   'Nu mai e nimic de făcut: aplicația rulează ca root').
ro('Start a privileged container through the mounted Docker socket',
   'Pornește un container privilegiat prin socketul Docker montat').
ro('Break out of the privileged container',
   'Iese din containerul privilegiat').
ro('Use a known flaw the system was never patched for',
   'Folosește o vulnerabilitate cunoscută, nereparată pe sistem').
ro('Copy everything on the disk',
   'Copiază tot ce e pe disc').
ro('Dump the tables',
   'Exportă tabelele').
ro('Encrypt the disk; there is no backup to restore',
   'Criptează discul; nu există nicio copie de restaurat').
ro('Encrypt the disk and the backups stored on it',
   'Criptează discul și copiile de rezervă de pe el').

% analyzer.pl
ro('HTTP response headers',
   'Antete de răspuns HTTP').
ro('Nginx configuration',
   'Configurație Nginx').
ro('Docker Compose file',
   'Fișier Docker Compose').
ro('Paste a configuration first.',
   'Lipește întâi o configurație.').
ro('The text is longer than 64 KB. Paste the relevant part.',
   'Textul depășește 64 KB. Lipește doar partea relevantă.').
ro('The text took too long to read. Paste a smaller part.',
   'Citirea textului a durat prea mult. Lipește o parte mai mică.').
ro('This is not a format the analyzer knows.',
   'Analizorul nu cunoaște acest format.').

% analyze_sshd.pl
ro('No sshd_config settings were found in the text.',
   'Nu am găsit setări sshd_config în text.').
ro('Passwords are accepted',
   'Se acceptă parole').
ro('PasswordAuthentication is not set, and the default is yes. Add: PasswordAuthentication no',
   'PasswordAuthentication nu e setat, iar valoarea implicită e yes. Adaugă: PasswordAuthentication no').
ro('Set PasswordAuthentication no and log in with keys.',
   'Pune PasswordAuthentication no și intră cu chei.').
ro('Passwords may still work through PAM',
   'Parolele pot merge în continuare prin PAM').
ro('Set KbdInteractiveAuthentication no. It is a separate way to type a password, and its default is yes.',
   'Pune KbdInteractiveAuthentication no. E o altă cale de a introduce o parolă, iar valoarea implicită e yes.').
ro('Root can log in with a password',
   'Root poate intra cu parolă').
ro('Set PermitRootLogin no and use a named account with sudo.',
   'Pune PermitRootLogin no și folosește un cont cu nume propriu și sudo.').
ro('Root can still log in with a key',
   'Root încă poate intra cu o cheie').
ro('PermitRootLogin no is stricter, and leaves a record of which person logged in.',
   'PermitRootLogin no e mai strict și lasă o urmă despre persoana care a intrat.').
ro('Accounts without a password can log in',
   'Conturile fără parolă pot intra').
ro('Set PermitEmptyPasswords no.',
   'Pune PermitEmptyPasswords no.').
ro('SSH protocol 1 is allowed',
   'Protocolul SSH 1 e permis').
ro('Protocol 1 is broken. Remove the line; current servers support only version 2.',
   'Protocolul 1 e spart. Șterge linia; serverele actuale acceptă doar versiunea 2.').
ro('A Match block turns passwords back on',
   'Un bloc Match reactivează parolele').
ro('Connections that match this block can use a password again.',
   'Conexiunile care se potrivesc cu blocul pot folosi din nou o parolă.').
ro('Many password attempts per connection',
   'Multe încercări de parolă pe conexiune').
ro('MaxAuthTries 3 or 4 is enough for people.',
   'MaxAuthTries 3 sau 4 e destul pentru oameni.').
ro('X11 forwarding is on',
   'Redirecționarea X11 e pornită').
ro('Set X11Forwarding no unless you run graphical programs over SSH.',
   'Pune X11Forwarding no, dacă nu rulezi programe grafice prin SSH.').
ro('Weak algorithms are enabled',
   'Sunt activați algoritmi slabi').
ro('Remove ~w.',
   'Elimină ~w.').
ro('Included files are not checked',
   'Fișierele incluse nu sunt verificate').
ro('Settings from other files apply too. Run sudo sshd -T and paste its output to check the final result.',
   'Se aplică și setările din alte fișiere. Rulează sudo sshd -T și lipește rezultatul ca să verifici configurația finală.').

% analyze_nginx.pl
ro('Line ~w: ~w',
   'Linia ~w: ~w').
ro('No Nginx directives were found in the text.',
   'Nu am găsit directive Nginx în text.').
ro('a closing brace has no opening brace',
   'o acoladă de închidere nu are pereche').
ro('a block is never closed; a } is missing',
   'un bloc nu e închis niciodată; lipsește o acoladă }').
ro('a { has no directive before it',
   'o acoladă { nu are nicio directivă înainte').
ro('blocks are nested too deeply',
   'blocurile sunt imbricate prea adânc').
ro('the directive does not end with a semicolon',
   'directiva nu se termină cu punct și virgulă').
ro('Old TLS versions are accepted',
   'Se acceptă versiuni TLS vechi').
ro('Use: ssl_protocols TLSv1.2 TLSv1.3;',
   'Folosește: ssl_protocols TLSv1.2 TLSv1.3;').
ro('Files outside the folder can be read',
   'Se pot citi fișiere din afara dosarului').
ro('The location has no trailing slash but the alias does, so ~w../ climbs out of the folder. Write: location ~w/',
   'Locația nu are slash la final, dar alias are, așa că ~w../ iese din dosar. Scrie: location ~w/').
ro('Visitors choose where requests go',
   'Vizitatorii aleg unde ajung cererile').
ro('The proxy target contains a value taken from the request, so Nginx can be sent to internal services. Use a fixed upstream or a map of allowed names.',
   'Ținta proxy-ului conține o valoare luată din cerere, deci Nginx poate fi trimis la servicii interne. Folosește un upstream fix sau un map cu nume permise.').
ro('Line breaks can be injected into the redirect',
   'Se pot injecta linii noi în redirecționare').
ro('$uri is decoded, so %0d%0a in the address becomes a new header. Use $request_uri.',
   '$uri e decodat, așa că %0d%0a din adresă devine un antet nou. Folosește $request_uri.').
ro('Folder contents are listed',
   'Conținutul dosarelor e listat').
ro('Remove autoindex on, unless the listing is intentional.',
   'Șterge autoindex on, dacă listarea nu e intenționată.').
ro('Upload size is unlimited',
   'Mărimea încărcărilor e nelimitată').
ro('client_max_body_size 0 turns the limit off. Set the largest size you really need.',
   'client_max_body_size 0 oprește limita. Pune cea mai mare valoare de care ai cu adevărat nevoie.').
ro('Anyone can fake their address',
   'Oricine își poate falsifica adresa').
ro('set_real_ip_from trusts every client, so address rules and rate limits can be bypassed. List only your proxies.',
   'set_real_ip_from are încredere în orice client, deci regulile pe adrese și limitele de cereri pot fi ocolite. Trece doar proxy-urile tale.').
ro('Security headers disappear here',
   'Antetele de securitate dispar aici').
ro('location ~w has its own add_header, so it no longer inherits: ~w. Repeat them here.',
   'location ~w are propriul add_header, deci nu mai moștenește: ~w. Repetă-le aici.').
ro('Add: add_header ~w "~w" always;',
   'Adaugă: add_header ~w "~w" always;').
ro('Plain HTTP is served without a redirect',
   'HTTP simplu e servit fără redirecționare').
ro('Answer port 80 with: return 301 https://$host$request_uri;',
   'Răspunde pe portul 80 cu: return 301 https://$host$request_uri;').
ro('The Nginx version is shown',
   'Versiunea Nginx e vizibilă').
ro('Add: server_tokens off;',
   'Adaugă: server_tokens off;').
ro('The status page is open to everyone',
   'Pagina de status e deschisă tuturor').
ro('Limit it with allow 127.0.0.1; deny all;',
   'Limiteaz-o cu allow 127.0.0.1; deny all;').
ro('Browsers may guess content types',
   'Browserele pot ghici tipul conținutului').
ro('Full addresses leak to other sites',
   'Adresele complete ajung la alte site-uri').

% analyze_headers.pl
ro('No headers were found. Each line should look like: Name: value',
   'Nu am găsit antete. Fiecare linie ar trebui să arate așa: Nume: valoare').
ro('Strict-Transport-Security is missing',
   'Lipsește Strict-Transport-Security').
ro('Add: Strict-Transport-Security: max-age=31536000',
   'Adaugă: Strict-Transport-Security: max-age=31536000').
ro('HSTS lasts less than six months',
   'HSTS durează mai puțin de șase luni').
ro('Raise max-age to 31536000 once HTTPS works everywhere.',
   'Urcă max-age la 31536000 când HTTPS merge peste tot.').
ro('Content-Security-Policy is missing',
   'Lipsește Content-Security-Policy').
ro('Begin with Content-Security-Policy-Report-Only: default-src \'self\' and watch the browser console.',
   'Începe cu Content-Security-Policy-Report-Only: default-src \'self\' și urmărește consola browserului.').
ro('The policy is in report-only mode, which blocks nothing. Enforce it when the reports are clean.',
   'Politica e în modul de raportare, care nu blochează nimic. Aplic-o când rapoartele sunt curate.').
ro('X-Content-Type-Options is missing',
   'Lipsește X-Content-Type-Options').
ro('Add: X-Content-Type-Options: nosniff',
   'Adaugă: X-Content-Type-Options: nosniff').
ro('Referrer-Policy is missing',
   'Lipsește Referrer-Policy').
ro('Add: Referrer-Policy: strict-origin-when-cross-origin',
   'Adaugă: Referrer-Policy: strict-origin-when-cross-origin').
ro('Other sites can frame this page',
   'Alte site-uri pot încadra pagina').
ro('Add frame-ancestors \'none\' to the CSP, or X-Frame-Options: DENY.',
   'Adaugă frame-ancestors \'none\' în CSP sau X-Frame-Options: DENY.').
ro('Set Secure, HttpOnly, and SameSite, unless a script on the page must read this cookie.',
   'Pune Secure, HttpOnly și SameSite, dacă niciun script din pagină nu trebuie să citească acest cookie.').
ro('Cookie ~w lacks ~w',
   'Cookie-ului ~w îi lipsește ~w').
ro('Any site can read responses with the user\'s login',
   'Orice site poate citi răspunsuri cu loginul utilizatorului').
ro('Access-Control-Allow-Credentials needs an explicit list of trusted origins.',
   'Access-Control-Allow-Credentials are nevoie de o listă explicită de origini de încredere.').
ro('The software version is shown',
   'Versiunea programului e vizibilă').
ro('Hide it, so scanners cannot match it to known flaws.',
   'Ascunde-o, ca scanerele să nu o poată lega de vulnerabilități cunoscute.').
ro('X-XSS-Protection does nothing useful',
   'X-XSS-Protection nu ajută cu nimic').
ro('Browsers removed this filter. Delete the header and rely on a CSP.',
   'Browserele au scos filtrul. Șterge antetul și bazează-te pe un CSP.').
ro('The CSP does not restrict scripts',
   'CSP-ul nu limitează scripturile').
ro('Add default-src \'self\' or a script-src list.',
   'Adaugă default-src \'self\' sau o listă script-src.').
ro('The CSP allows inline scripts',
   'CSP-ul permite scripturi inline').
ro('Remove \'unsafe-inline\' and use nonces or hashes. Injected scripts are usually inline.',
   'Scoate \'unsafe-inline\' și folosește nonce-uri sau hash-uri. Scripturile injectate sunt de obicei inline.').
ro('The CSP allows eval',
   'CSP-ul permite eval').
ro('Remove \'unsafe-eval\' if no library needs it.',
   'Scoate \'unsafe-eval\' dacă nicio bibliotecă nu are nevoie de el.').
ro('The CSP allows scripts from anywhere',
   'CSP-ul permite scripturi de oriunde').
ro('Replace *, http:, and https: with the hosts you use.',
   'Înlocuiește *, http: și https: cu domeniile pe care le folosești.').

% analyze_compose.pl
ro('This is not valid YAML with a services section.',
   'Nu e YAML valid cu o secțiune services.').
ro('It can reach host devices and kernel settings. Remove privileged and add single capabilities if needed.',
   'Poate ajunge la dispozitivele și setările de kernel ale gazdei. Scoate privileged și adaugă doar drepturile necesare.').
ro('~w runs in privileged mode',
   '~w rulează în mod privilegiat').
ro('Whoever controls this container controls the server. Remove the mount or use a filtering socket proxy.',
   'Cine controlează containerul controlează serverul. Scoate volumul sau folosește un proxy de filtrare pentru socket.').
ro('~w can control Docker',
   '~w poate controla Docker').
ro('Mount only the folders it needs, read-only where possible.',
   'Montează doar dosarele necesare, doar pentru citire unde se poate.').
ro('~w mounts ~w from the host',
   '~w montează ~w de pe gazdă').
ro('Containers on the host network or process space lose that isolation.',
   'Containerele care folosesc rețeaua sau procesele gazdei pierd izolarea respectivă.').
ro('~w shares the host ~w',
   '~w folosește ~w de la gazdă').
ro('This capability is close to full root on the host. Drop it.',
   'Acest drept e aproape cât root pe gazdă. Renunță la el.').
ro('~w adds the ~w capability',
   '~w adaugă dreptul ~w').
ro('~w publishes ~w to every network',
   '~w publică ~w în toate rețelele').
ro('Remove the ports entry; other services reach it by name. Docker rules also bypass ufw.',
   'Șterge intrarea ports; celelalte servicii ajung la el după nume. În plus, regulile Docker ocolesc ufw.').
ro('~w publishes port ~w on every interface',
   '~w publică portul ~w pe toate interfețele').
ro('Behind a reverse proxy, write 127.0.0.1:~w. Docker rules bypass ufw.',
   'În spatele unui reverse proxy, scrie 127.0.0.1:~w. Regulile Docker ocolesc ufw.').
ro('Move it to an env_file outside Git, or to a Docker secret.',
   'Mută-l într-un env_file din afara Git sau într-un secret Docker.').
ro('~w has ~w written in the file',
   '~w are ~w scris în fișier').
ro('Pin a version, so a restart never installs something new by surprise.',
   'Fixează o versiune, ca o repornire să nu instaleze ceva nou pe neașteptate.').
ro('~w has no fixed image version',
   '~w nu are o versiune fixă a imaginii').
ro('Use an unprivileged numeric user, such as 1000:1000.',
   'Folosește un utilizator numeric fără privilegii, cum ar fi 1000:1000.').
ro('~w runs as root on purpose',
   '~w rulează intenționat ca root').
