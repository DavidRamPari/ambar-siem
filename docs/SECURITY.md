# Security guide

How Centinela protects its dashboard and API, how to sign in locally, and how to configure a production instance. The threat analysis behind these choices is in [`THREAT_MODEL.md`](THREAT_MODEL.md); decisions are recorded in [`decisions/S6.md`](decisions/S6.md) and, for accounts and the second factor, [`decisions/S32.md`](decisions/S32.md).

## Signing in locally

Outside production, when `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` and `SESSION_SECRET` are empty or unset, the server uses the development sign-in:

| User name | Password |
| --- | --- |
| `admin` | `centinela-dev` |

The server logs a warning with these credentials when it starts with them, and `npm run demo` prints them at the end.

- `npm run dev`: open <http://localhost:5173>.
- `docker compose up -d --build --wait` (the stack runs with `NODE_ENV=development`): open <http://localhost:8080>.

Over plain HTTP on localhost the session and CSRF cookies are `centinela-local` and `centinela-local-csrf`, without `Secure` (see [Cookies](#cookies)), so every browser, Safari included, can sign in. Opening the dashboard over plain HTTP through another host name or a LAN address does not work: the server keeps the `__Host-` cookies with `Secure` there, the browser drops them, and every sign-in ends on the sign-in page again. Use `localhost`, or put TLS in front.

To use your own password locally, run `npm run hash-password --silent`, paste the printed `ADMIN_PASSWORD_HASH='…'` line into `.env` and restart the server.

## Production configuration

To put it in an organization, [`deploy/ambar`](INSTALL.md) does all of this: it makes the secrets, serves HTTPS and says whether something is missing. What follows is for whoever does it another way.

Production (`NODE_ENV=production`) refuses to start, naming the variable and never its value, when:

- `SESSION_SECRET` is missing, or there is no first administrator: neither `ADMIN_USERNAME` with `ADMIN_PASSWORD_HASH` nor a `SETUP_CODE` of 20 characters at least ([Accounts and roles](#accounts-and-roles));
- `ADMIN_PASSWORD_HASH` is not an argon2id hash, is weaker than argon2id with 19 MiB and 2 iterations (OWASP's minimum), is the development hash, or verifies the development password under another salt (checked at start-up);
- `SESSION_SECRET` is the development value or shorter than 32 characters;
- `INGEST_TOKEN` is the development value or shorter than 32 characters, or `DATABASE_URL` uses the development password (S0);
- `METRICS_TOKEN` is there and is shorter than 32 characters (S46).

It starts without `CONNECTOR_SECRET_KEY`: connectors then stay off, and when some exist the server logs an error that names the variable (S17, [Connectors](#connectors-microsoft-365)). A value that is not 32 bytes of standard base64, or that repeats one byte, stops the server in every environment, naming the variable. So does a provider to sign in with that is half written: `SIGN_IN_ISSUER` without its client, its secret or `DASHBOARD_URL` ([Signing in with Google or Microsoft](#signing-in-with-google-or-microsoft)).

Steps:

1. `npm run hash-password --silent` (type the password twice; or `printf '%s' "$PASSWORD" | npm run hash-password --silent`). The password is never taken from the command line. It needs at least 12 characters, and the development password is refused. Store the printed line in your secret store; keep the single quotes in `.env` files because the hash contains `$`.
2. `openssl rand -hex 32` for `SESSION_SECRET` and again for `INGEST_TOKEN`.
3. Serve the dashboard and the API over HTTPS from one origin (the bundled nginx proxies `/api`). Set HSTS on the TLS terminator. Production always uses the `__Host-` cookies with `Secure`, so plain HTTP cannot work there.
4. Set `TRUST_PROXY` when a reverse proxy you control sits in front of the API: the number of proxy hops (`1` for the bundled nginx alone) or a comma-separated list of the proxies' addresses or subnets (`10.0.0.5`, `172.16.0.0/12`, `loopback`). Rate limits, the sign-in lockout and the audit log use the client IP Express derives from it. Without it every request seems to come from the proxy, so one lockout locks everyone out. `true` is refused: trusting every hop would let any client set its own IP with `X-Forwarded-For` and walk around the rate limits and the lockout. That proxy has to let bodies of 256 MB through to `/api/ingest`, as the bundled nginx does: a shipper does not send again what a proxy finds too long, and any user of a watched machine can make one so.

Every variable is documented in [`.env.example`](../.env.example) and ARCHITECTURE §15.

## Accounts and roles

The first administrator is one of these two:

- **Created in the dashboard, with `SETUP_CODE`** (S43). It is what the installer does: whoever installs Ámbar gets a link with a code, and chooses there a user name and a password. The code works until there is an administrator and then never again. Until it is used, whoever has it can own the installation, so use it at once and send it to nobody.
- **Written in the configuration, with `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH`.** That account is always there and is always an administrator. When you no longer want it, remove both variables and leave `SETUP_CODE`: the account is disabled, and what the audit log says of it stays. Give somebody else the role of administrator first, or the page of the first account asks for the code again.

In **Accounts**, an administrator adds one for each person:

| Role | What it can do |
| --- | --- |
| Read only | sees alerts, cases, reports, events, rules, risk, hosts, connectors and how Ámbar is, and changes nothing |
| Analyst | also works with alerts, cases, rules, exceptions, threat lists, the inventory and searches, asks for actions and approves them, looks for a rule in what is stored, brings days back from the archive, and takes events in and out |
| Administrator | also adds accounts, tokens, hosts, connectors, destinations of the notifications and actions, ends the keys of others, and reads the audit log |

- **Give each person their own.** The audit log says who did each thing, and closing one account does not take the password away from the others.
- **The first password** is made by the server and shown once. Say it in person or by phone. It lasts a week, and whoever gets it has to choose another one to go in.
- **Somebody leaves:** disable the account. Its sessions end at that moment. It is not deleted, because the audit log names it.
- **Another role takes effect at once,** also for whoever has the dashboard open.
- **Two administrators are better than one,** for the day that one of them lost the password. The last one who can enter cannot be disabled nor given another role.
- Use the account of the configuration, if there is one, to begin and for emergencies, and your own for each day.

## Second factor

Each person turns it on in their own account, with any app of codes (Google Authenticator, Microsoft Authenticator, Aegis, 1Password and so on). From then on the password is not enough. It gives ten recovery codes for the day that the phone is not there, and each one works once. Moving it to another phone, and asking for other recovery codes, take the password and a code: of the app, or one of recovery.

`REQUIRE_SECOND_FACTOR=administrators` asks it of whoever has that role, and `everybody` of all. Whoever does not have it turns it on after the password, before seeing anything.

**Somebody lost the phone and the codes.** An administrator turns off their second factor in **Accounts**. If their passkeys were in that phone too, a new temporary password removes them. Speak with that person first, and not in answer to a message: asking for this is a common way of getting into the account of somebody else.

**Nobody can enter.** In the server:

```bash
npm run accounts -- list
npm run accounts -- second-factor-off ana.torres
npm run accounts -- temporary-password ana.torres
```

Where the installer put it, `./deploy/ambar accounts list`. With another Docker Compose file, `docker compose exec server node packages/server/dist/auth/cli/accounts.js list`. The password of the account of the configuration is changed in `ADMIN_PASSWORD_HASH`.

## Passkeys

Each person can add passkeys in **Your account**, and sign in with a finger, a face or the PIN of the device in place of the password and the code (S40). It is the best way to sign in: there is nothing to write, so nobody can ask for it with a page that looks like this one.

- They need a name, HTTPS and a certificate that the browser trusts. An installation that is opened with an address of numbers has none. [INSTALL.md](INSTALL.md#its-certificate) says how the computers know the certificate.
- A passkey works only in the address where it was made, port included. With another name of the server everybody adds theirs again, so choose the name before.
- It ends with another password of the account, when the account is disabled, and when the second factor is turned on for the first time. So turn on the second factor first, and add the passkeys after it.
- They do not take the place of the second factor, because the password is still another way in. `REQUIRE_SECOND_FACTOR` asks for it also to whoever signs in with a passkey.
- Many are kept by Apple, Google, Microsoft or a password manager, and are in all the devices of that person. The page says which ones are only in one device: whoever has one of those adds another, or keeps the password at hand.

**Where your account is open.** The same page has each browser where you signed in, with its address and when it was used. Close what you do not know, and then change the password, which closes all the rest.

## Signing in with Google or Microsoft

People can sign in with the account that they have in Google Workspace, in Microsoft 365 or in another provider of OpenID Connect, such as Keycloak or Authentik (S40). It is one provider for all the installation, and is in its configuration:

1. **In the provider**, register an application for a web server, with this address to come back to, letter by letter: `https://<how Ámbar is opened>/api/auth/login/provider/return`.
   - Microsoft: in Entra ID, **App registrations**, for the accounts of your directory only. The issuer is `https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0`.
   - Google: in Google Cloud, a client of the type **Web application**, with **Internal** as the audience. The issuer is `https://accounts.google.com`. Google takes [neither addresses of numbers nor names that are not of a public domain](https://support.google.com/cloud/answer/15549257), such as `siem.company.lan`. A name such as `siem.company.com` can lead to a machine of your network all the same.
2. **In Ámbar**, write `SIGN_IN_ISSUER`, `SIGN_IN_CLIENT_ID` and `SIGN_IN_CLIENT_SECRET`, and with Google `SIGN_IN_DOMAIN` too. Where the installer put it, in `deploy/.env`, and then `./deploy/ambar apply`. In another installation also `DASHBOARD_URL`.
3. **Each person** signs in once with their password and connects their account in **Your account**.

Nobody gets an account by having an address of the organization: an administrator makes it first, as always. An account is connected with a person of the provider and not with their address, so whoever gets an address that was of somebody else opens nothing. Microsoft calls each person in another way in each application, so with another application everybody connects their account again.

- Ámbar asks for the code of its own second factor after the provider. When the provider asks everybody for one, `SIGN_IN_SECOND_FACTOR=provider` saves writing two.
- The password goes on working, also when the provider does not.
- When somebody leaves, disable their account here too. Closing the one of the provider does not end a session that is open.
- It ends with another password of the account, and when the second factor is turned on for the first time, as the passkeys do.
- When it does not work, the log of the server says why, as `the provider did not help`.

## Changing a secret

Change `SESSION_SECRET` when somebody who should not have it may have seen it, or when whoever could read it leaves. It seals the second factors, what the notifications and the actions send with, and the audit log, so the server needs the one before once, to seal all of that again (S41):

1. Take a copy of the database.
2. In `.env`, put the one that there is in `SESSION_SECRET_PREVIOUS` and a new one in `SESSION_SECRET` (`openssl rand -hex 32`).
3. Start the server again (`./deploy/ambar apply` where the installer put it). Its log says that everything is sealed with the new one, and the audit log says it too.
4. Take `SESSION_SECRET_PREVIOUS` out of `.env`. The next start does not need it.

Everybody signs in again. The codes of their apps go on working, and so do the passkeys, the keys of programs and the accounts connected with the provider. `CONNECTOR_SECRET_KEY` changes in the same way, with `CONNECTOR_SECRET_KEY_PREVIOUS` and `openssl rand -base64 32`, and both can change at once.

Without the one before, what it sealed cannot be opened: each person goes in with a recovery code and scans a new picture, the destinations, the actions and the connectors ask for what they send with, and the audit log says that its first entries do not fit. If the old one appears later, the same steps repair it, also after a while. The account of the configuration is the exception: without the one before, its passkeys and its keys end as with another password, and are made again.

## Authentication and sessions

- Passwords are checked with argon2id. They need at least 12 characters, cannot have the user name in them nor repeat the same few, and do not expire. A password is always checked, so a user name that nobody has takes as long as a wrong password, and both get the same answer.
- Signing in creates a server-side session in PostgreSQL (`sessions`). The cookie carries a random 256-bit token; the table stores only an HMAC-SHA256 of the token, keyed with `SESSION_SECRET`, so a database dump yields no usable cookies.
- Another password ends every session and every passkey of the account, and turning on the second factor ends the other sessions. Changing `ADMIN_PASSWORD_HASH` ends those of that account, and changing `SESSION_SECRET` those of everybody ([Changing a secret](#changing-a-secret)). A session stolen before stops working at once.
- A session ends after `SESSION_IDLE_MINUTES` (120) without requests or after `SESSION_MAX_HOURS` (12), whichever comes first. The dashboard checks its session every minute without extending it, and goes to the sign-in page when it has ended.
- Signing in issues a new token and deletes the session the browser held before. Signing out deletes the session, clears both cookies and closes the session's live alert streams; a stream also ends when its session reaches its absolute expiry.
- Whoever fails five times as one account waits 15 minutes, and whoever fails twenty times as any (`LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES`). Wrong codes of the second factor make the account wait, up to a day, and its recovery codes still work.
- Cookies: see below.

## Cookies

| Request | Session cookie | CSRF cookie |
| --- | --- | --- |
| Over HTTPS (TLS at the server, or any `X-Forwarded-Proto: https`), and every request with `NODE_ENV=production` | `__Host-centinela`: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | `__Host-centinela-csrf`: readable by the dashboard, otherwise the same attributes |
| Plain HTTP to `localhost`, `127.0.0.0/8` or `::1`, outside production | `centinela-local`: `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Secure` | `centinela-local-csrf`: readable, `SameSite=Strict`, `Path=/`, no `Secure` |
| Plain HTTP to any other host, outside production | the `__Host-` cookies, which browsers drop over plain HTTP | |

The `__Host-` prefix makes browsers require `Secure`, `Path=/` and no `Domain`, so a sibling subdomain cannot set or overwrite the cookies. Chromium and Firefox accept `Secure` cookies from `http://localhost`, but WebKit (Safari) does not, so a development server reached over plain HTTP on localhost uses unprefixed names without `Secure` instead (S8-02 in [decisions/S8.md](decisions/S8.md)). `X-Forwarded-Proto` is believed even without `TRUST_PROXY` for this decision: it can only make the cookies stricter. Each mode reads only its own cookie names, so an unprefixed cookie never authenticates a production or HTTPS request. Signing in clears the other mode's cookies, so the dashboard, which reads whichever CSRF cookie exists, always repeats the current one.

## CSRF protection

Every state-changing request (any method except `GET`, `HEAD` and `OPTIONS`) behind the session must carry the `X-CSRF-Token` header with the value of the CSRF cookie (`__Host-centinela-csrf`, or `centinela-local-csrf` over plain HTTP on localhost). The server accepts it only when header, cookie and HMAC-SHA256(`SESSION_SECRET`, session token) all match, so a token from another session is refused. `SameSite=Strict` already keeps current browsers from sending the cookies on cross-site requests; the token covers older browsers and same-site attackers. The sign-in endpoint only reads JSON bodies, which an HTML form on another site cannot send.

## Which endpoints need what

| Endpoint | Credential |
| --- | --- |
| `GET /api/health` | none |
| `GET /api/metrics` | `Authorization: Bearer <token>`: `METRICS_TOKEN`; `404` while the server has none |
| `POST /api/auth/login` and what is under `/api/auth/login/`: passkeys and the provider (S40) | none (rate limited, lockout) |
| `GET /api/auth/setup`, `POST /api/auth/setup` | none to ask whether there is an administrator; the code of `SETUP_CODE` to create the first one (rate limited, lockout), and nothing afterwards |
| `POST /api/ingest` | `Authorization: Bearer <token>`: `INGEST_TOKEN` or an active ingest token |
| the rest of `/api/auth/*`, `POST /api/ingest/upload` and `POST /api/ingest/recognize` | dashboard session; plus `X-CSRF-Token` for state-changing requests |
| what an administrator does | the same, of an administrator |
| everything else, including `GET /api/stream` and routes added later | the same, or `Authorization: Bearer <key>`: a key for programs, and no CSRF token |

Without a session the API answers `401` (also for unknown paths, so it does not reveal which routes exist); without a valid CSRF token, `403`.

## Brute-force and abuse protection

- `RATE_LIMIT_AUTH_PER_MINUTE` (30) sign-ins per minute per client IP, ten times as many requests on `/api/auth/*` in all (the dashboard asks for its session on every page load, so a guesser at the same address cannot shut out the analysts who are signed in), and `RATE_LIMIT_UPLOAD_PER_MINUTE` (120) on `/api/ingest/upload`, and five times as many on `/api/ingest/recognize`. The dashboard waits when it uploads a file that needs more (S72). Answers past the limit are `429` problem+json with `RateLimit` headers.
- `/api/ingest` (since S11): `RATE_LIMIT_INGEST_PER_MINUTE` (120) requests per minute per token, so many hosts behind one address do not share a budget, and `INGEST_TOKEN` has its own. Requests without a valid token are counted per client IP: after `RATE_LIMIT_AUTH_PER_MINUTE` of them in a minute, that IP is refused until the minute ends, whatever token it sends, so a guesser cannot go on. Both answer `429` with `Retry-After`.
- At most `INGEST_MAX_PENDING` (16) `/api/ingest` requests are in progress at once; the next is answered `503` with `Retry-After: 5` before its body is read. One token holds at most `INGEST_MAX_PENDING_PER_TOKEN` (4) of them, so a token that sends its bodies slowly cannot stop the other shippers; its next request is answered `429`. Shippers retry these answers.
- The disk does not fill with events (S41). With less than `DISK_RESERVE_GB` (1) left, whoever sends is answered `503` and keeps what it has, while the alerts and the dashboard go on. Each token brings `INGEST_TOKEN_GB_PER_DAY` (5) at most, about 25 million lines, and is answered `429` until the day ends. Both raise an alert at once.
- `/api/ingest` accepts `Content-Encoding: gzip` and nothing else (`415`). A body is read line by line as it inflates. It is not refused for being long, since whoever visits a site or has an account in a machine can make one so, and what others did in the same second would be lost with it: what does not fit is counted as rejected ([decisions/S69.md](decisions/S69.md)). What all the bodies hold in memory together is bounded. An upload takes 5 MB, inflated, and the dashboard sends a longer file in pieces.
- `LOGIN_MAX_FAILURES` (5) failed sign-ins of one client IP as one account within `LOGIN_LOCKOUT_MINUTES` (15) lock that IP out of that account for `LOGIN_LOCKOUT_MINUTES`, even with the right password (`429` with `Retry-After`), and four times as many (20) as any account lock it out of all of them (S32). Locked clients cost no password work. A successful sign-in clears the first count and not the second.
- Requests with a key for programs that does not work (S41) are counted like those without a token, and one that works has `RATE_LIMIT_KEY_PER_MINUTE` (300) of its own.
- `/api/metrics` (S46) counts the requests without its token like `/api/ingest`, and refuses an address past `RATE_LIMIT_AUTH_PER_MINUTE` whatever it sends then.
- At most 4 password checks run at once (each holds 64 MiB); more answer `503` with `Retry-After: 1`.
- A search of events takes 20 seconds of the database at most (`422`, with what to do about it). Four run at once and forty wait; more answer `503` with `Retry-After: 5`. One whose page was closed is stopped, so searches never leave the shippers without a connection (S20).
- A client of IPv6 is its network of 56 bits and not its address, in all of these limits: whoever has one has millions of addresses (S41).
- Rate limit and lockout state is kept in memory, per process, and resets on restart.

## Keys for programs

A program that asks Ámbar for something, or changes it, uses a key instead of somebody's password (S41). Each person makes theirs in **Your account**, with their password and, if they have the second factor, a code. A key is `amb_` followed by 43 random characters, shown once, and only its SHA-256 is stored.

- It reads, or it also works with alerts, cases, rules and exceptions, and never does more than the account that made it. No key is an administrator.
- It lasts 30, 90, 180 or 365 days, and no longer. It also ends with another password of the account, when the account is disabled, and when the second factor is turned on for the first time.
- **Security** lists those of everybody, with when each one was last used, and an administrator can end any. The audit log names the key beside the account in each thing that it changes.

Make one for each program and give it the least that it needs. Keep it where the program keeps its other secrets, and not in the command that runs it: other people of that machine see the commands. For a program that nobody in particular is responsible for, make an account for it, with the role `viewer` if it only reads.

## Ingest tokens

The Security page creates and revokes bearer tokens for `POST /api/ingest`. A token is `cnt_` followed by 43 random characters; it is shown once, at creation, and only its SHA-256 is stored. The dashboard shows its first 12 characters, when it was last used, and whether it was revoked. At most 1,000 tokens are active at once, so that each host has its own (S48). Revoking takes effect immediately. `INGEST_TOKEN` from the environment keeps working next to stored tokens; rotate it by changing the variable and restarting.

A token can be limited to some sources and some hosts when it is created (S11). Hosts are exact names, or the start of a name followed by `*` (`web-*`), compared without regard to case; nothing typed there is ever used as a regular expression. A request for a source or host outside the token's scope is refused with `403` before its body is read, and a line that names its own host (a syslog header, Sysmon's `Computer`) outside the scope is rejected with `host not allowed for this token`. Give each shipper a token scoped to the host it runs on: a stolen token then writes only for that host. Empty lists allow everything, as tokens created before S11 do; `INGEST_TOKEN` is never scoped, so keep it for bootstrap and scripts. Creating a token records its scope in the audit log.

## Hosts and their Fluent Bit configuration

The hosts page (S14) adds a machine with one form: Centinela creates a token scoped to that host's exact name and to the sources chosen, and gives back a Fluent Bit configuration that holds the token. The token writes for no other host, so add the machine under the name its logs carry: what `hostname -s` prints on Linux (what `hostname` prints where the systemd journal is read, which carries the name the machine has), and on Windows what `(Get-WinEvent -LogName System -MaxEvents 1).MachineName` prints, which in a domain is the full name (`pc-07.corp.example`). Lines under any other name are refused and counted on the hosts page. The configuration is shown once, like a token's secret: download it or copy it then. When it is lost before the host sent anything, **See the steps** makes another one and revokes the token of the one before, and **Take it out** revokes it with the host (S54). Revoke the token in the Security page when a host that did send is retired.

- The file holds a bearer token: keep it readable only by administrators and do not commit it anywhere. The commands of the screen leave it so, with the folder where Fluent Bit keeps what waits to be sent, and take it away from where it was downloaded. On Windows that folder is in `C:\Program Files`, where only an administrator can make one (S87). A Windows that was added before has it in `C:\ProgramData`, where any account can: look at whose it is with `(Get-Acl C:\ProgramData\fluent-bit).Owner`, which has to be the administrators or one of them, or add the machine again with the same name, which moves it.
- The configuration sends over HTTPS and checks both the certificate and the name it was issued for (`tls.verify` and `tls.verify_hostname`; Fluent Bit leaves the second off unless asked). The server address must be `https`; plain `http` is accepted only to `localhost`, `127.0.0.1` or `[::1]`, for Fluent Bit running on the same machine as Centinela. Put a TLS proxy with a certificate the hosts trust in front of Centinela before you add machines from a network. When no machine knows who signed it, because it was the installation or the organization itself, `HTTPS_CA_FILE` is the certificate of whoever did: the form then gives it too, with its SHA-256, and the configuration trusts that one and no other (S43). Whoever has the private key of that authority can pretend to be the server, so it stays where it was made.
- Host names and the server address are checked against allowlists of characters, and every value is written as a quoted YAML string, so what is typed in the form cannot add keys or inputs to the file.
- Centinela never downloads, installs or runs Fluent Bit. Install it from its official page, <https://docs.fluentbit.io/manual/installation/getting-started-with-fluent-bit>, and verify the download as that page says: the signing key's fingerprint for the Linux package repositories, the SHA256 of the Windows installer.
- Fluent Bit drops a chunk the server answers with `400`, `401` or `403` and keeps retrying everything else, with a disk buffer of at most 500 MB per output, so a revoked token stops a host for good and an outage does not fill its disk.
- **A Windows host that writes many events at once can lose some.** What Fluent Bit does not read in time is lost, and never reached Centinela, so no page counts it. The configuration reads the logs four times a second with the largest limit that Fluent Bit takes, some 700 events of Sysmon a second (S54). That number is worked out from the limit, which is in bytes: nobody has measured it with a burst. A host that was added before reads them once a second with the default limit, some fifty: in the lab, one minute at some 830 a second, while Windows installed an update, lost 50,250 of them ([notes of 0.2](releases/0.2.0.md#checked-with-real-data)). In the file of that host, change `interval_sec: 1` for `interval_sec: 0`, `interval_nsec: 250000000` and `read_limit_per_cycle: 1843200`, which is in bytes, and restart Fluent Bit.
- A Linux host sends its auth log or its systemd journal, never both: the journal holds the same sign-ins, and each would be stored and counted twice (S14b). To change a host from one to the other, add it again with the other, replace its file, restart Fluent Bit and then revoke the old token in the Security page. While two files are in use on one machine, both are sent.
- The journal's configuration leaves out what Fluent Bit itself logs there, which it knows by the program's path (`/opt/fluent-bit/bin/fluent-bit`, where its packages install it): Fluent Bit logs every delivery, so each delivery would be the content of the next. A Fluent Bit installed anywhere else needs its own path in that rule. For the same reason, do not send the journal of the machine that runs Centinela while Centinela logs to it, as a systemd service does: the server logs every request, so every delivery adds an entry to the next, about 17,000 a day.
- A host whose token is used from somewhere else can write only for its own name and sources (S11's scope). A host that stops sending raises the `centinela-host-silent` alert after its limit (a day unless stated), so a stopped or reconfigured shipper does not go unnoticed.
- **A machine that is not there any more** is retired in its panel (S67). Every token that is only its own is revoked, whoever made it, and the panel names the ones that it used and that serve others too, which stay. The panel then has what to delete in the machine: its file has a key and what waited to be sent, and both would go with the disk. What it sent stays in Ámbar until its day leaves. Retiring a machine that goes on working leaves Ámbar without its logs and without the alert that says so, so only an administrator can, and the audit log has who did it (`host.retire`).

Captures of what shippers send are committed as test samples (`scripts/captures/`) only after `npm run captures:sanitize` and a read: the repository is public.

## Syslog collector

The collector (`packages/collector`, S16) is the only part of Centinela that listens to the network for logs, so it is where a sender's mistakes or an attacker's packets arrive first. Its configuration file is checked before it listens; `packages/collector/collector.example.yml` explains every key.

- **Use TLS.** Listen with `protocol: tls` on 6514 and give the collector a certificate the senders trust. Plain TCP lets anyone on the path read and change messages; UDP lets anyone forge the sender's address. Turn them on only for devices that cannot speak TLS, on their own networks.
- **Tie each sender to its certificate.** With `client_ca_file`, a sender must present a certificate signed by that CA, and one that is its own: give each sender `certificate_names`, the names its certificate carries (`openssl x509 -noout -subject -ext subjectAltName -in sender.pem` shows them). A name is one of the certificate's subject alternative names, a DNS name or an address, or its common name when it has no DNS name there; names are compared whole, without regard to case, and a wildcard in a certificate stands for nothing. A certificate of the CA that carries none of its sender's names is refused, counted (`refusedCertificate`) and logged with its fingerprint; so is a sender that states no names. A sender that states names is accepted nowhere without such a certificate, so its address cannot be used over plain TCP or forged over UDP on another listener. `certificate_names: ['*']` takes any certificate of the CA: every holder of one then passes for that sender, which is what the names are there to prevent. Messages that arrive this way are marked `mtls`, the only transport that authenticates the sender.
- **Allow only the senders' networks.** Every listener lists the networks that may send to it; anything else is refused before a byte is read and counted. A UDP listener may not allow every address. Each address must also match a sender in `senders`, which says what its messages are and the host they belong to.
- **Say which hosts each sender may name.** All senders share the collector's token, so the token cannot keep one from writing events as another. Each sender has `hosts`: the names its messages may carry in their header, or in `devname` for a FortiGate, as exact names or prefixes ending in `*` (`web-*`), compared without regard to case and never as a regular expression. Without `hosts` a sender may only name its own `host`, which is right for a firewall and for one server; a sender that stands for a network of servers lists their names. The server rejects a message that names any other host (`host not allowed for this sender`) and stores nothing in its place; the collector counts it in `rejectedByServer`, logs the reason and does not send it again. `hosts: ['*']` allows any name, and with it that sender can write events for every host the token allows, another sender's included. Upgrade the server before the collector: an older server ignores the list.
- **Give the collector its own token.** Create a token scoped to the sources of its senders (`syslog`, `fortigate`, `mikrotik`) and to their host names, so a stolen collector token writes only for those hosts. The scope must hold both the `host` of each sender in the configuration, which each request names, and every name in the senders' `hosts`, which the events take (the token takes the same patterns, `web-*`, including a device that names itself by an IPv6 address, `2001:db8::7`, S16-R16): a message whose host the token does not allow is rejected by the server and not sent again, so a scope with the senders' `host` alone loses every message that names another. The token comes from `COLLECTOR_TOKEN` or a file (`server.token_file`, readable only by the collector's user), never from the YAML. The collector refuses `http://` for the server unless `allow_http: true` says the network in between is trusted (the token would travel in clear); `docker compose --profile collector` uses it only inside the compose network.
- **What UDP and plain TCP still allow.** Nothing authenticates the source of a datagram, and little that of a plain TCP connection: whoever can send from inside an allowed network passes for the sender whose address it uses, and can name the hosts that sender may name, no others. The rate limit is per address, so forged datagrams also use up the rate of the address they claim. Senders that matter belong on `mtls` with their `certificate_names`.
- **Limits.** Message size (`max_message_bytes`, 16 KiB), messages per second per address (1,000), connections per listener (256) and per address (16), a deadline for each frame and for the TLS handshake (30 seconds), idle connections (15 minutes). What passes a limit is dropped and counted, and the counts are logged every minute.
- **The spool holds log messages.** Messages wait in `spool.directory` (folders `0700`, files `0600`) until the server has stored them, at most `spool.max_bytes` (100 MiB); past it the oldest of the sender that waits with the most are dropped and counted. Put it on a disk where filling it stops nothing else, and protect it like the logs themselves.
- **What the collector logs.** One JSON line per event to stderr, with counts and errors; never a message's text, since senders choose it, and never a certificate's subject. Watch `rejectedByServer` (messages the server rejected, with its reasons in the line of each delivery) and `refusedCertificate`: both should stay at zero once the configuration is right.
- **A message the database cannot store.** When PostgreSQL refuses one event for what it is, the server stores the rest of the request, rejects that line with `refused by the database: ...` and logs the error with the index or constraint that refused it; before, the whole request failed and the collector sent it again without end ([decisions/S16-review.md](decisions/S16-review.md), S16-R09). Such a line is a bug to report: a parser lets through what it should cut.

**The one of an installation** (S65). `./deploy/ambar syslog on` starts a collector that nobody configures: it takes messages from the devices that an administrator added in **Hosts**, and from no other address. It is easier, and it gives up what a certificate would bring:

- **It has no TLS.** What a firewall sends goes in clear: who signs in, from where and what they visit. Whoever can listen to that network reads it. Keep the devices and this machine in a network that only administrators get into, or use a collector with a configuration, which takes TLS and ties each sender to its certificate.
- **Over UDP anybody in that network can send a message with the address of a device,** and over TCP somebody who can put themselves in the way. It is stored as one of that device: a false alert, or noise to hide something in. The event says how it came (`syslog.transport`) and from which address (`syslog.peer`). It cannot be of another host, whatever name it gives, and what it uses up is the limit of that device and not of the others.
- **Its token** is `SYSLOG_TOKEN`, in `deploy/.env`. With it somebody could write events of the devices that there are, as `syslog`, `fortigate` or `mikrotik`, and read their names and addresses. Nothing else opens with it.
- **Adding, changing and taking out a device** is in the audit log, with its address. Whoever takes one out stops the alerts that it would give, so look there when a firewall goes quiet.
- **The port is open to the network.** Docker opens it before the rules of `ufw` are read. A connection from an address that is of no device is closed before a byte is read, and what is known of it is its address.

## Connectors (Microsoft 365)

A connector (S17, experimental) makes Centinela itself call a service on the Internet: it reads Microsoft 365's unified audit log through the Office 365 Management Activity API, with an application the organization registers in its own tenant. It is the only part of Centinela that holds a credential for another system.

- **Set `CONNECTOR_SECRET_KEY` first.** `openssl rand -base64 32`, kept with the other secrets; with Docker Compose, in `.env` beside `docker-compose.yml`, which hands it to the server. It keys the encryption of every connector's credentials (AES-256-GCM, under a key derived with HKDF-SHA256, bound to the connector's row). Without it no connector runs or can be added, the connectors page says so, and the server logs why at start-up, as an error in production when connectors exist. Changing it makes the stored secrets unreadable, and each connector then shows `unavailable` and asks for its secret again, unless the server gets the one before too ([Changing a secret](#changing-a-secret)). Keep the key apart from the database's backups: a dump without the key holds no usable secret.
- **Give the application one permission.** `ActivityFeed.Read` of the Office 365 Management APIs, as an application permission with admin consent: it reads the audit log and changes nothing. Do not reuse an application that has other permissions; its secret would carry them into Centinela.
- **The secret is write-only.** It is sent once, when the connector is added or its secret replaced, sealed before it is stored, and never shown again: no API answer, log line, error message or audit row carries it. The audit log records `connector.create`, `connector.update` (with `credentials: 'replaced'` when the secret changed) and `connector.delete`. Client secrets expire: replace it on the connectors page before it does; an expired one shows as `auth_failed` with Microsoft's AADSTS code.
- **Where it connects.** Outbound HTTPS only, to `login.microsoftonline.com` for a token and `manage.office.com` for the audit log; nothing listens for Microsoft. The token is sent only to URLs inside the tenant's own feed on `manage.office.com`, even when an answer names another URL, and a redirect is never followed: neither the client secret nor the token goes where an answer points. Every answer is checked, has a deadline and a size limit, and errors show Centinela's words with Microsoft's codes, never Microsoft's text. If a proxy stands between Centinela and Microsoft, it must pass these two hosts through unchanged: a page it answers in their place is refused, and content it answers for is asked for again for an hour before it is counted as lost.
- **Keep the clock right.** Content is listed by Microsoft's time, which Centinela reads from the `Date` of its answers, so a clock that runs ahead no longer makes the connector skip content; one that runs behind delays it. The server logs a warning when the two clocks differ by five minutes or more. The rest of Centinela still goes by the machine's clock: run NTP.
- **What it costs Microsoft and Centinela.** One run per connector at a time, every five minutes by default (one minute to one hour); a failing source is retried after 1, 2, 4 ... up to 60 minutes, and a throttled one after the time it asks for. Polling never holds back the shippers: records reach the pipeline only once they are fetched. At most 20 connectors.
- **Its alerts can come hours late.** Microsoft hands an audit record over some time after it happened. In the lab, one day, it was between 4 and 8.5 hours ([notes of 0.2](releases/0.2.0.md#checked-with-real-data)).
- **A stopped connector is noticed.** It is a host on the hosts page under its name, so `centinela-host-silent` raises an alert when it stores nothing for a day (or the limit set there). Give a tenant with quiet days a longer limit rather than none.
- **A connector shown as "Cannot be read".** Another version of Centinela wrote it, or it was changed by hand in the database, and this version does not run it. Remove it on the connectors page and add it again with its secret; the events it stored stay. Going back to a version from before connectors existed is different: that version cannot show the Microsoft 365 events already stored (ARCHITECTURE §8.4).
- **A record is stored once.** Microsoft's feed can repeat an audit record; the connector knows the records it stored by their id for nine days and leaves a repeat out, so an alert that counts events is not reached by copies.
- **Turn auditing on.** Microsoft 365 Business plans start with the unified audit log off; the connectors page shows the two Exchange Online PowerShell commands that turn it on and check it.

## Notifications

Ámbar tells people about new alerts and cases in the places that an administrator adds on the Notifications page (S34, [ARCHITECTURE.md](ARCHITECTURE.md) §7.4).

- **Have two, of different services.** When one has failed for an hour an alert says so, and the others are told. With one there is nobody else to tell, and only the dashboard shows it.
- **What leaves.** Of an alert its level, the title of its rule, its host and when; of a case its number, its title and who did what. No user, no address and no line of a log. The messages stay in the service that takes them, for as long as it keeps them.
- **Where it connects.** Outbound only: `hooks.slack.com`, the address of the flow of Teams (under `powerplatform.com` or `logic.azure.com`), `api.telegram.org`, your mail server, and the webhooks that somebody wrote. A redirect is not followed.
- **What is used to send is write-only.** The address of a channel, a password or a token is sealed before it is stored, under a key derived from `SESSION_SECRET`, and never shown again. With another `SESSION_SECRET` it has to be written again, and the page says so. Whoever has the address of a channel of Slack or of Teams can write in it: if it was seen by somebody else, delete it there, make another and write it on the page.
- **Mail.** TLS always: port 465, or 587 with STARTTLS, which Ámbar does not go without. Use an address made for this, with a password made for the application if the service has them. There is no OAuth: a service that no longer takes passwords needs a relay. The password is of the server that it was written for: to send through another one, write it again.
- **Telegram.** The token of a bot is good for everything that the bot can do. Make a bot for Ámbar and use it for nothing else.
- **Webhooks: check the signature.** Any program that knows the address can send to it something that looks like it came from Ámbar. Each message has the three headers of [Standard Webhooks](https://www.standardwebhooks.com/), and its libraries check them with the key that the page shows when the destination is added. They also refuse a message that is more than some minutes old, which somebody could have kept to send it again. Keep the `webhook-id` of what you did, because the same message can come twice.
- **It is not a record.** Turning a destination off forgets what waited for it, and a message that went out is forgotten here after 30 days. The alerts and the cases stay in the dashboard.

## Actions

A person can ask, from a case, for something that another program of yours does, such as blocking an address, and it is sent when a person approves it (S36, [ARCHITECTURE.md](ARCHITECTURE.md) §7.6).

- **Nothing runs by itself.** No rule and no alert asks for an action. Somebody who works on the case asks, somebody approves, and only then Ámbar sends it.
- **Who approves.** Choose "somebody else" whenever there are two of you. "Anybody" is for whoever works alone: it takes two steps, but one person can do both. Analysts and administrators can ask and approve; only administrators add and change the actions.
- **Look at the target before you approve it.** An attacker writes what is in your logs, and may want you to block your own office, a customer or a service that you need. The request says what Ámbar knows of the address and whether an alert of the case names it. Tell Ámbar about your own networks in the inventory, and make the program refuse them too.
- **The program has the power, so it has the last word.** Give it only what the action needs: one that blocks addresses does not need to read the configuration of the firewall. It has to check the signature and the time of each message, do each `webhook-id` once, take the target as a value and never as a part of a command, refuse what must never be touched, and answer `2xx` only when it is done. [`examples/actions/block_address.py`](../examples/actions/block_address.py) does those things for nftables; read it before you run it.
- **Prefer what ends by itself.** Block for some hours and not for ever. An address is of somebody else next week, and nobody remembers to let it in again.
- **Its address and its key are write-only.** They are sealed as those of the notifications, and with another `SESSION_SECRET` they have to be written again. The key is shown once. Whoever has it can ask your program for anything that it does, without Ámbar and without anybody approving it: keep it like a password, and let the program listen only to the server of Ámbar.
- **What was not taken is not kept for later.** It is tried again for two minutes, and then the case says that it was not done. Do it by hand, or ask for it again.

## Summaries that an AI writes

An AI can write what happened in a case in a few sentences, for whoever is not a specialist (S37, [ARCHITECTURE.md](ARCHITECTURE.md) §7.8). It is off until `AI_URL` and `AI_MODEL` say with which service, and until then no AI is told anything. It is in the configuration and not in the dashboard, so whoever steals the session of an administrator cannot turn it on.

- **The best place for it is your own network.** A model that runs in one of your machines with [Ollama](https://ollama.com/), vLLM or LM Studio is told everything without anything leaving: `AI_URL=http://10.0.0.5:11434/v1`, `AI_MODEL=` the name of the model, and no key. It writes worse than a large one.
- **With a service of the Internet**, `AI_URL` is where its API begins, such as `https://api.example.com/v1`, and `AI_KEY` is a key of yours. It has to answer the chat completions of OpenAI, as nearly all of them do. Read what it does with what it is sent, for how long it keeps it and whether it learns from it, and make a key for this alone, with a limit of what it can spend.
- **What leaves.** Which rules matched, when and how many times, how much each thing matters to you, in which country an address is and in which lists of threats, and what people did in the case. Hosts, accounts, addresses and people are told as `HOST-1` or `USER-2`. The names of your own rules, of your actions and of your lists of threats go too, because without them nobody knows what happened. No line of a log. What people wrote goes only when whoever asks says so, as it is seen, with the names that Ámbar knows hidden there too, also without their domain, and with every address. A name that no alert has stays, so read it before.
- **It is seen before it leaves.** The page shows the whole text, and only that text is sent. Before it leaves, the audit log says who asked, with which service and model, and the SHA-256 of what is sent (`case.summary`). It says so also when nothing comes back.
- **It can be wrong**, and so it says that an AI wrote it wherever it is read. It decides nothing and closes nothing. Whoever closes a case writes what happened.

## Reports

The report of a case and the summary of a week (S35, [ARCHITECTURE.md](ARCHITECTURE.md) §7.5) are made to leave: on paper, or as a PDF in a mail.

- **What is in them.** The one of a case has lines of the logs, users, addresses and what people wrote in the case. The one of a week has titles of cases, how they ended, names of hosts and the exceptions with their reasons. Think of who gets each one: the first is for whoever handles the incident, and the second is for whoever decides.
- **The evidence is everything.** The file has the whole events of the alerts of the case, and a line of a log can have a password that somebody typed in the wrong place. Only analysts and administrators can take it, and each time is a row in the audit log (`case.evidence`) with its SHA-256.
- **Keep the file with the report.** `sha256sum case-14-evidence.ndjson` (`shasum -a 256` on macOS, `Get-FileHash` on Windows) has to say what the report says. The SHA-256 tells a file from another one; it is not a signature, and it says nothing of what happened before the report was made.
- **Take both on the day.** An alert keeps 100 events at most, for as long as it exists. If your retention removes the days of the attack, what the alerts did not keep is gone: restore them from the archive, or take a file of the events, while they are there.
- **What a rule means was written with AI** for the rules that came with Ámbar, and the report says so. Read it before you send it.

## How long events are kept

Events are kept until you say otherwise (S19, [ARCHITECTURE.md](ARCHITECTURE.md) §8.5).

- **By days, by disk, or both.** `EVENT_RETENTION_DAYS=90` removes each day 90 days after it ends. `EVENT_RETENTION_GB=200` removes the oldest days while all of them take more than that. [CAPACITY.md](CAPACITY.md) says what a day takes. Leave room beside the limit. It does not count what is outside the days (old files someone uploaded, the events of alerts), nothing limits what today can take, and a full disk stops everything.
- **What stays.** The events an alert holds, as long as the alert does, and yesterday and today, whatever they take.
- **A mistake can still be stopped.** When the server starts it says in its log which days it is going to remove and does nothing for ten minutes. After that, without an archive, they are gone: only a backup brings them back. If every day from before today is past the retention, because the server was off for that long or its clock is wrong, it waits three days instead.
- **What was removed is on record.** Each day is a row in the audit log (`events.expire`) with how many events left and why.
- **Your own PostgreSQL.** The server's user has to own its tables, since it makes one a day; the user that runs the migrations does. To keep more than three months, raise `max_locks_per_transaction`: the server's log gives the value. In a container of its own it needs more shared memory than Docker gives (`--shm-size=256m`), or searches fail once there are tens of millions of events. The bundled one has both.
- **The first start of this version** divides the stored events by day and then indexes what they say (S20) before it listens: about three minutes per million events, with free disk for a second copy of them. Shippers wait and send what they kept, and Docker shows the server as `starting` meanwhile.

### Keep what leaves

With `EVENT_ARCHIVE_DIR` a day is written to a compressed file before it is removed (S22, [ARCHITECTURE.md](ARCHITECTURE.md) §8.8). It takes about a tenth of what it took in the database, and the Events page brings it back.

- **Where.** Better on another disk, or on a folder of the network, than beside the database. The server has to be able to write in it: with Docker Compose its user is number 1000 (`sudo chown 1000 /mnt/nas/ambar`). A disk that is ready after the server is found within ten minutes. To move the archive, stop the server, move the files and change the variable.
- **It is as private as the database.** The files say everything the events say and are not encrypted. The server makes them so that only its own user reads them; the disk they are on, and any copy, is up to you.
- **Nobody else should write in it.** A file that was changed is refused, because the database has its SHA-256. But the server takes for its own a file with its manifest that was put there while it was off, which is how an archive moves to another machine. Whoever can write in the folder can add events that never happened. They cannot change the ones that the database has, and a link, a pipe or a folder in the place of a file is refused: the files of the archive have to be files, though the folder itself may be a link or a mount.
- **When it does not work, nothing leaves.** With the disk of the archive full or not mounted the events stay in the database, which grows past its limit until you fix it. The Events page and the server's log say so at once, and an alert after an hour.
- **It has no limit.** The server never removes a file of the archive. How long to keep them is up to you and to the law that applies to you, since they have addresses and names of people. After removing files by hand, tell the database, or it will offer those days: `DELETE FROM event_archives WHERE day < '2026-01-01'`.
- **If the files are lost,** the server writes no more until the last one is back, because an empty folder is also what a disk that is not mounted leaves. When there is no way to have them back, `DELETE FROM event_archives` and it begins again.
- **It is not a backup,** and it is in none. What has not left the database is not in it, and the copies of each night ([The copies of the database](#the-copies-of-the-database)) do not have its files. Back up both.

## The copies of the database

What [`deploy/ambar`](INSTALL.md#copies) installs takes one each night (S45, [ARCHITECTURE.md](ARCHITECTURE.md) §8.18). With another way of running Ámbar there are none until somebody sets them, and the page of Health says so.

- **A copy is all of Ámbar but the archive.** It has the events of the database, the hashes of the passwords, the settings with every secret and the private key of the authority. Whoever reads the folder needs nothing else. The files of `EVENT_ARCHIVE_DIR` are not in it. Only `root` can read what the script writes; look at who else can when the folder is of the network.
- **Whoever takes the machine takes the copies that it can write.** A program that encrypts disks looks for them first. Keep one where this machine cannot delete it: a server that comes to fetch them, or a storage with versions that nobody can remove for some days.
- **Try to bring one back in another machine before you need it.** Each night the script does it in a database that goes away, but the password of the folder, the name in the DNS and the version of Docker are only tried when somebody does it.
- **A copy that is brought back brings back what there was,** also an account that was disabled after it, a token that was revoked and a password that was changed. Look at the accounts and the tokens after it, more so if the reason was an attack.

## Whether it works

The page of Health says what Ámbar takes in, how long it needs, the room that is left and what is wrong (S46, [ARCHITECTURE.md](ARCHITECTURE.md) §7.7). Everybody who signs in can see it. What lasts raises an alert too, and the destinations of the notifications are told. Two things only show there: alerts that the database does not take, which wait and are written when it does, and a connector that cannot read, whose alert is the one of a silent host, after a day.

- **A disk that fills stops everything.** With a full disk PostgreSQL takes no more events. Those who send are answered `503` and keep them, as far as they have room, and everything goes on by itself when there is room again. The alert comes when less than 5% is left, or when it will fill in a week. Set `EVENT_RETENTION_DAYS` before that.
- **The disk is the one of the server.** When the database is in another machine, or in another disk of the same one, `DATABASE_DISK` is a folder of the right one. For another machine, watch it there.
- **A log that nobody can read is a log that nobody watches.** A host that sends lines that are not events looks alive. The page says which log it is and why its lines are refused, so read it after each update of what writes a log.
- **A clock that is wrong hides an attack.** Its events are looked for at another hour, and the rules that put together what several machines say do not match. Use NTP everywhere.
- **For Prometheus,** set `METRICS_TOKEN` to something long (`openssl rand -hex 32`), and give it to nobody else. It reads the metrics and nothing more, and they have no name of a host, a person or an address.

```yaml
scrape_configs:
  - job_name: ambar
    scheme: https
    metrics_path: /api/metrics
    authorization:
      credentials_file: /etc/prometheus/ambar.token
    static_configs:
      - targets: ['ambar.example.org']
```

- **One line does not stop it for good.** Whoever attacks writes a part of what Ámbar reads. When it has been in the same line, or in the same event, for `STUCK_AFTER_SECONDS` (60), it ends, and Docker starts it again without that one (S74, [ARCHITECTURE.md](ARCHITECTURE.md) §7.9). There is an alert, `centinela-set-aside`: look at what else came from there in those minutes, and [tell us in private](#reporting-a-vulnerability), because the line is of use to anybody who has Ámbar in front. A Compose file of your own needs `init: true` in the server, without which it cannot end itself, and `restart: unless-stopped`.
- **Somebody else has to look at the server.** Ámbar cannot say that it is off. In Prometheus, `up == 0` says it, and `centinela_database_up == 0` that its database is. Without Prometheus, anything that asks for `GET /api/health` now and then: it answers `200` when both work.

## The inventory and the countries

The page of Risk keeps what your organization says of its hosts, users and addresses (S28, [ARCHITECTURE.md](ARCHITECTURE.md) §8.11): how important each one is, who answers for it and a note.

- **It tells an attacker where to go.** A list of what matters and who looks after it is worth stealing. It is in the database and in its backups, so look after them, and do not write passwords in the notes. The file that `Download the current inventory` gives is as private.
- **It has names of people.** The users that sign in are noted on their own, with since when they are known and when they were last seen. A name that nobody spoke of is deleted 400 days after that. To see it all: `SELECT kind, name, owner, note FROM entities`.
- **A user is an account that did something,** and not every name that somebody tried. `root`, `SYSTEM` and the like are not there, because every machine has them.
- **If a host brings 5,000 names,** no more are taken from it, and the page says which host it is. The server that signs everybody in can have that many in a big organization. Any other host cannot: look at it.

To see in which country an address is, bring the free database of DB-IP:

```bash
npm run countries:update
# With Docker Compose:
docker compose exec server node packages/server/dist/context/cli/update-countries.js
```

- **Nobody is told about your alerts.** The file is in your machine and the server looks at it there. The command only downloads it, about 4 MB, from `download.db-ip.com`.
- **Once a month.** DB-IP publishes a new one each month. Addresses change hands, and an old file says the country that they had. The server takes a new one within a minute, without starting again.
- **It has to be named.** Its license ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) asks for a link to DB-IP wherever its data is shown, and the pages have it. If you show the countries somewhere else, name it there too.
- **It is a hint.** It says who the address is registered to, and not where the person is. An attacker chooses the country of the machine that they come from.

## Lists of threats

Whoever looks after Ámbar can bring lists of addresses, names and files that somebody calls dangerous (S27, [ARCHITECTURE.md](ARCHITECTURE.md) §5.13). None comes with it, and it downloads none.

- **Read the terms first.** Many lists are free only for some uses, and most do not let you give them to others. There is a place beside each list to write them. The ones of three that many people use are in [decisions/S27.md](decisions/S27.md#s27-06--no-list-comes-with-ámbar-and-nothing-is-downloaded-2026-12-24-s27).
- **A good one to begin with** is a short list of addresses that many others agree on, like the levels 3 and up of IPsum. A long one with everything that ever attacked somebody raises alerts about addresses that are of somebody else now.
- **Give it a date.** With "good for 7 days", a list that nobody brings again stops raising alerts, and its page says so.
- **Bring it again** when a new one comes out. A file in the place of what the list has takes out what is no longer there.
- **What it found stays.** Deleting a list, or taking something out of it, changes nothing of the events that had it nor of their alerts.
- **Your own lists are private.** One with what you found in an incident says to whoever reads it what you know. It is in the database and in its backups.
- **It is not a firewall.** Ámbar says that a machine talked to an address of a list, and does not stop it.

## Rules written in the dashboard

Analysts and administrators can write rules, change them and delete them (S30, [ARCHITECTURE.md](ARCHITECTURE.md) §5.12). Those of the repository can be copied, and not changed.

- **A rule decides what gets noticed.** A new one is off. Somebody reads it, tries it and turns it on, and each of those things can be done by another person.
- **A correlation can silence others.** The rules that it counts raise no alerts of their own while it is on, unless it has `generate: true`. The editor names them before it is kept.
- **Every text is kept,** with who wrote it and when, also those of a rule that was deleted. The page where a rule is changed shows them, and any of them can be used again. To see what was deleted: `SELECT rule_id, written_by, written_at FROM own_rules WHERE source IS NULL`.
- **Expressions run against what an attacker writes.** What one asks for is counted when the rule is read, and one that asks for too much is refused with its line. Looking for one that is accepted takes some thirty milliseconds at most in the longest text that is looked at, whatever the text says (S30c, [ARCHITECTURE.md](ARCHITECTURE.md#56-regular-expressions) §5.6).
- **They are in the database,** so they are in its backups. A folder with the files of the repository does not have them.

## Audit log

The Security page and `GET /api/audit` list what follows, for administrators and newest first, each with the actor, the target, the client IP and details:

- **Signing in.** Sign-ins, failed sign-ins (with the attempted user name and, when it was not the password, why), lockouts and sign-outs; passwords, second factors and recovery codes changed; passkeys added and removed, the account of a provider connected and let go, and sessions that somebody closed (S40).
- **Who gets in, and with what.** Accounts added or changed, with the role of before and the new one (S32); tokens and keys for programs created and revoked (S41).
- **What is done about the alerts.** Alert triage (single and bulk); cases opened, changed, closed and opened again, and that somebody wrote in one, not what (S33); tasks of a case; files of evidence with their SHA-256 (S35); summaries asked of an AI, with the service, the model and the SHA-256 of what was sent (S37); each action that somebody asked for, approved or said no to and how it ended (S36; how it ended has no actor).
- **What is looked for.** Rules turned on or off or given another level; rules written, changed or deleted in the dashboard, with their version (S30); exceptions written, changed or ended (S26); lists of threats added, changed, filled or deleted (S27); what the inventory says of somebody, changed by hand or from a file (S28); rules looked for in the stored events, with the period, and stopped (S21); searches saved or removed (S20).
- **The events.** Dashboard uploads; days removed (S19, which have no actor), brought back from the archive and let go (S22); events taken as a file, with the search and how many left.
- **What is connected.** Hosts added, changed or retired (S14, S67); connectors added, changed or removed (S17, never their secrets); destinations of notifications (S34, never what is used to send) and actions (S36) added, changed, deleted or tried.
- **The log itself.** That somebody took note of what was found in it, and that a secret was changed (S41).

Each entry is written in the same transaction as the change, so there is never one without the other; an upload is written down before its first line is stored (S41). Entries are listed in the order they were written (a database sequence), not by timestamp, so rows written in the same millisecond keep their order. The application only inserts audit rows. Because rows are never rewritten, a rollback to an older version leaves entries whose action that version does not know: from S14 on they are listed with the action as it was stored, instead of failing the whole page (S14-R10). A version from before S14 cannot list them, so after rolling back past S14 read its audit log filtered by action.

**Whether somebody changed it (S41).** Each entry, and each one of the history of the cases, has a seal of what it says and of the one before it, made with a key that comes from `SESSION_SECRET` and is not in the database. Whoever can write in the database cannot make one that fits, so an entry that they change, take away or put in shows. The server looks at all of them once a day and each minute at the end, and the Security page says how it is and has a button to look now. When something is not as it was written, Health says it and there is a critical alert, which goes where the others do.

If it happens:

1. Take a copy of the database before anything else, and keep the last ones of the installation apart, so that they do not leave when they are old.
2. Look at what the page says and compare it with a copy from before: it has what those entries said.
3. Change the password of the database and the secrets. Whoever did it could read everything.
4. When you know why it is so, say it in the page. Your reason stays in the log, and the alert does not come back unless something else changes.

It can also be something that you did: a day in which an older version ran, which wrote entries without a seal, or a row that you deleted by hand.

What it does not see: what somebody with the server and its secrets does, who can make the seals, and what somebody deletes from the end, or all of the seals, while the server is off. There are two ways to know that. One is the copies ([The copies of the database](#the-copies-of-the-database)). The other is the log of the server, which says once a day which the last link was, with its number and its seal. Keep that log in another machine and ask the database for one of them:

```sql
SELECT encode(seal, 'hex') FROM record_links WHERE link = 1042;
```

With another answer than the one of the log, or with none, that is not the chain that there was.

## Security headers

| Where | Headers |
| --- | --- |
| API responses (`/api/*`) | `helmet`: `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, cross-origin policies, HSTS; plus `Cache-Control: no-store` |
| Dashboard HTML and files, nginx (Docker) and `vite preview` | `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy` |
| Vite dev server | the same, plus a per-process nonce for the scripts and styles Vite injects and the HMR WebSocket on `localhost` |

The values are defined once in `packages/web/security/headers.ts`; `packages/web/nginx/security-headers.conf` repeats them for nginx and `packages/web/test/csp.test.ts` fails if the two differ. To check a running instance:

```bash
curl -sI http://localhost:8080/ | grep -i content-security-policy
curl -sI http://localhost:8080/api/health | grep -i content-security-policy
```

## Dependencies

`npm run audit` runs `npm audit --audit-level=high` and fails on high or critical advisories. CI does not run it yet, so run it before a version.

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" (security advisories) on the repository rather than in a public issue.
