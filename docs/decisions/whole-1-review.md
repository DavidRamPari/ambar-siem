# The whole of version 0.4.4, a first time: review

A session that wrote none of this code reviews `release/0.4.4` at `b56ea4ba`, which is what will be published and still says 0.4.3 inside. It works on `review/whole-1`. It is a first review of the whole version, and it has two parts. The first reads what nobody else has read: what entered on the 1st of January ([S91](S91.md)) and the steps that add a Windows. The second takes the version as whoever attacks it does: each attacker of [THREAT_MODEL.md](../THREAT_MODEL.md), A1 to A6, with six aims (to get in, not to be seen, to stop the server, to know what is not theirs, to make Ámbar do something for them, to lie), and the accepted risks taken in twos and threes. Each file of `docs/decisions/` is read as a list of claims and none as proof. Every suspicion becomes a failing test or a measurement before any code changes; what cannot be shown is at the end, apart. Nothing is added that the product did not do.

Two findings are below, and the two are mended. Neither is serious. After them: what was looked at and is as it says, what is left to decide, what can be better, and what could not be shown. What is not for a public branch was given to David apart.

What was asked was tried on a machine of the cloud with two processors, Ubuntu 24.04, Node 22.24 and a PostgreSQL 16 of its own:

- **An installation as `deploy/compose.yml` makes it**, without Docker: the production build of what is to be published, behind nginx 1.24 and Caddy 2.11.9, with `TRUST_PROXY=2` and a certificate of its own authority. It has an administrator, an analyst and a viewer, seven hosts added from the dashboard, and two days of a small office delivered through the API with the token of each host: 136,464 lines and 82 alerts.
- **A database that 0.4.3 itself made**, with its inventory full (49,985 accounts), for the migrations.
- **What others recorded of Microsoft 365**: the 346 sign-in records of the tests of Elastic's integration ([elastic/integrations](https://github.com/elastic/integrations), `packages/o365`) and the 58 recordings of `o365` in Splunk's [attack_data](https://github.com/splunk/attack_data) (Apache-2.0), with 3,949 sign-in records. They stayed on that machine.

There was no Windows, and Docker Hub is not reached from that machine: what that leaves out is at the end.

Files touched. In `packages/server/src/`: `context/inventory-file.ts`. In `packages/web/src/`: `pages/AlertDetailPage.tsx` and the two files of `i18n/`. The tests beside them: `test/context/inventory-file.test.ts`, `test/routes/entities.test.ts` and `packages/web/test/alerts.test.tsx`. Outside the code: `docs/ARCHITECTURE.md` (§7 and the file of the inventory in §8.11) and `docs/THREAT_MODEL.md` (one risk more among the ones that are left).

## WHOLE1-R01 — The file that the inventory gives did not go back in (2027-01-01, review)

Fixed in `9756b580`. Severity: low. The inventory is taken as a file and given back as a file, so that somebody fills in who owns each thing in a spreadsheet (§8.11). A row about an account that every machine has (`SYSTEM`, a name that ends in `$`, the account of one session) is refused, because nothing can be said of it, and one refused row keeps the whole file out.

Since [S82-03](S82.md) and [S91-02](S91.md) the inventory can have an account with such a name: `support$` when a domain says that it is of the computer itself, or when a Linux wrote it. The file that `GET /api/inventory` gives has its row. In the installation, with an account `svc$` that a Linux noted: the file was taken and sent back as it was, and the answer was one row wrong (`shared`) and nothing applied. Any user of a watched Linux who can make an account makes the file of everybody useless until somebody finds the row and deletes it by hand.

A row of such an account that says nothing of it (importance `normal`, no owner, no note) is passed over now. One that says something is refused as before, with the same words.

## WHOLE1-R02 — An alert gave the events of its first hundred matches as the events that triggered it (2027-01-02, review)

Fixed in `cd638a84`. Severity: low to medium. It is in 0.4.3 too. What a rule matches again within fifteen minutes is the same alert (§7): it counts every match and holds the events of the first hundred. Whoever is watched chooses the order of what they send.

In the installation, from one address in eight minutes: a hundred requests with SQL in them for pages that are not there, 153 bytes each, and then one for `/shop/item.php` that was answered with 884,213 bytes. One alert, "seen 101 times", with 100 events. The request that took something is not among them. The page said "100 events, oldest first" under "Events that triggered it" and nothing else. For the names of an alert the same was seen and mended in S55: the page says that there are more. For its events it did not.

A correlation holds a hundred events too, and counts the times that it was met, not its events. The alert of the brute force by SSH of the installation holds 100 failures of the 460 that the address made in its time: those of the first 75 seconds of an attack of 226.

The page of an alert of a rule that matched more times than the events that it holds says now how many times it matched, that the alert does not hold the others, and links to the events of its host in that time, and of its address when it names one alone. One of a correlation says that an alert holds a hundred at most, and links to the same, when it has the hundred. The report of a case already said how many times each rule matched beside the events that it has.

What is left is in the things to decide: the events that an alert holds, and so the evidence of a case, are still the first ones.

## What was looked at and is as it says

**What entered on the 1st of January (S91).**

- **Migration 042 (S91-03).** On the database that 0.4.3 made, the three migrations that are new for it took 1.3 seconds, and the session accounts of its ten Windows were gone. An account that a Linux noted first and a Windows later stays. Three edges, none of which asks for a change: an account of a Linux that somebody called `sshd_888` is deleted when a Windows was the first to bring the name, or when its host was a Windows before and is a Linux now under the same name, and is noted again as new at its next event; and the session accounts of a Windows that sends under another name than the one its events say, with a token that names no host, stay, which is the case that S91-03 accepts.
- **Where the name alone decides (S91-02).** With an account `svc$` on a Linux and one called `svc2` on another host, each with the same four alerts: the inventory has both, and the list of risk has both with the same points. S91 names four places where the name still decides. Two of them are the ones that matter, and they are in the things to decide. There are more places, which change nothing: the six base rules of Windows leave out every account that ends in `$` ([S63](S63.md), for the computers of a domain, whose logs a Linux does not write), the file of the inventory (R01), the exception that an alert offers, and the tool that cleans captures.
- **A sign-out with an error (S91-01).** In what others recorded there is none: the 25 sign-outs of Elastic's tests all say that there was no error, and Splunk's recordings have no sign-out. So the change invents nothing there, and it could not be seen at work. It can never count as a wrong password: the rule of many accounts from one address counts only what Entra ID refused for the account or the password, and a sign-out with an error would be one more among the failures of its own account.
- **Passwords by SSH without an address, of medium level (S91-04).** Followed to the end: the rule, its guide in both languages, the tables of `DETECTION.md` and of the report of the rules, the points that it gives its host (16, not 40), who is told, and the first screen. They all agree.

**The steps that add a Windows**, as `release/0.4.4` has them, read line by line against Microsoft's pages for each command, for PowerShell 5.1: how `$?` and the arguments of a program behave there, the two SIDs and what `icacls` leaves, the twelve subcategories of the audit by their GUID, the quoted path of the service. What that reading found to try on a Windows was given to David apart.

**The version, by whoever attacks.**

- **To get in.** Each of the 151 endpoints of `packages/shared/src/endpoints.ts` was asked by nobody, by a viewer and by an analyst: 138 answers of `401`, 77 and 33 of `403`, and none that should have been refused and was not. Each of the 81 that change something was asked with the session of the administrator and without the token of the form, with a wrong one, and as a form of another site sends it (text, with its own `Origin`): 243 answers of `403`. The first account cannot be made again with the right code (`409`), and a sign-in of 2 MB is refused in milliseconds (`413`). The fifth wrong password in a row closes the sign-in of an account for 900 seconds, with the same answer and the same time (130 ms) whether the account exists or not, and `X-Forwarded-For`, `Forwarded` and `X-Real-IP` written by the client change nothing behind the two proxies. A viewer cannot make a key of an analyst; a key makes no keys; the key of an analyst who is made a viewer does what a viewer does; and turning an account off ends its keys, which do not come back with it.
- **With the token of one host (A4).** It writes for its host and the logs that it was given. For another host, for a log that it was not given and with no host at all the answer is `403`, and a token in the address instead of the header is no token (`401`).
- **On the way (A6).** What is asked without HTTPS is sent to the same address with it (`308`). The page comes with its content policy, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` and `same-origin` for whoever opens it. `Strict-Transport-Security` goes only on port 443, as the Caddyfile says and why, and the installation had another port.
- **To know what is not theirs.** What a viewer, an analyst and an administrator are answered by the endpoints of `GET` that need nothing in particular to be asked for (29, 32 and 37 answers) was searched for fifteen secrets of the installation: the tokens of the hosts, the ones of its `.env`, the passwords of the accounts and of the database. None is in any answer. What the audit log calls `token` is the id of one.
- **To make Ámbar do something.** A request whose user, path, referrer and agent begin as a formula does (`=cmd|…`, `@SUM(1)`, `+1`, and `=` after a semicolon and after a tab): in the file of events each of those cells has its apostrophe.

## Left to decide

1. **Which events an alert keeps** (R02). Today they are the first hundred, and whoever attacks chooses them.
   - _The first fifty and the last fifty._ The request that got something is usually among the last ones. It costs a deletion for each match after the hundredth, and what an exception would have covered (§5.9) goes on as today: an alert that counts more than it holds is not covered. It needs no change in the database. This review would do this one.
   - _Leave it_, now that the page says it.
2. **Microsoft 365: failures that are not passwords raise the alert of brute force.** It is in 0.4.3 too. `centinela-m365-bruteforce` counts every failed sign-in of an account, ten in ten minutes, and [S17-T04](S17-recorded.md) held that one person needs ten of them to raise it. A browser does it alone: in Splunk's recording of a brute force, one browser whose session had ended wrote ten failures in two seconds (eight `UserLoginFailed` that give no reason, two `UserLoggedIn` with `SsoArtifactInvalidOrExpired`), and Ámbar raised a high alert of many failed sign-ins and, when the person signed in again, a high one of a sign-in after many failures. Nobody had typed a password. In that recording the first rule is met 9 times and the second 5.
   - _Leave out of `centinela-m365-signin-failure` the failures that say that a session ended_ (`SsoArtifactInvalidOrExpired`, the `FlowTokenExpired` of Elastic's records, and the numbers of Microsoft's list that mean the same) _and the `UserLoginFailed` that gives no reason at all._ Tried on the 58 recordings with the rule changed so: in that one the rules are met 6 and 2 times, and everywhere else the same as today, also the 43 times of the recording of second factors that are refused again and again, and the one of a password that was right and waited for its second factor, which S17-09 counts. This review would do this one, after a look at what David's own tenant writes.
   - _Leave it_ and say in the guide of the alert that a session that ended can raise it.
3. **An account that somebody made and that ends in `$`: what its page and its alerts say** (S91, "where only the name decides"). S91-02 notes `svc$` of a Linux in the inventory. Its alerts still do not say that they are about it, only about its host, and a note cannot be written on it: the answer is that every machine has this account. So Ámbar tells whoever investigates that the account of whoever attacks is one that every machine has. Of the four places that S91 names these two matter; the cases that are near and the actions that are offered only take some comfort away.
   - _Ask the inventory_, as S91 says for after this version: an account that it has is somebody's, whatever its name. This review would do this one, and before the other two places.
   - _Leave it_ until then.

## What can be better

- **The report of a case** says how many times a rule matched and how many events it has of it, and not that those are of its first matches. One line as the one of the page would say it.
- **A Windows does not start its service again when it stops by itself.** The unit of a Linux has `Restart=always`; the service that the steps make on a Windows has no action for a failure, so a Fluent Bit that ends stays so until the machine starts again, and `centinela-host-silent` says it a day later by default. `sc.exe failure` gives it the same.
- **The steps of a Windows do not look at whether `icacls` did its part** before the file with the key is put there. If it fails and whoever pastes goes on, the key is in a folder that takes its permissions from `C:\Program Files`, which every user of the machine reads.
- **A row of the file of the inventory that is passed over** (R01) is not counted in the answer. Whoever wrote something in it is told; whoever left it as it came is not, which is what they expect.

## What could not be shown

- **Windows.** There was none. The steps were read and not run, as in the two reviews before this one. Until somebody runs them on a Windows 10 or 11 with PowerShell 5.1, what is said of them here is a reading.
- **A sign-out of Microsoft 365 with an error.** No recording has one, so S91-01 was read and its tests were run, and it was not seen with a record that Microsoft wrote.
- **Docker.** Docker Hub is not reached from the machine, so the installation was put together by hand from the same files: the images, `compose.yml` itself and `deploy/ambar` were not run.
- **Chains that need days.** The accepted risks were taken together on paper and, where it took minutes, in the installation. What needs a day to pass (a host that is silent, a token that brought all that it can, the 45 minutes after a start) was read in the code and in its tests, and not waited for.
- **The AI.** No key was used, so what S37 sends and what comes back was not tried.
- **What was tried little.** To stop the server, only bodies that are too large. To lie, only what an alert shows of its events. To make Ámbar do something, only the formulas of the file of events. The notices, the webhooks, the actions and the reports were not tried here, nor was whoever has the database (A5): the reviews before this one have them.
