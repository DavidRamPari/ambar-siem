# Review of the promises

A session that had written none of it took what Ámbar says of itself, sentence by sentence, on 28 December 2026: the README, GUIDE, INSTALL, SECURITY, PILOT, DETECTION, the threat model, the screens and the page of the demo. For each sentence that somebody could check it looked for what would notice if it stopped being true: a test, a measurement with its day, or the real program. The result is [docs/PROOF.md](../PROOF.md), and a test that fails when that page and the code part (`packages/server/test/proof.test.ts`).

It was done on the branch `review/promises`, from `6ccc0abc`. `main` came into it four times: S75 (`824d0c09`), then the fixes of the review before and S76 (`423be1de`), and S77 (`c38a596b`) and S78 (`76569d4d`) at the end. What was tried with the real programs was tried before those two. Everything ran on one cloud machine with two cores, against a copy of its own and a database of its own.

The second half was done with the programs themselves and not with lines that we wrote: OpenSSH 9.6p1, sudo 1.9.15p5, `useradd`, `usermod` and `gpasswd` 4.13, `adduser`, cron 3.0pl1 and rsyslog 8.2312 as Ubuntu 24.04 has them, nginx 1.24.0, Apache 2.4.58, Caddy 2.10.2 and Traefik 3.8.3 in front of a small site, nmap 7.94 and nikto 2.1.5 as the scanner of the house, and Fluent Bit 5.2.2, built from its source, with the configuration that Hosts gives. First what each rule of Ámbar looks for was done to that machine, and then what an office does on an ordinary day. The lines that those programs wrote are in `packages/server/test/parsers/recorded/`, after `npm run captures:sanitize`, and `packages/server/test/detection/real-programs.test.ts` reads them.

One file of the server changes, `captures/sanitize.ts`. The rest are tests and documents. `README.md` and `README.es.md` change although this is not one of their sessions: three of their numbers were not true of the code of today, and the task was to make each sentence true or to take it out.

## PROMISES-R01 — Installing a package raises a high alert (2026-12-28, review)

Severity: medium. Left for David. `apt-get install logcheck` makes an account for the program and puts it in `adm`, as its package says. `centinela-privileged-account-created` takes that for somebody who made an account and made it an administrator: one high alert, *New account added to a privileged group*, on an ordinary update. The install script of rsyslog does the same with its account `syslog`. Nothing said that this happens: the rule names one false positive, an administrator who makes another. The 29 lines that `useradd` and `usermod` wrote during those installations are `ubuntu-24.04-packages-auth.log`, and a test says what they raise today, to be changed with the decision ([For David to decide](#for-david-to-decide)).

## PROMISES-R02 — Ordinary forms and searches raise a high alert of SQL injection (2026-12-28, review)

Severity: medium. Left for David. A form that sends `country=Select+a+country`, or somebody who looks for `select comfort mattress`, for `student union select committee` or for `how to order by phone`, raises *SQL Injection Strings In URI*, a high alert of SigmaHQ's `web_sql_injection_in_access_logs`: the rule looks for `=select `, `order by ` and `union select` anywhere in the address. With `%20` between the words it did so before. Since S75 it also does with `+`, which is how every form of the web writes a space, because the rules see the address as the server understood it. That was right, and it was what made the attacks visible; this is what it costs. On the four web servers, six requests of each kind: `*-forms.log`, and a test that says what they raise today. `rules/sigma` is not ours to change ([For David to decide](#for-david-to-decide)).

## PROMISES-R03 — The README promised the speed of an engine of before (2026-12-28, review)

Severity: low. Fixed. "134,807 events/s on a Linux/web mix" was measured on 24 December for version 0.3.0. S75 gave more rules for a web server something to look at in each request and wrote down what that costs (S75-04), and the README, its Spanish version and DETECTION went on with the number of before. Measured here in turns, three runs each, on the same machine: 86,449 events a second with S75 and S76, and 116,924 for the code of before S75; the Windows mix did not change (19,622 and 19,873). S77 came in at the end, and with it the same measurement gave 84,140 and 19,611, which is what the three documents have now, with their day and their machine. DETECTION keeps the numbers of before as what they are. A test holds the README to what DETECTION measured, and that measurement to the rules that it was made with: with another rule it fails until somebody measures again.

## PROMISES-R04 — The captures sanitizer took an address with its port for the name of a site (2026-12-28, review)

Severity: low. Fixed. Caddy writes `"host":"10.10.0.10:8083"` when somebody asks for the site by its address. `npm run captures:sanitize` learned `10` as a host and `0.10:8083` as its domain, and from then on wrote `org02` wherever a `10` was: `Mozilla/5.org02`, `uid=org02`. A capture came out changed in places that have nothing to hide, and nothing was left unhidden. A name has a letter now, and a port is not part of it (`test/captures/sanitize.test.ts`, which failed four times without the fix).

## PROMISES-R05 — The table of correlations of DETECTION had 22 of the 24 (2026-12-28, review)

Severity: low. Fixed. `centinela-mikrotik-admin-bruteforce-success` and `centinela-mikrotik-vpn-bruteforce-success` (S66) were in ARCHITECTURE and in the report of the rules, and not in the table of DETECTION. It is the second time that this table is behind (DOCS-R08: five of nine), so a test compares it with the rules now, name, type and level.

## PROMISES-R06 — The test of the demo let two high alerts through, and the README says none (2026-12-28, review)

Severity: low. Fixed. "background traffic raises no high or critical alert" is held by two tests. The one in memory asks for none. The one through PostgreSQL asked for two at most, as the plan of S4 did, so one or two could have come back without a test failing. It gives none today, and it asks for none now.

## PROMISES-R07 — "Some 700 events of Sysmon a second" was never measured (2026-12-28, review)

Severity: low. The sentence changed. The README and SECURITY say how many events a second Fluent Bit reads on a Windows with the configuration of Ámbar. No decision and no note of a version has a measurement of it: it is worked out from the limit of Fluent Bit, which is in bytes. What was measured is the 50 of before, in the lab. There is no Windows here to measure it with, so both documents say now that the number is worked out and that nobody has measured it.

## PROMISES-R08 — Six promises had nothing that held them (2026-12-28, review)

Severity: low. Each one has a test now:

- **"at most 4 password checks at once"** (README, SECURITY). The fifth is answered `503` with `Retry-After: 1`, and no test asked for a fifth (`test/auth/password.test.ts`).
- **"The answer reports `"alertsCreated":2`"**, of the live alert of the Quick start. The test reads the lines from the README itself and sends them (`test/e2e/quick-start.test.ts`).
- **"This is all that it asks for outside of your network"** (INSTALL), and "Ámbar calls nobody by itself" (PILOT). Every file of the server and of the collector that could open a connection is written down with its row of that table, and a new one fails (`test/where-it-goes.test.ts`).
- **"They have titles and names of machines, and not the lines of the logs"** (PILOT, of the notifications). A test looks at all that a webhook gets for an alert that has a user and an address (`test/notify/notifier.test.ts`).
- **"71 alerts created", and how many of each level,** which both READMEs show as the end of `npm run demo` and DETECTION has in a table. Two reviews looked at them by hand; the test of the demo in memory compares them now (`test/detection/scenarios.test.ts`).
- **The 1,368 rules that a process of Windows meets, and the 143 of Linux** (README, DETECTION). They were true, and nothing counted them (`test/proof.test.ts`).

## The rules of Ámbar, with the real program

Of the 73 rules of Ámbar, 19 have fired here with lines that the program itself wrote, and [the table of PROOF.md](../PROOF.md#the-rules-of-ámbar-and-who-has-seen-them-fire) says which and with what. The lines of today raise sixteen of them, and the records that a tenant of Microsoft 365 sent to the lab raise two. The last one was in the repository and nobody had looked: two samples that SigmaHQ recorded from a Windows raise `centinela-win-lolbin-file-drop`.

What the programs wrote that the rules did not expect, and that they read well:

- **rsyslog folds lines that repeat.** Twenty-four wrong passwords in four connections are eight lines, four of them "message repeated 5 times". Before S75 that raised nothing, and now it is a brute force (S75-05, seen here with the real rsyslog).
- **sudo has two ways of saying no.** "user NOT in sudoers" and, for `sudo -l`, "command not allowed". Both raise the rule.
- **Four programs put somebody in a group,** `usermod -aG`, `usermod -G`, `gpasswd -a` and `adduser`, each with its own words. All four are seen.
- **A request of 40,000 characters** is cut by Caddy and Traefik where Ámbar says, and raises `centinela-web-request-cut`. nginx and Apache answer 414 and write less than the limit, so there the rule has nothing to say.

## An ordinary day

With the same programs: two people who mistype a password twice and get it right, in one connection and in three; a name that is mistyped; an administrator who signs in with a key, uses `sudo` with a typo, `su` and `passwd`; a copy of each night with cron, rsync over SSH and `sudo` without a password; nmap with its default scripts and nikto against the web servers; visits to a site, and an update of the packages.

| What | What it raised |
| --- | --- |
| The people and the administrator, 97 lines | one low alert, *Sudo authentication failure*, which is the typo |
| The copy of each night | one low alert of SigmaHQ, *Remote File Copy*, for rsync |
| Visits to the site, 64 requests on each server | nothing |
| nmap against SSH | nothing |
| nmap against each web server | two medium alerts: its user agent, and a page of source code that it asks for |
| nikto against a web server | six alerts, two of them high. It is what it is for |
| The update of the packages | **one high alert** (PROMISES-R01), one medium and two low |
| Forms and searches of the site | **high alerts** (PROMISES-R02) |

With an exception for the address of the scanner, the second nmap raised nothing, and its requests were stored as always. No line was rejected in any of it.

## What was looked at and is as it says

- **The exercise of the guide.** Ten names that the server does not have, with the commands as GUIDE writes them, raise *SSH password spraying from a single source*, with the address of whoever asked. With Fluent Bit sending, the alert was there 6 seconds after the tenth name.
- **The rehearsal of the pilot.** "In less than a minute Ámbar says it with several alerts": five alerts, one critical and two high, all within 10 seconds of `usermod`. Forty-two lines were written and forty-two events were stored.
- **A server that stops, as in an upgrade.** The server was stopped for 73 seconds while somebody tried twelve wrong passwords and then the right one. Fluent Bit kept the 43 lines and delivered them when it was back, in pieces that arrived out of order, 21 of them late. Both alerts were raised, the brute force and the sign-in after it. "Those who send logs keep them meanwhile", and a late machine keeps its windows.
- **The live alert of the Quick start,** pasted as it is: `"alertsCreated":2`, a high one and a critical one.
- **It calls nobody.** The server ran in production for 33 minutes with every connection that it opened written down (`strace`), and took events and raised alerts at its start. It connected to its database and to nothing else.
- **The tests that the documents name.** The 137 of the column "Tested in" of the threat model are there, and so are the ones that ARCHITECTURE, DESIGN, DETECTION, SECURITY and the READMEs name. The titles that DETECTION and the threat model quote are titles of tests.
- **The demo.** 203,653 events, none rejected, 71 alerts by the same levels as the README, 24 of 24 scenarios, three times.
- **The tests.** "More than 6,000 tests in more than 300 files, in some twenty minutes with two cores": more than 7,500 in more than 370 files, in 17 to 18 minutes, and 21 with the lint, the types and the build.
- **The counts of rules** in the README, its Spanish version and DETECTION, which tests already held.

## For David to decide

What was done with each of them is in [S79.md](S79.md).

- **An account that a package makes** (PROMISES-R01). Three ways. Leave it, and write it in the false positives of the rule and in the guide: an update is one alert, and an exception for that account ends it. Or take `adm` out of the groups of the high alert, and leave `sudo`, `wheel` and `root`: `adm` reads the logs and gives no root, the packages use it, and the medium alert for it stays. Or leave out the accounts that cannot sign in, which is what the packages make. The third one opens a way around: whoever makes an account chooses its shell and its number. **The second is the one that this review would take.**
- **The rule of SQL injection** (PROMISES-R02). It is of SigmaHQ, and it was already so with `%20`. Lowering its level here by default hides real injections among the rest. Not reading `+` as a space for it brings back what S75 fixed. **This review would say it in the known gaps of DETECTION and in the guide, where the first week is about exceptions, and propose to SigmaHQ a rule that asks for more than one word.** The review of what came before the next version looks for requests that raise an alert since S75 and did not before, so it may have it too.
- **`README.md` changed here** (PROMISES-R03, R07), against the rule that keeps it for three sessions. If the numbers should wait for the next version, the commits `f4b0ed13` and `4843df26` are the ones to take out, and the test of the speed with them.
- **How an exception closes the alerts that are open.** It closes them as false positives. For a scanner of the house the guide's own word is *Benign*: it happened, and it is normal here.

## What can be better, most useful first

1. **One `usermod -aG` counts as two.** It writes a line for the group and one for its shadow, and the alert says 2 for one thing that somebody did.
2. **The lab had a Windows for seven days, and what its rules raised was not written down.** Sixteen rules for Windows have only been tried with events that we wrote. The next time that a real Windows sends, a list of the rules that fired would move them to the other side of the table.
3. **The sanitizer takes a version of four numbers for an address** (`Chrome/120.0.0.0` becomes `Chrome/203.0.113.4`), and after `name=` in an address it hides the rest of the query. Both are on the safe side, and both change what a rule would see in a capture.
4. **The measurements have a day and no alarm.** The test of the speed fails when the rules change. S75 changed the speed and no rule. A number of the benchmark that does not depend on the machine, such as how many rules each event of the mix meets, would notice that too.

## What could not be shown

- **Docker Hub is not reachable from here,** so nothing ran in its containers: the installer, the copies, the collector of an installation and the proxy were not run, and what PROOF.md says of them is what their tests say. A certificate of Let's Encrypt was not asked for either.
- **No Windows, no FortiGate, no MikroTik and no tenant of Microsoft 365.** RouterOS could not be downloaded from here. The 54 rules of the table that say *no* stay so.
- **Fluent Bit was built with the parts that a file of auth.log and of a web server needs.** The journal and the event log of Windows were not sent with it.
- **Everything was in one machine.** The times of the alerts have no network in them.
- **The connections that the server opens were watched, and those of the collector, the proxy and the builds were not.**
- **Safari, and the dashboard itself:** this review used the API and the tests, and no browser.
- **Every sentence.** PROOF.md has 72 promises, of the kinds that its beginning names. The limits of SECURITY.md, how many requests and how many bytes in almost every line, were not gone through one by one, and neither was ARCHITECTURE.
