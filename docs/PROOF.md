# What Ámbar says of itself, and what holds it to that

Ámbar says many things of itself: in the README, in the guides and on its screens. Thirteen findings of the reviews were sentences that had stopped being true. This page puts the promises that somebody could check next to what would notice, and [a test](../packages/server/test/proof.test.ts) fails when the two part: when a sentence that is quoted here leaves its document, when a test that is named here leaves its file, or when a rule of Ámbar is not in the table at the end.

There are three kinds of proof:

- **test**: a test that fails when the sentence stops being true. The path is under `packages/`.
- **measured**: a number, with the day on which it was measured. It is true of that day, of that code and of that machine.
- **tried**: something done with the real program, with the day. It says that it worked once.

What nobody has tried is [said apart](#what-nobody-has-tried), and the documents say so too.

The promises here are of the kinds that matter most to whoever is about to trust it: what it finds, what is not lost, what leaves the network, how long things take, who gets in, and how it is looked after. [SECURITY](SECURITY.md) has a limit in almost every line, how many requests and how many bytes, and those are not gone through here one by one.

## What it finds

| It says | Where | What holds it to that |
| --- | --- | --- |
| “detect **24/24 scenarios**” | [README](../README.md) | test: `server/test/detection/scenarios.test.ts`, “detects every ground-truth scenario with each expected rule”<br>test: `server/test/e2e/detection.test.ts`, “detects every ground-truth scenario with each expected rule”<br>measured 2026-12-28: `npm run demo` three times, 204,052 events, none rejected, 72 alerts (4 critical, 31 high, 28 medium, 7 low, 2 informational), 24 of 24 |
| “alerts by level: critical 4, high 31, medium 28, low 7, informational 2” | [README](../README.md) | test: `server/test/detection/scenarios.test.ts`, “raises as many alerts of each level as the documents say” |
| “background traffic raises **no high or critical alert**” | [README](../README.md) | test: `server/test/detection/scenarios.test.ts`, “raises no high or critical alert from background traffic alone”<br>test: `server/test/e2e/detection.test.ts`, “raises no high or critical alert from background traffic” |
| “It runs 3,061 of the 3,063 vendored SigmaHQ rules” | [README](../README.md) | test: `server/test/detection/repository-rules.test.ts`, “%s has what the reports count, and how many logs are read” |
| “reports any rule that uses them as unsupported” | [README](../README.md) | test: `server/test/detection/repository-rules.test.ts`, “every skipped rule appears in the report with its reason” |
| “**479 of 493 events match, 457 of 457 files pass**” | [README](../README.md) | test: `server/test/detection/regression-folders.test.ts`, “the committed docs/rules-report.md shows these results” |
| “**11,914 of 11,932 fixtures pass (99.8%)**” | [README](../README.md) | test: `server/test/content/fixtures.test.ts`, “every fixture not listed as a known failure passes” |
| “Every vendored SigmaHQ rule but three, and every Ámbar rule, has an investigation playbook in English and Spanish” | [README](../README.md) | test: `server/test/content/fixtures.test.ts`, “every rule of its own has a guide” |
| “Every alert, rule page and playbook shows the rule's author, a link to the rule and the license.” | [README](../README.md) | test: `server/test/detection/repository-rules.test.ts`, “carry author, rule link and DRL 1.1 license” |
| “`npm test` fails on any new finding” | [README](../README.md) | test: `server/test/detection/cli.test.ts`, “passes on the repository rules: every finding is in the baseline” |
| “Rule regexes run on an engine of Ámbar's own, in a time that depends only on the length of the text.” | [README](../README.md) | test: `server/test/detection/regex.test.ts`, “is the same for any text, so nobody can write a line that keeps the server busy”<br>test: `server/test/detection/modifiers.test.ts`, “runs in linear time on a classic ReDoS pattern” |
| “Then there is an alert in **Alerts**, *SSH password spraying from a single source*, with the address of your computer.” | [GUIDE](GUIDE.md) | test: `server/test/detection/real-programs.test.ts`, “ten names that the server does not have, as the guide says, are a password spraying”<br>tried 2026-12-28: the ten commands of the guide against OpenSSH 9.6p1, with Fluent Bit 5.2.2 sending: the alert was there 6 seconds after the tenth |
| “In less than a minute Ámbar says it with several alerts.” | [PILOT](PILOT.md) | test: `server/test/detection/real-programs.test.ts`, “the rehearsal of the pilot says it with several alerts”<br>tried 2026-12-28: OpenSSH 9.6p1, sudo 1.9.15p5, `useradd` and `usermod` 4.13, Fluent Bit 5.2.2: five alerts, all within 10 seconds of `usermod` |
| “The answer reports `"alertsCreated":2`: the brute force (high) and the successful sign-in after it (critical) pop up as notifications.” | [README](../README.md) | test: `server/test/e2e/quick-start.test.ts`, “says what the answer reports: two alerts, the brute force and the sign-in after it” |
| “a member of staff who mistypes a password twice and then signs in never fires it” | [DETECTION](DETECTION.md) | test: `server/test/detection/correlation.test.ts`, “does not fire after two failures and a success (a staff typo)”<br>test: `server/test/detection/real-programs.test.ts`, “two wrong passwords and then the right one are not a brute force that got in” |
| “An address of a list that only tries passwords or looks at a web page raises none” | [DETECTION](DETECTION.md) | test: `server/test/detection/real-programs.test.ts`, “raises an alert for the sign-in that worked, and none for the twelve that failed” |
| “the first one counts them, as long as no more than fifteen minutes go by between one and the next” | [GUIDE](GUIDE.md) | test: `server/test/db/alert-sink.test.ts`, “creates a new alert after the suppression window” |
| “so it gives the matches that it would have given live” | [DETECTION](DETECTION.md) | test: `server/test/detection/hunt.test.ts`, “gives what it gave live, whatever the rule” |
| “What is new in a list is looked for in what is stored too.” | [GUIDE](GUIDE.md) | test: `server/test/indicators/look-back.test.ts`, “is looked for in everything that an event can have it in” |
| “The events are kept and counted as always, whatever is left out.” | [GUIDE](GUIDE.md) | test: `server/test/routes/exceptions.test.ts`, “leaves out what it says from then on, and counts it”<br>tried 2026-12-28: nmap 7.94 against nginx 1.24.0 raised two alerts; with an exception for its address it raised none, and its 41 requests were stored |
| “The prefilter only skips rules that cannot match.” | [DETECTION](DETECTION.md) | test: `server/test/detection/repository-rules.test.ts`, “gives the same candidates as exhaustive evaluation on the %s” |

## What is not lost

| It says | Where | What holds it to that |
| --- | --- | --- |
| “if nothing arrives late, the alerts are exactly those of evaluating the same events in order” | [DETECTION](DETECTION.md) | test: `server/test/pipeline/live-order.test.ts`, “the reference run does not depend on the order the streams are delivered in” |
| “**A clean restart changes nothing.**” | [DETECTION](DETECTION.md) | test: `server/test/db/live-detection.test.ts`, “clean stop in the middle of a window: the alert still fires, with all ten events” |
| “**A crash loses nothing.**” | [DETECTION](DETECTION.md) | test: `server/test/db/live-detection.test.ts`, “crash after the checkpoint: what was stored since is evaluated again, the command line is not” |
| “**A failed alert write is not lost**” | [DETECTION](DETECTION.md) | test: `server/test/pipeline/alert-write.test.ts`, “fails once: every alert of the run without failures exists, none doubled” |
| “An event dated more than a day ahead of its receive time (`MAX_FUTURE_SKEW_SECONDS`) is rejected” | [DETECTION](DETECTION.md) | test: `server/test/pipeline/future-timestamps.test.ts`, “same group: an event dated years ahead is rejected and the alert still fires” |
| “a late machine keeps its windows from one request to the next” | [DETECTION](DETECTION.md) | test: `server/test/pipeline/late-hosts.test.ts`, “clock %s behind (ack=%s): ten failures, one per request, still raise the alert” |
| “Those who send logs keep them meanwhile.” | [INSTALL](INSTALL.md) | tried 2026-12-28: the server stopped for 73 seconds during twelve wrong passwords and a right one; Fluent Bit 5.2.2 delivered its 43 lines when it was back, out of order, and both alerts were raised<br>test: `collector/test/collector.test.ts`, “keeps messages while the server is down and sends them once, in order, when it returns” |
| “seven days of real events in which nothing that the two machines sent was missing” | [README](../README.md) | measured 2026-12-15: a home lab, from 9 to 15 December, 257,636 events counted each night at their source and in the database ([notes of 0.2](releases/0.2.0.md#checked-with-real-data)) |
| “Events never fill the disk” | [README](../README.md) | test: `server/test/health/room.test.ts`, “no event is taken, whoever sends it, and those who send are told when to come back” |
| “what is there already is not stored twice, and nobody is sent notices of what is old” | [GUIDE](GUIDE.md) | test: `server/test/ingest/old-logs.test.ts`, “is there once, and its rules do not count it twice”<br>test: `server/test/ingest/old-logs.test.ts`, “is nobody else when it is of long ago, and everybody when it is of now” |
| “It started again by itself and does not read that line any more.” | [GUIDE](GUIDE.md) | test: `server/test/watch/watch.test.ts`, “ends, and starts again without the line that it could not read” |
| “What is written there meanwhile waits and comes in then, so it is seen late.” | [GUIDE](GUIDE.md) | test: `server/test/watch/watch.test.ts`, “loses nothing of a delivery that has three of them, and takes it an hour later”<br>tried 2026-12-29: Fluent Bit 5.2.2 with the file that the panel makes, and a server of the lab in which a marked line of nginx never ends and the hour is three minutes. Of fifteen lines the three were left out and twelve came in, four of them written while the log was closed; what the same machine wrote of SSH came in as always |
| “Then it brings it back in a database of its own, which goes away, and counts every table.” | [INSTALL](INSTALL.md) | test: `server/test/deploy/backup.test.ts`, “takes a copy with everything, tries to bring it back and says how it went”<br>test: `server/test/deploy/backup.test.ts`, “does not say that a copy is good when it comes back with less” |
| “**They stay for 14 days,** one of each day.” | [INSTALL](INSTALL.md) | test: `server/test/deploy/backup.test.ts`, “keeps one of each day, and every file that one of them has” |
| “When it is not mounted, the copy says so instead of writing in the empty folder that is left.” | [INSTALL](INSTALL.md) | test: `server/test/deploy/backup.test.ts`, “says that the folder is not the one of before, as when its disk is not mounted” |
| “When it changes the database it takes a copy before, and without a good one it does not go on” | [INSTALL](INSTALL.md) | test: `server/test/deploy/ambar.test.ts`, “takes one before a version that changes the database, and stops without it” |
| “What waits because a service did not answer is sent later, however long that takes.” | [GUIDE](GUIDE.md) | test: `server/test/notify/notifier.test.ts`, “gets everything once when it is back, and nothing is lost or repeated” |
| “so an entry that somebody changes or takes away by hand is found” | [README](../README.md) | test: `server/test/records/records.test.ts`, “shows when they make its link too, because they do not have the key” |

## What leaves your network

| It says | Where | What holds it to that |
| --- | --- | --- |
| “Ámbar asks nobody whether there is a new version, tells nobody how it is used, and the dashboard asks only its own server.” | [INSTALL](INSTALL.md) | test: `server/test/where-it-goes.test.ts`, “goes out only from the files that are written down, each with its row of "Where it goes"”<br>test: `web/test/csp.test.ts`, “allows only same-origin files and nothing inline”<br>tried 2026-12-28: the server in production for 33 minutes, with every connection that it opened written down: its database, and nothing else |
| “Nothing that you do not ask for.” | [PILOT](PILOT.md) | test: `server/test/where-it-goes.test.ts`, “has in docs/INSTALL.md every row that a file is here for, and says that this is all” |
| “They have titles and names of machines, and not the lines of the logs” | [PILOT](PILOT.md) | test: `server/test/notify/notifier.test.ts`, “say the level, the rule, the host and when, and neither who nor from where” |
| “the summary of a case written by an AI, which comes turned off” | [PILOT](PILOT.md) | test: `server/test/routes/case-summary.test.ts`, “is not there where nobody said with which service” |
| “First the page shows all that is going to be sent, with a label in the place of each name.” | [GUIDE](GUIDE.md) | test: `server/test/routes/case-summary.test.ts`, “shows all that would be sent, with a label for each name”<br>test: `server/test/routes/case-summary.test.ts`, “sends what was seen and nothing else, and leaves the answer in the case” |
| “It asks a firewall to block an address only after a person approves it” | [README](../README.md) | test: `server/test/response/responder.test.ts`, “sends nothing until somebody approves it, and then sends it once” |
| “nothing that you do here leaves your browser” | [the screen of the demo](../packages/web/src/i18n/en.json) | test: `web/test/online-demo.test.tsx`, “answers what the page asks of the API without any server” |
| “What arrives from another address is dropped.” | [INSTALL](INSTALL.md) | test: `collector/test/managed.test.ts`, “takes nothing from an address that is of no device” |

## How long, and how much

| It says | Where | What holds it to that |
| --- | --- | --- |
| “it evaluates **71,357 events/s** on a Linux/web mix and **18,095 events/s** on Windows process creation” | [README](../README.md) | measured 2026-12-29: `npm run bench -- --events 200000`, the median of three runs, 2 vCPU Intel Xeon @ 2.10 GHz, Node.js 22.24.0 ([DETECTION](DETECTION.md#benchmark))<br>test: `server/test/proof.test.ts`, “the speed of the README is the one that docs/DETECTION.md measured, with the rules of today” |
| “about 6,300 events/s through PostgreSQL” | [README](../README.md) | measured 2026-12-28: `npm run demo` three times on the same machine: 6,144, 6,273 and 6,334 |
| “more than 6,000 tests in more than 300 files” | [README](../README.md) | measured 2026-12-28: `npm test` in a new clone with two cores: more than 7,500 tests in more than 370 files, in 17 to 18 minutes |
| “A million events take 0.95 GB with their indexes.” | [README](../README.md) | measured 2026-12-25: thirty days of seven hosts, 2,074,697 events ([CAPACITY](CAPACITY.md#days-counted-once-s53)) |
| “looking for a word, a value or an address takes less than a tenth of a second” | [README](../README.md) | measured 2026-12-24: 31 million events in a container with two cores and 3 GB, on a laptop of 2019 ([CAPACITY](CAPACITY.md#ninety-days-of-35-hosts-s18)) |
| “It is enough for a hundred machines that send their logs.” | [INSTALL](INSTALL.md) | measured 2026-12-25: 994 hosts sent for a quarter of an hour on two cores, and ninety days of 35 hosts were searched with less than that machine; a hundred is worked out from both ([CAPACITY](CAPACITY.md#what-machine-to-ask-for)) |
| “what was running stops only for some seconds” | [INSTALL](INSTALL.md) | tried 2026-12-25: `apply` with another version stopped the dashboard for 7 seconds ([S43-13](decisions/S43.md)) |
| “Every ten million events take some minutes.” | [INSTALL](INSTALL.md) | measured 2026-12-25: about seven minutes ([S45](decisions/S45.md)) |
| “in the lab, one day, up to eight and a half hours” | [GUIDE](GUIDE.md) | measured 2026-12-13: Microsoft delivered the records of that day between 4 and 8.5 hours late ([notes of 0.2](releases/0.2.0.md#checked-with-real-data)) |
| “Live alerts come up to 10 seconds after their events, which is the window.” | [DETECTION](DETECTION.md) | tried 2026-12-28: 6 and 10 seconds after the line was written, of which up to 5 are of Fluent Bit, which sends every 5 |

## Who gets in

| It says | Where | What holds it to that |
| --- | --- | --- |
| “15 minutes of waiting for an address that fails 5 times as one account or 20 times as any” | [README](../README.md) | test: `server/test/auth/login.test.ts`, “locks a client out after 5 failures, even for the right password”<br>test: `server/test/auth/accounts.test.ts`, “do not let one guess the password of another by signing in with their own” |
| “at most 4 password checks at once” | [README](../README.md) | test: `server/test/auth/password.test.ts`, “are four, and the fifth is told to come back in a second” |
| “a double-submit token bound to the session” | [README](../README.md) | test: `server/test/auth/csrf.test.ts`, “refuses another session's CSRF token, even when cookie and header agree” |
| “`X-Forwarded-For` is believed only from the proxies `TRUST_PROXY` names, and `TRUST_PROXY=true` is refused” | [README](../README.md) | test: `server/test/security/rate-limit.test.ts`, “uses the forwarded client address only from a trusted proxy”<br>test: `server/test/config.test.ts`, “rejects TRUST_PROXY=%s” |
| “the server refuses to start, naming the variable but never its value” | [README](../README.md) | test: `server/test/auth/startup.test.ts`, “exits with the missing variables named, and no secret values” |
| “a `401` for every protected route” | [README](../README.md) | test: `server/test/auth/protected-routes.test.ts`, “$label answers 401 without a session” |
| “is rendered as text only (`dangerouslySetInnerHTML` is banned by a lint rule)” | [README](../README.md) | test: `web/test/lint-ban.test.ts`, “rejects the JSX attribute and the createElement prop”<br>test: `web/test/auth.test.tsx`, “lists the audit log as text, with hostile values left inert” |
| “it is shown once, at creation, and only its SHA-256 is stored” | [SECURITY](SECURITY.md) | test: `server/test/auth/tokens.test.ts`, “creates a token whose secret is shown once and only its hash is stored” |
| “a stolen token then writes only for that host” | [SECURITY](SECURITY.md) | test: `server/test/routes/hosts.test.ts`, “gives a token that writes for its own host, not for one whose name extends it (S14-R08)” |
| “Nothing is done until somebody approves it, and it can be asked that it is not the same person.” | [GUIDE](GUIDE.md) | test: `server/test/routes/response.test.ts`, “are asked for by one person, approved by another, and only then sent” |
| “The command never takes the password from its arguments, needs at least 12 characters and refuses the development password.” | [README](../README.md) | test: `server/test/auth/hash-password.test.ts`, “never takes the password as an argument”<br>test: `server/test/auth/hash-password.test.ts`, “refuses %s” |

## Installing it, and looking after it

| It says | Where | What holds it to that |
| --- | --- | --- |
| “It has been tried from nothing to the first alert, but not with the images of Docker Hub nor with a certificate of Let's Encrypt” | [INSTALL](INSTALL.md) | tried 2026-12-25: with real containers, from the installer to the alert of fifteen lines of a host ([S43-13](decisions/S43.md)) |
| “It speaks Spanish when the machine is in Spanish.” | [INSTALL](INSTALL.md) | test: `server/test/deploy/ambar.test.ts`, “speaks the language of whoever runs it” |
| “`sudo ./deploy/ambar syslog off` turns it off and closes the port.” | [INSTALL](INSTALL.md) | test: `server/test/deploy/ambar.test.ts`, “is turned off, and nothing listens any more” |
| “Nearly everything that it says there raises an alert too, after an hour at most” | [GUIDE](GUIDE.md) | test: `server/test/monitors/own-signs.test.ts`, “wait until each one has lasted long enough” |
| “A host that stops sending raises the `centinela-host-silent` alert after its limit” | [SECURITY](SECURITY.md) | test: `server/test/monitors/host-silent.test.ts`, “raises for a silent host that has no alert for this silence yet” |
| “Its key is not valid any more, it leaves the list, and nobody is told that it does not send.” | [GUIDE](GUIDE.md) | test: `server/test/monitors/host-silent.test.ts`, “never raises for one that was retired, nor when it is added again until it stops (S67)” |

The [threat model](THREAT_MODEL.md) has its own column, “Tested in”, with the test of each of its rows. The same test that holds this page looks at every test that the documents name, there and anywhere else, and fails when one is not there.

## What nobody has tried

These are said in the documents as what they are. A sentence comes back to the tables above on the day that somebody tries it.

- **An installation with the images of Docker Hub, or with a certificate of Let's Encrypt.** [INSTALL](INSTALL.md) says so. Docker Hub cannot be reached from where this page was written.
- **How many events of Sysmon a second Fluent Bit reads on a Windows.** “some 700” is worked out from its limit, which is in bytes. [SECURITY](SECURITY.md#hosts-and-their-fluent-bit-configuration) and the README say that nobody has measured it.
- **An organization.** “none uses it yet”, says the README, and “nobody from outside has reviewed its security”.
- **Safari itself**, which the README says too.
- **31 of the 77 rules of Ámbar with what their program or device writes.** The table below says which.

## The rules of Ámbar, and who has seen them fire

Many rules of SigmaHQ come with events that a Windows wrote. A rule of Ámbar comes with events that we wrote, from what the manual of each program says. This table answers one question for each of the 77: has it fired with a line that the program itself wrote?

**yes** has a test with those lines: [`real-programs.test.ts`](../packages/server/test/detection/real-programs.test.ts), which reads what OpenSSH 9.6p1, sudo 1.9.15p5, `useradd`, `usermod` and `gpasswd` 4.13, nginx 1.24.0, Apache 2.4.58, Caddy 2.10.2 and Traefik 3.8.3 wrote on 28 December 2026, what a tenant of Microsoft 365 sent to the lab, the events that SigmaHQ recorded from a Windows, those of a Windows Server 2025 while an administrator came in by SSH twice (S82), and those that somebody else recorded of a Windows that was given wrong passwords by SSH (S83) of a domain that was attacked (S85) and of tenants of Microsoft 365, a FortiGate and two MikroTik (S88). **no** has only been tried with lines that we wrote.

| Rule | Level | Seen | With |
| --- | --- | --- | --- |
| `centinela-ssh-auth-failure` | low | yes | OpenSSH 9.6p1, and the one of a Windows |
| `centinela-ssh-auth-success` | informational | yes | OpenSSH 9.6p1 |
| `centinela-ssh-unknown-user` | low | yes | OpenSSH 9.6p1, and the one of a Windows |
| `centinela-ssh-bruteforce` | high | yes | OpenSSH 9.6p1, also with the lines that rsyslog 8.2312 folds into one |
| `centinela-ssh-bruteforce-success` | critical | yes | OpenSSH 9.6p1 |
| `centinela-ssh-password-spraying` | high | yes | OpenSSH 9.6p1 |
| `centinela-ssh-password-spraying-success` | critical | yes | OpenSSH 9.6p1 |
| `centinela-sudo-auth-failure` | low | yes | sudo 1.9.15p5 |
| `centinela-sudo-user-not-in-sudoers` | medium | yes | sudo 1.9.15p5 |
| `centinela-user-created` | low | yes | `useradd` 4.13 |
| `centinela-user-added-to-privileged-group` | medium | yes | `usermod`, `gpasswd` and `adduser` |
| `centinela-user-added-to-adm-group` | medium | yes | `usermod`, `gpasswd` and `adduser`, and the package of logcheck |
| `centinela-privileged-account-created` | high | yes | `useradd` and `usermod` 4.13 |
| `centinela-web-not-found` | informational | yes | nginx, Apache, Caddy and Traefik |
| `centinela-web-scanning-burst` | medium | yes | nginx, Apache, Caddy and Traefik |
| `centinela-web-request-cut` | medium | yes | Caddy and Traefik. nginx and Apache answer 414 and write less than the limit |
| `centinela-web-sql-injection-probe` | medium | yes | nginx and Apache, asked by curl |
| `centinela-threat-indicator-sign-in` | high | yes | OpenSSH 9.6p1, with its address in a list |
| `centinela-m365-signin-success` | informational | yes | a tenant of Microsoft 365, December 2026 |
| `centinela-m365-signin-failure` | low | yes | a tenant of Microsoft 365, December 2026 |
| `centinela-win-lolbin-file-drop` | medium | yes | Sysmon on a Windows, in two samples of SigmaHQ |
| `centinela-win-logon-success` | informational | yes | Windows Server 2025, whose OpenSSH let an administrator in |
| `centinela-win-logon-failure` | low | yes | wrong passwords given by SSH to a Windows, recorded by somebody else (S83) |
| `centinela-win-logon-failure-local` | low | yes | the same, which have no address |
| `centinela-win-logon-failure-ssh` | low | yes | the same |
| `centinela-win-ntlm-failure` | low | yes | the same, for an account that is not there |
| `centinela-win-audit-log-cleared` | high | yes | the same Windows, whose log was cleared before |
| `centinela-win-kerberos-failure` | low | yes | a domain controller, recorded by somebody else (S85) |
| `centinela-win-kerberos-success` | informational | yes | the same |
| `centinela-win-kerberos-bruteforce` | high | yes | the same, with 54 passwords for one account |
| `centinela-win-password-spraying` | high | yes | the same, with one password for 51 names |
| `centinela-win-local-admin-group-member-added` | medium | yes | a server of that domain |
| `centinela-win-logon-failure-remote` | low | yes | another one, whose Remote Desktop let nobody in |
| `centinela-threat-indicator-connection` | high | yes | the events that SigmaHQ recorded from a Windows, with a list that has the address where a script went (S88) |
| `centinela-threat-indicator-domain` | high | yes | the same, with the name above the one that AnyDesk asked for |
| `centinela-threat-indicator-file` | critical | yes | the same, with the hash of a copy of NetExec |
| `centinela-m365-password-failure` | low | yes | tenants of Microsoft 365 that Splunk's team attacked between 2020 and 2024, and recorded (S88) |
| `centinela-m365-bruteforce` | high | yes | the same, with 17 passwords for one account |
| `centinela-m365-bruteforce-success` | high | yes | the same, whose next one was right |
| `centinela-m365-password-spraying` | high | yes | the same, with one password for 28 accounts |
| `centinela-m365-mfa-removed` | high | yes | the same, when an administrator turns it off. How Microsoft writes that somebody deletes a method has not been seen |
| `centinela-m365-admin-role-granted` | high | yes | the same |
| `centinela-m365-mail-forwarding-external` | high | yes | the same, with rules of the mailbox |
| `centinela-fortigate-vpn-login-failure` | low | yes | a FortiGate whose VPN was tried, from the tests of CrowdSec (S88) |
| `centinela-vpn-password-spraying` | high | yes | the same, with nine names in fourteen seconds |
| `centinela-mikrotik-admin-login-failure` | low | yes | a MikroTik, from the same place |
| `centinela-win-lolbin-network-connection` | medium | no | it fires with five logs of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), which are not in the tests (S85) |
| `centinela-win-bruteforce` | high | no | it fires with the passwords guessed by SMB that [DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) recorded, which are not in the tests (S85) |
| `centinela-win-bruteforce-success` | critical | no | nobody recorded it, that we know |
| `centinela-win-password-spraying-no-address` | high | no | |
| `centinela-win-kerberos-bruteforce-success` | critical | no | |
| `centinela-win-ssh-bruteforce-no-address` | medium | no | the recorded passwords by SSH are five at a time, and it takes ten |
| `centinela-fortigate-admin-login-failure` | low | no | it fires with lines of FortiOS 6.2 to 7.4 in the tests of [Elastic](https://github.com/elastic/integrations), whose licence keeps them out of these (S88) |
| `centinela-fortigate-admin-login-success` | informational | no | the same |
| `centinela-fortigate-admin-login-from-internet` | high | no | the same |
| `centinela-fortigate-vpn-login-success` | informational | no | the same |
| `centinela-fortigate-config-downloaded` | medium | no | the form of its manual (S64) |
| `centinela-firewall-admin-bruteforce` | high | no | |
| `centinela-firewall-admin-bruteforce-success` | critical | no | |
| `centinela-vpn-bruteforce` | high | no | |
| `centinela-vpn-bruteforce-success` | high | no | |
| `centinela-vpn-password-spraying-success` | critical | no | |
| `centinela-vpn-password-spraying-distributed` | medium | no | |
| `centinela-mikrotik-admin-login-success` | informational | no | no router of our own: its manual, and lines that administrators published after the attacks of 2018 and 2026 (S66) |
| `centinela-mikrotik-admin-login-from-internet` | high | no | |
| `centinela-mikrotik-dns-changed` | medium | no | |
| `centinela-mikrotik-flagged` | high | no | |
| `centinela-mikrotik-script-scheduled` | medium | no | |
| `centinela-mikrotik-ssh-bypass` | critical | no | |
| `centinela-mikrotik-ssh-bypass-attempt` | medium | no | |
| `centinela-mikrotik-user-added` | medium | no | |
| `centinela-mikrotik-vpn-login-failure` | low | no | |
| `centinela-mikrotik-vpn-login-success` | informational | no | |
| `centinela-mikrotik-way-in-opened` | medium | no | |
| `centinela-mikrotik-admin-bruteforce-success` | critical | no | |
| `centinela-mikrotik-vpn-bruteforce-success` | high | no | |
| `centinela-mikrotik-log-changed` | medium | no | it fires with a line of RouterOS 7.5 in the tests of [fail2ban](https://github.com/fail2ban/fail2ban), whose licence keeps it out of these (S88) |

An empty cell is as the one above it.

What an ordinary day of those programs raises, which is the other half of the question, is in the same test and in [the review](decisions/promises-review.md): two wrong passwords and the right one, a mistyped name, an administrator, a copy of each night, a scanner of the house and an update of the packages.
