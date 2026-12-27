# Review of the documents

A session that had written none of it read the documents for people on 25 December, as whoever is about to install this or to hire who made it: both READMEs, the guide and the installation in their two languages, DETECTION, SECURITY, CAPACITY, ROADMAP and the reference of the API. Each thing that can be checked was compared with the code, with a command that was run or with a measurement. It was done on the branch `review/docs`, from `b54f260`, and S48 (`a530674`), S37 (`7e5bd51`) and S53 (`bd8b9e0`) came into `main` before it ended, so what they say was looked at too.

Only documents change here. What is wrong in the code is in [Left open](#left-open), and was not touched. A document has no test, so each finding says what it was compared with. Two files that are not documents have the prose of one: the way in of the API reference is in `scripts/api-reference/pages.ts`, and what each endpoint says of itself in `packages/shared/src/endpoints.ts`. One sentence, two rows of a table and a full stop changed there, and `npm run api:reference` wrote the pages again. In `.env.example` a comment changed.

`README.md` changes because it is what most people read and nothing else: it had numbers, limits and next steps of older versions, and it recommended a command that fails.

## DOCS-R01 — A program that did what the API said lost events (2026-12-25, review)

Severity: medium. "Any other error is of the request, and sending it again does not help," said the way in of the reference, after `429` and `503`. A `502` or a `504` are of the proxy, while the server starts again or is upgraded, and no answer at all is of the network. The collector and Fluent Bit try again with all of those; a program written with that page gives up and loses the batch. It says now what to do with each answer, and that what is sent again can be stored twice. The table of errors had neither `422`, which a search of more than twenty seconds gets (`routes/searching.ts`), nor `500`.

## DOCS-R02 — Going back a version did not work after one night (2026-12-25, review)

Severity: medium. INSTALL said `git checkout` and `restore --replace`, which brings back the newest copy. After one night that copy is of the new version, and the one of before refuses it. With a Docker that does nothing and two copies in a folder: "That copy is of a newer version of Ámbar. Bring that one first: git pull", and with `--copy <the one of before>` it goes on. It is the page that somebody opens when an upgrade went wrong. It has the four commands now, and says what it did not: what arrived after that copy is lost, and without a change in the database there is no need for a copy.

## DOCS-R03 — The copies do not have the archive, and the guide said that they have everything (2026-12-25, review)

Severity: medium. `deploy/backup.sh` takes the database, the settings and the certificates. The files of `EVENT_ARCHIVE_DIR` are not there, and neither is the list of countries. SECURITY said "Back up both" from the side of the archive, and INSTALL, from the side of the copies, "a copy of everything". Whoever restores in another machine without that folder has the days that left the database in a list and nowhere else, and the server archives no more, because the last file that it noted is missing (ARCHITECTURE §8.8).

## DOCS-R04 — Where a Windows host loses events was only in the notes of a version (2026-12-25, review)

Severity: medium. The configuration that Hosts gives reads the event log once a second with the default limit of Fluent Bit. In the lab that was some fifty events of Sysmon a second, and a burst of 830 lost 50,250 in one minute, without a line in any log. The notes of 0.2 say it. The page about hosts in SECURITY, where somebody would look, did not, and the README spoke of "three sources and none lost". Both say it now, with the three values that the lab has used since. That the configuration should have them is left open.

For the same reason SECURITY and the guide say now that an alert of Microsoft 365 can come hours late: Microsoft handed one day over between 4 and 8.5 hours after it happened.

## DOCS-R05 — A search of the guide found nothing (2026-12-25, review)

Severity: low. `host:(web-01 or web-02) -user:backup*` was one of the six examples in the guide. The language has `not` and no minus, so `-user:backup*` is looked for as text. With the demo loaded it finds 0 events, and `not user:backup*` finds 191,742. The help in the dashboard was right.

## DOCS-R06 — Five promises of the guide were larger than what happens (2026-12-25, review)

Severity: low. Each one with what the code does:

- "An alert that is about the same thing as another one does not come twice." It does when fifteen minutes go by without it, although the first one is open (`ALERT_SUPPRESSION_WINDOW_MS`, ARCHITECTURE §7).
- What waits in the notifications "is neither lost nor repeated". It is sent twice when the server stops between sending and writing it down, on purpose (ARCHITECTURE §7.4).
- "Everything that Health says raises an alert too, so there is no need to go and look." Nothing raises one for alerts that the database does not take, nor for a connector that cannot read, whose alert is the one of a silent host, a day later.
- The evidence of a case "takes every event". It takes a hundred of each alert, which is what an alert keeps.
- An exception "says how many of the last alerts it would have left out". One that counts more than a hundred events is not in that number, because nobody can look at the others (`db/exception-reach.ts`). With the demo loaded, an exception for the address of both alerts of a rule says one of two: the other has 600 events.

The guide said too how to upgrade without `git pull`, and called `ambar accounts` without what it needs.

## DOCS-R07 — SECURITY and the README described the limits of an older version (2026-12-25, review)

Severity: low. In each case something changed and one of the places that speak of it did not:

- **The lockout.** "Five failures lock the address." Since S32 five lock it for that account and twenty for all, and signing in clears the first count only. SECURITY said both things, in two of its sections. Measured with a server: five tries as one account and then `429`, the right password of another account goes in, and after twenty in all it does not.
- **Who can ask without a session.** What S40 put under `/api/auth/login/` was not in the table.
- **What production refuses.** A `METRICS_TOKEN` of less than 32 characters was not in the list, and the README asked for an administrator in the configuration, which `SETUP_CODE` has made optional since S43.
- **What the audit log has.** The list lacked the threat lists (S27), the inventory (S28), passkeys, providers and sessions (S40), and keys and secrets (S41). It has all the actions of `AUDIT_ACTIONS` now, by subject, with the one of S37.
- **How many tokens there can be.** "At most 50", and S48, which came while this was being written, made them a thousand.
- **What each role does.** Cases, actions, the inventory and the notifications were not there.
- **Expressions in the rules.** "One that is accepted can still take some seconds." That was RE2. With the engine of S30c the largest that is accepted takes some thirty milliseconds by design, and the largest one tried here took eleven with 8,192 characters.

## DOCS-R08 — DETECTION counted the rules of before (2026-12-25, review)

Severity: low. 3,090 rules, and 3,094 load; 18 of Ámbar, and there are 22. Its table of correlations had five of the nine. It said that the four rules of SigmaHQ for Microsoft 365 are not here, and they came in S31. Of the Linux rules, those that cannot see their parent process were nine, and S31 made them seventeen. The demo has eleven logs and not eight.

## DOCS-R09 — The installation did not say what nobody has tried (2026-12-25, review)

Severity: low. S43-13 says that the installer has not run with the images of Docker Hub nor with a certificate of Let's Encrypt. Whoever installs it read neither that nor that no version has the installer yet, so that a clone brings `main`. It is in the first lines now. When somebody has tried both, that paragraph goes.

`ambar check` works "as somebody who opens it from another computer would see it", said the page. It connects to 127.0.0.1 whatever the name says (`check_https`), so it sees neither the DNS nor a firewall. It "asks four questions": between three and five. And the English page did not say that `AMBAR_LANGUAGE` chooses the language.

Where Ámbar goes outside of the network was in five sections of SECURITY and nowhere whole. It is a table in the installation now, taken from every place of the server that opens a connection. Nothing in the code asks for new versions or tells anybody how it is used, and the table says that too.

## DOCS-R10 — The README was of an earlier month (2026-12-25, review)

Severity: low. Besides what R01, R04 and R07 say: 4,595 tests in 242 files, and there were 6,143 in 308 before S48 and S37; "WebKit was reviewed", with the design that S50 replaced; six rules without a playbook, and there are three; three commands, and there are four; and as next steps, things that are in `main` already. The recording is of version 0.3, and says so, because the menu has six pages more; it says too that its hosts were marked by hand, which only `docs/screenshots/README.md` did, because whoever runs the demo sees that panel empty. The table of the repository had neither `deploy/` nor the guides.

`npm run demo -- --reset` was recommended and fails ([Left open](#left-open)). The README says how to begin again with two commands that work, before and after that is repaired.

It says two new things of itself: that no organization uses it yet, and that nobody from outside has reviewed its security. Whoever reads "one command installs it in an organization" would suppose the contrary.

## DOCS-R11 — The roadmap did not say what is built (2026-12-25, review)

Severity: low. It had the end of phases 1 and 2 and nothing about the other four, of which twenty-two sessions are done. Each phase says now what of it is built and since which version, and what is not. The gates spoke of 19 scenarios, and there are 24.

## DOCS-R12 — The guide left out what a first use needs (2026-12-25, review)

Severity: low. Found by using the dashboard with the data of the demo, and compared with the code:

- It named the four decisions of an alert in one table, and not that three of them are only kept with **Close alert**. Choosing one and pressing **Acknowledge** sends the status alone (`TriagePanel.tsx`).
- It did not say to open a case with an attack before closing its alert. A closed alert does not count in the risk, its page does not offer to open a case, and no case brings it (`alertsNear`).
- `ip:` is the address where an event came from. Whoever looks for the address that a machine connected to finds nothing with it, and it is `destination.ip:`.
- It did not say to send a test to a new destination, nor that an alert of Health can take an hour.

## DOCS-R13 — "The whole Sigma correlation specification" was more than there is (2026-12-26, review)

Severity: low. The README said it, and DETECTION said that Centinela implements it. The [comparison with pySigma](second-engine-review.md) found two things of the specification that are not there, and both were tried again here, with its schema and its example. A correlation over another one has to group by fields that the inner one has too, and the example of `temporal_ordered` does not, so Ámbar lists it as unsupported (`correlation:group-by`). And `generate` is at the top of the rule in the schema: there Ámbar ignores it without a word, while DETECTION promises that nothing is half-evaluated in silence. Both documents say so now, and that a group tells `Admin` from `admin`. The notes of 0.3 have the same sentence, and are left as they were published.

## What was looked at and is as it says

- **What anybody can count again.** 3,061 of 3,063 rules, 476 of 493 regression events, 11,914 of 11,932 test events and 94 of 94, by running each command. None of the generated reports changed.
- **The lint.** On the 29 files that the twelve pull requests of its table changed, as they were before each one, it flags 28, and one condition afterwards. On SigmaHQ's folders at `53b90df6` and at `7e5653f4` it finds what the table says and nothing else.
- **What is told about SigmaHQ.** The three pull requests of this project are merged there, with eight rules in all.
- **The speed.** Three runs of the benchmark gave a median of 141,963 and 22,694 events a second, with the same candidates that DETECTION publishes. Six days of seven hosts were 69,036 events a day and 1.06 GB per million before their days end, as CAPACITY says.
- **The demo.** 205,084 events, none rejected, 71 alerts by the same levels and 24 of 24 scenarios, in 26 seconds. The live alert of the README gives its two alerts, and the exercise of the guide gives its one.
- **The hosts of S48.** The table of machines comes out of its measurements again, and `npm run soak`, run as CAPACITY writes it with 70 hosts for four minutes, sent 2,311 events and found the same stored, with a median of 7.0 ms a request. The only thing changed there is that the lab is two machines and not a handful.
- **The days counted once of S53.** With eight days of seven hosts the Overview of seven days took 39 ms, and CAPACITY says 40.
- **The summary of S37.** With a service made for this, on the demo's worst case: without `AI_URL` there is none; what arrives is what was shown, letter by letter, with only the model and the messages; no name is in it; another SHA-256 is refused and sends nothing; a key reads the draft and cannot ask; the twenty-first of an hour waits; and the audit log has each one.
- **What production refuses, the ways of the command line and the requests of the API reference**, each run as it is written.
- **More than a thousand links between documents and to their sections:** none is broken. Every file, script, variable and button that the documents name exists.
- **The two languages** say the same, section by section, in the README, the guide and the installation.

What could not be checked here is in the same terms as before: the images of Docker Hub, Let's Encrypt, DB-IP, Slack, Teams, Telegram, Google and Microsoft, the commands for Windows and macOS, browsers other than Chromium, and the ninety days of 35 hosts, which need a disk and a day.

## Left open

In the code, found while reading the documents:

- **`npm run demo -- --reset` fails since migration 025.** `scripts/demo.ts` empties six tables in one `TRUNCATE`, and `case_tasks` and `action_runs` point at one of them, so PostgreSQL refuses it: "cannot truncate a table referenced in a foreign key constraint". Nothing is lost, and nothing is replaced. Naming the two tables repairs it. No test runs that option. **Resolved** with S54 (`74e6a47`).
- **The Windows configuration of a host reads too slowly for a burst** (DOCS-R04). `shippers/fluent-bit.ts` could write the three values of the lab. **Resolved** in [S54-13](S54.md).
- **The number of an exception can be lower than what it does** (DOCS-R06), and the page does not say so. **Resolved** in [S54-10](S54.md).
- **Two things of Health raise no alert** (DOCS-R06). A connector that cannot read could have the monitor that a destination has. Alerts that the database does not take cannot raise one in the same database. **Resolved** in [S58-04](S58.md), for the connector.
- **A complete run of the tests can end with an error although every test passes.** It happened in one of the four of this review. When it ends, `test/upgrade/upgrade.test.ts` closes its pool and drops its database `WITH (FORCE)`. `pool.end()` does not wait until PostgreSQL has closed each connection, and one that is still open gets an error that the pool of that test hands to nobody, so Vitest exits with 1. With two connections held for 60 ms it happens 20 times out of 20, and never with `pool.on('error', () => undefined)`, which is what the server does with its own (`db/pool.ts`). **Resolved** with S54 (`c95c8f8`).
- **Three helps in the command line are of before.** `capacity` says 150 MB a day for seven hosts, and it is about 70 since S19b; `ingest` names three of the ten sources that it takes; `ambar help` says four questions. **Resolved** with S54 (`9a651a2`).
- **`generate` at the top of a correlation is ignored in silence** (DOCS-R13). Reading it there too, or refusing the rule, are the ways out. **Resolved** in [S57-01](S57.md): it is read in both places.
- **An alert does not name the address that a machine connected to** (`detection/candidates.ts` takes the one where the event came from). In the demo's worst alert the only address is the machine's own, so the filter of Alerts, Risk, the case, its report and what an AI is told of it do not have the one of whoever controls it. The README says it under its known gaps until it is repaired. **Resolved** in [S54-03](S54.md).
- **The Compose file of the root does not give the server `AI_URL`, `AI_MODEL` nor `AI_KEY`.** Whoever tries the summary with the Quick start writes them in `.env` and nothing happens. The one of the installation gives all. **Resolved** with S54 (`9a651a2`).

In the documents, for whoever decides:

- **What Ámbar is.** The README calls it a learning project, and the roadmap aims at being the best choice for small organizations. Both can be true at different moments, and a stranger reads them on the same day.
- **What the installation clones.** `main` is what nobody has released. When a version has the installer, the guide should clone its tag.
- **The table of PLAN and D-007** are David's: the table ends in S52 without S32 to S48 nor S53, and D-007 says that the expressions run on `re2-wasm`.
