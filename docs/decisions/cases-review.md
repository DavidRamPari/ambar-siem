# Review of the cases, the lists, the risk and what the screen shows

A session that had written none of it read S27 (the lists of indicators), S28 (the risk and the inventory), S33 (the cases) and the dashboard on 25 and 26 December, on the branch `review/cases`. Each suspicion became a test that failed, or a measurement, before any code changed. Nothing was added that the product did not do.

The reading had five things beside it. A program in which two people and the alert sink work on the same case at once, and which then compares the case with what each of them was told. A real Chrome in front of a server to which alerts keep arriving. 321 alerts whose users, hosts, addresses and command lines are what somebody hostile would write: HTML, links, letters that are read backwards, characters that are not seen, names that look like the ones of Ámbar, words of 250 letters, `__proto__`, and the marks of the translations. And an nginx 1.24 and an Apache 2.4.58 as Ubuntu installs them, to see what they really write for a request. The demo was built and visited as a host of files serves it.

The first three findings are not in the code that this review was asked to read. They came from the question of what whoever writes the lines can do so that an alert is not seen, and David was told of them before they were on the branch.

## CASES-R01 — A null character in its query hid a web request (2026-12-25, review)

Severity: high. A request to a watched web server with `%00` in its query was never evaluated. The parser decodes the query to show it (`url.query_decoded`), PostgreSQL takes no text with U+0000, and a line that the database refuses is rejected whole (S16-R09). Through the ingest API, a line of sqlmap gave one event and its alert; the same line with `%00` at the end of its query gave `accepted 0, rejected 1` and nothing else. nginx answers 200 to such a request and logs the `%00` as it came, so whoever sends the request decides that it is not there. It is as old as the access logs (S1).

The other sources were tried with a null character in their fields (Sysmon as JSON, the journal with fields of text and of bytes, FortiGate) and keep their events.

`decodeQuery` now gives U+FFFD in its place, and `buildEvent` does the same for the host, the user, the message and every field of every parser, so the next one cannot give the database what it refuses. Tests: `test/ingest/web-kept.test.ts`, "a null character in its query"; `test/parsers/web-access.test.ts`, "a request with a null character in its query"; `test/parsers/common.test.ts`, "leaves no null character in an event, wherever a parser found one".

## CASES-R02 — A user with a space in it hid a web request (2026-12-25, review)

Severity: high. nginx logs the user of the `Authorization: Basic` header of every request, also where nothing asks for a password, and escapes neither a space nor a bracket in it. `curl -u 'a b:x'` leaves `198.51.100.7 - a b [25/Oct/2026:14:03:12 -0500] "GET ...`, which has one word more than the three that the parser took before the time. The line was `not an access log line`, and a rejected line is never evaluated. Seen with the real nginx, with requests of sqlmap that raise an alert when they have no user: the ones with a user of `a b`, of one space, of `a"b [c] d` and of letters with accents and a space were rejected, and `x [25/Dec/2026` was an `invalid timestamp`. Apache 2.4.58 writes the user only where a location asks for a password, with its spaces and also when the answer is 401, so there it hid every try.

The user is now all that there is between the identity and the time, and the time is the first text between brackets that has the quote of the request right after it. A user cannot have that in it: both servers escape a quote, and a user ends at its first colon, so it has no time. Each pattern is tried once, from where the one before ended. A line with an address where the identity is, as in Apache's `vhost_combined`, is refused as before. Tests: `test/parsers/web-access.test.ts`, "the user of a request, which is whatever its client wrote" (six users, what is still refused, and how long it takes); `test/ingest/web-kept.test.ts`.

## CASES-R03 — A web request whose line was too long was rejected whole (2026-12-25, review)

Severity: high. It is S15-R01 in another parser. A line is read up to 65,536 characters, and what was left of an access log line after the cut was not one. Whoever sends a request chooses how long its line is: nginx with its default buffers answered 200 to a request whose address, referer and user agent were of bytes that it escapes with four characters each, and wrote a line of 94,885.

Such a line is now read up to the cut and marked `log.flags: truncated`, as an event of Sysmon for Linux is: the fields that arrived whole, in their order, and what there is of the text that the cut fell in. A status and a size count only when they are whole, since half a number is another number, and a request without a status has `outcome: unknown`. A line that was not cut is read as before. Tests: `test/parsers/web-access.test.ts`, "a line longer than a line may be" (the line of nginx, the cut at each place after the address, the cut in the request, and how long it takes); `test/ingest/web-kept.test.ts`, as text and as a shipper sends it.

## CASES-R04 — The lists stood still while alerts kept arriving (2026-12-25, review)

Severity: medium. Each change that the server announces made the dashboard ask again for what depends on the alerts, and asking again ends the request that is on its way. When changes came faster than the server answers, no request ever ended: the alerts, the cases, the counts, the matrix, the rules and the risk showed what they had when the attack began, and caught up when it stopped. In Chrome, with an answer that takes 600 ms and an alert every 250 ms for twenty seconds: 79 requests begun, 78 ended by the next one, none answered, and no new row. That is the moment for which the live list exists.

`LiveUpdates` now asks once, waits for the answers, and asks once more if something changed meanwhile, with 400 ms between two rounds. With the same load: 19 requests, 19 answers, and rows from the first second. Tests: `packages/web/test/live.test.tsx`, "goes on showing what arrives while alerts keep arriving" and "asks once more after the last change of many".

## CASES-R05 — The look-back did not see Sysmon for Linux when it came through the journal (2026-12-25, review)

Severity: medium. When a list brings something new, the stored events are compared with it, so that the past gives what the live comparison would have given. The look-back read only the sources that it had in a list of its own, and `journald` was not in it, although the events of Sysmon for Linux that come through the journal have addresses, names and hashes, and the live comparison marks them. What a list brought was looked for in the stored events of the other sources that have such values, and not in those.

The list is now `SOURCES_WITH_VALUES`, with `journald`, and a test goes over one event of each kind that the parsers give: a source whose events have something to compare has to be in it. Tests: `test/indicators/look-back.test.ts`, "the events of every source".

## CASES-R06 — What was past its date and came back was not looked for (2026-12-25, review)

Severity: medium. A list that was not brought for longer than its days is not compared with what arrives, as it should. When it was brought again with the same indicators, when somebody gave it more days, or when a newer file gave another date to an indicator that was past its own, nothing looked at the events of the time in between: the live comparison had skipped them, and the look-back thought that it had seen them. Whatever arrived while a feed was down was never compared with it.

The three now make the list be looked for again. ARCHITECTURE.md §8.12 says so. Tests: `test/indicators/look-back.test.ts`, "what was past its date and comes back"; `test/routes/indicators.test.ts`, "does not compare with what is past its date".

## CASES-R07 — What was done in a case was dated before its turn came (2026-12-25, review)

Severity: low. Whatever changes a case waits for whoever is in it, and the time of the change was read before waiting. Of two things done to a case at the same moment, the second could be dated before the first, and a case could say that it was last changed before its last entry. With two people and the sink in one case, the program found entries out of the order of their times, and finds none after the change. Nothing was lost nor given to another person.

The time is now read once the case is taken, and the one at which a case is opened once its number is. Test: `test/routes/cases.test.ts`, "dates what is done when it is done, after whoever was in the case before".

## CASES-R08 — A name with `%2F` in it opened the page of another one (2026-12-26, review)

Severity: low. The name of a user or of a host is whatever a log said, and the address of its page had it encoded once. The router reads `%2F` as a slash in what it has already decoded, so the link of the user `a%2Fb` in an alert opened the page of `a/b`: a name that nobody has seen, with no alerts and no points. Seen in Chrome with the user `a%2Fb%00%0a`, whose page had the title `a/b%00%0a`.

The name is now encoded twice in the address, and the page takes the second encoding off. Test: `packages/web/test/risk.test.tsx`, "is the page of the name of its link, whatever an address would read in it".

## CASES-R09 — A file of the inventory could stop the server for four minutes (2026-12-26, review)

Severity: low, because it takes an analyst, or a file that an analyst is given. The reader of the inventory looked at the whole cell at each quote, to see whether a quoted cell began there. A file whose cells have many quotes after some text took the square of its length: 12 seconds for 400,000 characters, through the API and only to look at what it would change, and 253 seconds for the two million that the API takes. Node does one thing at a time, so `/api/health` did not answer in those 12 seconds, and nothing was received nor evaluated. The test that guards against this had four shapes of file, and this was a fifth.

Whether the cell is still blank is now kept as the cell grows. The two million characters take less than half a second, and 60,000 small files made of quotes, separators and spaces are read as before. Test: `test/context/inventory-file.test.ts`, "takes no longer for quotes inside of a cell that has something before them".

## What was looked at and is as it says

- **Two people in one case.** Six runs of 60 to 150 rounds in which two analysts change the title, comment, add and remove alerts, close and reopen, while the sink raises and folds alerts of the same case: no error of the server and no deadlock, no comment, title or closing lost or given to the other person, numbers without gaps, each alert in one case at most, and as many entries as lines in the audit log.
- **A list that is badly written.** 400 files with pieces cut, repeated and out of place, and the hard ones by hand: none was an error of the server, and the slowest took 48 ms. A link with `javascript:` is dropped.
- **A list that is cut on its way.** Ten uploads ended halfway: nothing was left waiting, the list was as before, and the next upload worked.
- **A huge list.** 600,000 names took 17.4 s, and the slowest of the other requests meanwhile took 141 ms.
- **Events that say a date to come.** They count from when they arrived.
- **What the screen does with hostile text.** With the 321 alerts, at 1440 and at 390 pixels: no page is wider than its window, no page gives an error, nothing is shown as HTML, and the translations take `{{count}}` and `$t(...)` as text. What it does with letters that are read backwards is in "Left open".
- **A list with the addresses that everybody uses.** The private ones are refused when the file is read, and the page says which lines. With a public one that twelve machines had talked to 12,000 times, the look-back stopped at 10,000 events in four seconds, the list says that it finds too much, there is one alert for each machine, and the other requests took 23 ms at most meanwhile. Three addresses from which 1,196 events had come, nearly all of them web requests and failed sign-ins, marked those events and raised one alert, for the one sign-in that worked, as the rules say.
- **Where the links of an alert go.** With a user that is a link, the only ones that leave Ámbar are those of the rule: ATT&CK, SigmaHQ and its license.
- **English, a phone and the keyboard alone.** The twenty pages in English at 390 pixels have no page wider than its window and no error. With the keyboard alone, in English: alerts are chosen and opened with the arrows and Enter, a case is opened from them, commented, closed and opened again, and a list is added. A panel takes the focus when it opens, keeps it, and gives it back with Escape.
- **The demo.** Built with `npm run demo:online` and served as files, in both languages: its nineteen pages have no error and none is wider than its window, it asks nothing of any other host, the three accounts get in with any password and see different menus, and an alert, a case and a list can be worked on. An address that is not the first page answers 404 with the page, as S51 says, and what a visitor did is gone when the page is loaded again.
- **How long the risk takes.** With 300,000 closed alerts and 1,000 open ones the page of the risk takes 75 ms, and 1.2 s with 20,000 open ones.

## Left open

- **An alert of events that say an older date gives no points and is in no list.** The risk counts an alert whole for a day, half for a week and a quarter for a month from the last time that it was seen, and the lists go by that time too. It is what its events say, and events can say an old date: a shipper that delivers after days without a connection, a host with a wrong clock, or somebody who writes the date. Thirteen lines of SSH dated forty days ago raised two alerts, one of them critical: its host had no points and was not in the page of the risk, and the alerts were not in the last 24 hours nor in the last 30 days, the menu did not count them and the Overview did not ask for attention. Counting from when the alert was raised, when that is later, gave the host 120 points. It was on this branch and was taken out: it changes what Ámbar says of the data of a version that is published, as `test/upgrade` found with the database of 0.3.0, where every alert was raised after its events. Which clock says when an alert counts is for David to decide, for the risk and for the lists at once. Both need a time of the server for the last match of an alert, and so a column, an index and a migration. **Resolved** in [S55-01](S55.md): an alert counts from when its rule matched, by the clock of the server, in the risk and in the lists.
- **What the look-back finds is an alert that no list shows.** It is the same problem without anybody hostile. A sign-in that worked 45 days ago, from an address that a list brought today: the look-back found it and raised its alert, high and new, dated 45 days ago. It is not in the last 24 hours, nor in the last 7 or 30 days, which is the longest that the page offers, and its host has no points. The page of the list says that one event had something of it, and has no link to the event nor to the alert. The look-back goes as far back as there are events. **Resolved** in [S55-01](S55.md): the alert is in the list of today, which says when it was found and when it happened. There is still no link from the list.
- **The look-back skips an event that is already marked.** An event carries one mark. When a list brings the hash of a file for an event that was marked for its address, the live comparison would have chosen the file and raised a critical alert, and the look-back raises nothing. **Resolved** in [S55-03](S55.md).
- **Closing a case closes the alerts that joined it after the page was read.** Whoever closes it has not seen them. The page says how many it closes and is told when the case changes, so it is the time between the change and the click, or longer while the live connection is down. **Resolved** in [S55-02](S55.md).
- **An alert names a hundred users, the first ones, and does not say that there were more.** Whoever tries passwords chooses the order. Of 130 names from one address, the alerts of the spray and of the brute force had the first hundred, which nobody uses. The 101st was an account that is known: the filter by user does not find those alerts for it, and they add nothing to its risk, while each of the hundred has 80 points. **Resolved** in [S55-05](S55.md): those that the inventory knows are kept first, and the alert says that there were more.
- **A line that the shipper finds too long does not arrive.** The configuration of Fluent Bit that Ámbar gives has `skip_long_lines: on` and no `buffer_max_size`, which is 32 KB unless it is said. nginx wrote 31,683 characters for a request with one header of 7,900 quotes, and the 94,885 of CASES-R03 with three. What Fluent Bit does with them was not measured: there is none in the machine of this review. **Resolved** in [S54-13](S54.md): 256 KB.
- **Letters that are read backwards, and characters that are not seen, are shown as their writer wants.** A user whose name is `factura`, the character U+202E and `fdp.exe` is shown as `facturaexe.pdf` in the alert, in its events and in the page of its risk, and its command line is shown in another order than it was written. The alert of the rule that looks for that character shows the name that it warns about. A host whose name is U+202E and `tsoh` is shown as `host`, and one called `ws-0142` with U+200B after it is a second `ws-0142` in the list of the risk, with its own points. How to show them is a decision about every page. **Resolved** in [S55-04](S55.md).
- **A line that is rejected leaves no trace that an analyst sees.** The three first findings are of one kind, and there will be a fourth. **Resolved** in [S59](S59.md).

## What could be better

In the order of how much they would help.

1. A line that is rejected could leave something that an analyst sees: a count for each host and source in Health, or an alert. Each way to have a line rejected is a place to hide. **Done** in [S59](S59.md).
2. A list that finds too much is still compared with what arrives. The page could say so, and say how many events a list would mark before it is brought. **Done** in [S61](S61.md) in another way: the page says which of its entries finds them.
3. The page of the risk takes 1.2 s with 20,000 open alerts.
4. A link of a list with a user before its host (`https://ambar.local@evil.example/x`) is kept as it is. **Done** in [S61](S61.md).
5. A date of expiry that is not a date means no expiry, and nothing says so. **Done** in [S61](S61.md).
6. After a comment, a closing or a new case the focus is on nothing. The next Tab goes on from where it was, and a screen reader says nothing of what happened. **Done** in [S61](S61.md), for every button.
7. A name that is `.` or `..` has no link to its page.

## What was not checked

- **Fluent Bit**, as said above, and **Docker**: Docker Hub is not allowed in the machine of the review.
- **S37**, the summary of a case that an AI writes, and the numbers of a month (#92) came to `main` while this was being done. The branch has them, and nobody read them here.

Outside the code that it was asked to read, the review changed `parsers/common.ts`, `parsers/web-access.ts`, `parsers/sysmon-linux/index.ts`, `db/cases.ts`, `db/indicators.ts` and `db/indicator-events.ts`, and ARCHITECTURE.md §4.2 and §8.12.
