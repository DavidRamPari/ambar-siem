# What is new, before it goes out: review

A session that wrote none of this code reviewed what `main` has and 0.4.3 does not: the rules of the web on what a web server writes (S75), the line that rsyslog folds (S75-05), the two fixes that came after the unseen review (R10 and R11, #128), the server that looks at itself (S74), and what is uploaded from the dashboard (S71 to S73). It began on `main` at `6ccc0abc` and took `main` in again at `824d0c09` and at `c38a596b`. S76 and S77 came into `main` while it worked: they are merged here and the tests pass with them, and they were not reviewed. Each file of `docs/decisions/` was read as a list of claims and none as proof. Every suspicion became a failing test or a measurement before any code changed; what could not be shown is at the end, apart. Nothing was added that the product did not do: each change is a fix with its regression test, in a commit of its own.

The first part is what goes out first, and it is whole here: R01 to R06 and what follows them. The second part, about what is uploaded, is at the end as far as it got.

What was asked of the web rules was tried against the programs themselves, as Ubuntu 24.04 has them and with nothing changed that is not said: nginx 1.24.0, Apache 2.4.58, Caddy 2.6.2 and 2.10.0, and Traefik 3.8.3 with its log as text and as JSON, each in front of PHP-FPM 8.3.6 with a page that puts what it is asked into a query for MariaDB 10.11.14 or PostgreSQL 16, as a careless application does. A request counts as an attack that was written in another way only when the database gave the row that it asked for. The folded line was tried with OpenSSH 9.6p1 and rsyslog 8.2312.0.

Files touched. Inside the reviewed sessions' paths: in `packages/server/src/`, `watch/hands.ts`, `watch/index.ts`, `db/set-aside.ts`, `pipeline/types.ts`, `pipeline/orchestrator.ts`, `parsers/web/address.ts` and `detection/mapping.ts`; and the tests beside them, `test/watch/watch.test.ts`, `test/watch/stuck-server.ts` and `test/detection/web-rules.test.ts`, with three new ones, `test/parsers/web/address.test.ts`, `test/detection/hunt-web.test.ts` and `test/parsers/odd-characters.test.ts`. Outside them: `docs/ARCHITECTURE.md` (§5.10 and §7.9).

R01 to R03 were in `main`, in no version that was released, and whoever has a token of ingest could use the first. They were pushed to this branch with their fixes before David was told, and a thing of that kind is to be told first: he was told right after, and nothing of the kind was pushed again without it.

## BEFORE-NEXT-R01 — Many slow lines were taken for one that never ends (2026-12-28, review)

Fixed in `f75a2689`. Severity: high. In `main` since #126 and in no released version. The server says that it goes on once a second, from a timer (S74). The loop that reads a delivery and the one that gives events to the rules never give the timer a turn, so a thousand lines or events that each take a moment looked the same as one that never ends. After sixty seconds the server wrote down the one that it had in its hands, which had done nothing wrong, and ended itself.

Shown with the server itself and its rules, the limit at ten seconds: two deliveries of 700 events of Sysmon of the same second, each with a command line of 32,000 characters (22 MB a delivery, 4 MB compressed), were answered `200` and stored. When they were released to the rules the server ended itself, and so it did after each of the four starts that followed (48, 20, 18 and 18 seconds), with the 1,400 events read back each time, four events set aside that were as any other and no alert. The rules take 10.4 ms for an event with such a command line (0.3 ms with one of 200 characters), so sixty seconds are some 5,800 of them, 190 MB, and a token brings 5 GB in a day. Nobody needs a token for it: a machine that is watched and writes that many long command lines does the same.

Now each line that is read and each event that is given to the rules says that the server goes on. With the same two deliveries the server answers nothing for some fifteen seconds and then goes on: nothing is set aside, and the 351 alerts that those events raise are there. Test: `test/watch/watch.test.ts` ("takes many that each take a while for what they are"), with lines and with events that take a while and are sent to a server of its own.

## BEFORE-NEXT-R02 — The line of an event that left the rules stuck came in again (2026-12-28, review)

Fixed in `f2126d3d`. Severity: medium. When the rules never end with an event, the event is set aside by its id and is not given to them again after the start. But a collector that got no answer sends its delivery again, and the same line is a new event with a new id. It was stored and left the rules stuck three times, and the third time closed the whole log for an hour, as S74 does with three of the same log: every other line of that log was refused meanwhile.

Now what such an event said is kept with it (its log, its machine, its time and its line), and a line that says the same is refused once, as `set aside`, when it comes again. The log stays open. Test: "refuses the line of that event when it is sent again" and "knows what an event said, and not one that only looks like it". A line that has no time of its own, whose time is the one of its delivery, is not known again in this way.

## BEFORE-NEXT-R03 — Three such events did not close the log that brought them (2026-12-28, review)

Fixed in `8739e1a8`. Severity: low. "Three of the same log in an hour close that log" went by the machine that the event names, and a line of syslog names its own, which is not always the one that delivers it. Three events that left the rules stuck, each naming another machine, closed nothing, and the fourth delivery came in. Now an event that is set aside is counted for the log that brought it. Test: "closes the log that brought three such events, whatever machine they name".

## BEFORE-NEXT-R04 — A comment of SQL that is not `/**/` hid an injection (2026-12-28, review)

Fixed in `45113891`. Severity: medium. S75 reads a blank or a comment of SQL as one space, and says that any tool that attacks has an option for them. It read one kind of comment. Each of these got the row that it asked for, behind the four servers, and raised nothing:

- **A comment of a line in the place of a space,** which is what `space2hash`, `space2dash` and `space2mysqldash` of sqlmap write: `UNION%23x%0aSELECT`, `UNION--%0aSELECT`, `UNION--+x%0aSELECT` (MariaDB, and the last two PostgreSQL too).
- **A comment that MariaDB runs:** `UNION/*M!50000 SELECT*/`. Only `/*!` was known.
- **A comment in another one,** for PostgreSQL: `UNION/*a/*b*/c*/SELECT`.
- **In the path,** for an application that takes what it is asked from there: `/producto.php/2%09UNION%09SELECT...`, and the same with `/**/` and with `%23x%0a`.
- **A parameter before it that opens a comment and never closes it:** `x=/*&id=2%09UNION%09SELECT...`. What was read as a comment went on to the end of the query, so the only reading that has a space for a tab had nothing of the attack in it. With `&y=*/` after it the same. This one made a request unseen that S75 did see without the `x=/*`.

Of 117 requests that were sent to the six logs, 10 raised their alert in 0.4.3 in every one of them, 54 with S75 and 105 now. Of the twelve that are left, six are other words and not another way of writing a space, and two are the limit of this reading (the second and the third thing to decide, below). Three carry what they ask for in a body or in a cookie, which no access log has, and one has a `+` for a space in the path, which only the page of this lab reads so.

Now comments are read from left to right as a database reads them, and what opens first is the comment (`parsers/web/address.ts`, ARCHITECTURE §5.10). One that never closes is none. Each parameter is read by itself, and then the whole query, because an application can put two of them in one: `id=2 UNION/*&cat=*/SELECT...` got its row too. One that opens in another has a second reading, as PostgreSQL and SQL Server take it. A comment of a line is `-- ` and the rest of its line with no quote in it, or `--` or `#` with a word or nothing before the end of the line: with more than that it is left alone, because `2--(0)UNION` is arithmetic for MySQL and `#` is a sign for PostgreSQL, and what one of them runs would be out of sight for being a comment to the other. The path is read in the same way. Every control character is a blank, as SQL Server has it.

What it costs: nothing for a request as a site gets them, 45 µs in all the rules before and after. For an address of 8,000 characters made for it, between 0.4 and 1.0 ms now, and between 0.2 and 1.5 ms with S75; at 32,000 characters, 1.6 to 3.9 ms now and 0.7 to 6.2 ms with S75, and it grows with the length alone. What was read once is not read again for the next step, which is why the worst ones take less than they did. S75-04 says that an address has six readings at most; one that is made for it has sixteen now.

Tests: `test/detection/web-rules.test.ts`, where every attack of the guides is written with each of thirteen blanks and comments, with a parameter before it that opens a comment, and each request above is there as it was sent; `test/parsers/web/address.test.ts`, with the readings themselves and what must not be taken for a comment; `test/detection/hunt-web.test.ts`, where a rule that runs over what is stored finds what it found live.

## BEFORE-NEXT-R05 — A rule that says how an address ends was blind to a query after it (2026-12-28, review)

Fixed in `5c417378`. Severity: medium. Six rules of SigmaHQ for a web server say how `cs-uri-query` ends, or all that it is, and for five of them that is the path: F5 iControl (CVE-2022-1388), vSphere (CVE-2021-21972), Citrix (CVE-2019-19781), Zimbra (CVE-2022-27925) and the scan for short names of IIS. Since S75 that field is what comes after the `?` and the whole address. `POST /mgmt/tm/util/bash?x=1` is neither, and the four servers pass it on as they do without the `?x=1`.

Now the path alone is one of the values too, when something is asked after it. Test: "is seen all the same: a query after the path", for every rule, and "is seen with a query after it" for three of them by name.

## BEFORE-NEXT-R06 — The way out of a folder was read in the path and not in a parameter (2026-12-28, review)

Fixed in `9b86498c`. Severity: low. A path is read without `//`, `/./` and `/x/../`, and what a parameter says was not. `file=..//..//..//etc//passwd`, `file=.././.././../etc/passwd` and `file=../a/../../b/../../etc/passwd` open the same file as `file=../../../etc/passwd`: PHP 8.3 gave `/etc/passwd` for each, with no folder `a` nor `b` there, since it takes them out before it asks the system. _Path Traversal Exploitation Attempts_ saw the plain one. Of the 167 requests of a real scanner that try to leave the folder (Acunetix, in a public log), 36 raised an alert in 0.4.3, 58 with S75 and 81 now.

Now the query has one bar for `//` and `/./`, and a reading more without `x/../`. The one with it stays: _Wazuh RCE_ (CVE-2021-26814) looks for `etc/lists/../../../../..`, which is a path written so.

The session that brought this into `main` read it again first, and found the shape that takes the square of its length: a long value, and then a folder that is gone into and left, many times. `x=AAAA…/b/../b/..` was looked at from its end once for each folder, 124 ms for a request of 30,000 characters where the slowest of the others takes 8, and Caddy and Traefik take addresses of a megabyte. It is looked at once now, when it goes or when it stays for good. The two ways of reading say the same for 400,000 addresses made of the pieces that matter here. The test counts the characters that are looked at one by one, for every shape in its table, and asks that an address twice as long takes about twice as many (`test/parsers/web/address.test.ts`).

## What was looked at and is as it says

- **More than half of the rules were blind, and 85 of 89 match now (S75-01, S75-02).** The test that says so runs each example of each guide as the four servers write it. The six that match nothing or in part are the ones that it names.
- **Real sites raise what they raised (S75-04).** 61,462 lines of two public sites raise one kind of alert, the one for many pages that are not there, in 0.4.3, with S75 and with these fixes.
- **What a search for the words of SQL raises.** 81 requests as people and their programs send them, with the words and the signs that the rules look for, through the six logs: 11 raised an alert in 0.4.3, 21 with S75 and the same 21 now. The ten that S75 added are searches as `q=order+by+price` and `q=union+all+select+example`, where a `+` is the space that it is. The rule of SigmaHQ says it of itself ("User searches in search boxes"); see what is for David to decide.
- **A long address takes what its length says,** in a delivery, in a rule over what is stored and on the page of an alert: 3 ms at most for the panel of an alert with an address of 32,000 characters.
- **A rule over what is stored finds what it found live,** also for an address longer than the 8,192 characters that have no copy to search in (S75-06): 26 requests, written in every way that is read now.
- **A folded line counts for what it says, once (S75-05).** With OpenSSH and rsyslog as Ubuntu has them: 24 wrong passwords in four connections were 24 for the rule and two alerts, and 14 in connections of two, three and six tries, with an account that is there and one that is not, were 14 and one alert. rsyslog folds from the third line that is the same; two are two lines. The lines of PAM that come with them (`authentication failure`, `PAM 5 more authentication failures`) are other things for the rules and add nothing. Only the parser writes the number, from what rsyslog wrote before what the program said, and a number in a field of another log counts for nothing: it has to be a number, and no other parser makes one under that name. Whoever can write in the log of the machine can write such a line, as they can write ten lines.
- **A character that ends a line for a regular expression (R10, R12) hides nothing in the other logs.** What was done for auth.log and for nginx and Apache was asked of the journal, Sysmon, Windows, Sysmon for Linux, FortiGate, Caddy, Traefik, Microsoft 365 and MikroTik: wherever two letters leave a line what it was, so does each of thirteen such characters, in 206,421 tries. Nothing had to change, and the test stays (`test/parsers/odd-characters.test.ts`). Where a line does change is in what the program writes itself: the marks of XML, the topics, the service and the address of a router, the name of the machine in a line of syslog.
- **The server that looks at itself (S74).** It starts in 2.2 seconds with its 3,136 rules. What it had received is read back after it ends itself (`restored: true, buffered: 1400`). It counts its own seconds: the process was stopped for 35 seconds with the limit at ten and went on when it was let, with nothing set aside. A copy of the database or a slow disk leave the timer its turn.

## For David to decide

What was done with each of them is in [S79.md](S79.md).

**1. The panel of an alert shows what an address says, and does not say that it is a reading.** For `file=../a/../../b/../../etc/passwd` it says `cs-uri-query (url.original in the log) contains ../../../etc/` and shows `file=../../../etc/passwd`, which is not in the log. For a rule that looks for words in the line it says "The log line" and shows the line and, after it, each reading, with the words marked in a reading. S75-03 says that the panel "shows the text that it matched", and it does. Whoever writes a report from it would quote a request that nobody sent.

- _Say it on the panel_: a mark in the reason when what is shown is a reading, and a few words beside it, "as it is read; the log has it written in another way". It is a field more in the answer of the API and a text in two languages. It is the one that the reviewer would choose.
- _Say it in the guide_ of the dashboard, where the panel is explained.
- _Leave it._

**2. The words that real tools use and the rules do not have.** Of the 453 requests of Acunetix and Netsparker that try an SQL injection, in a public log, 44 raise an alert, before S75 and now. The rest ask the database to wait (`waitfor delay`, `pg_sleep(`, `sleep(`, `benchmark(`) or compare (`OR 1=1`), and the rule of SigmaHQ has none of those words, nor `UNION(SELECT`, `UNION DISTINCT SELECT` and `UNION ALL(SELECT`, which got their row here. No reading changes that: they are other words.

- _A rule of Ámbar's own with those words_, as there is one for the pages that are not there. The reviewer would choose it, and S77 chose against a second list for another matter: it is David's call.
- _Offer them to SigmaHQ_, which is slower and helps everybody.
- _Leave it_: these rules are a net and not a wall.

**3. How far the reading of SQL goes.** Two things are still unseen that MariaDB ran: a text of SQL that has the opening of a comment in it, before a comment that has another opening in it (`'/*'='/*' UNION/*a/*b*/SELECT`), and a `#` with more than a word after it. To see them the reading would have to know where a text of SQL begins and ends, for each way in which an application can put what it is given into its query, and for each database. That is what a library as libinjection does. The reviewer would leave it and keep it written down (ARCHITECTURE §5.10 and the test): whoever writes that is studying this code.

**4. A search for the words of SQL is an alert of level high.** It was so in 0.4.3 for `q=order%20by%20phone`, and since S75 it is so for a `+` too. An exception for the address of the search of a site (§5.9) is what there is for it. The other way is to lower that rule for the sites that have a search box, which only their owner knows.

## What can be better, most useful first

1. **Give the rules what is released in pieces.** With R01 fixed the server does not end itself, and it still answers nothing while it evaluates all that is released at once: fifteen seconds for 1,400 heavy events, and up to 100,000 events can wait. A turn for the rest every few hundred would keep the dashboard and the deliveries answered.
2. **Say in the README what S74 needs.** The server ends itself with a signal and somebody has to start it again. `deploy/compose.yml` has `init: true` and `restart: unless-stopped`; the `docker-compose.yml` of the repository has no `restart`, and "Running it on your own server" names neither. `SECURITY.md` does.
3. **Every word of a rule in the same reading.** With `|all`, the words have to be in one value. One of them written so that only the reading without comments has it, and another so that only the first reading has it, is not matched. No request that was tried needed it.
4. **The panel of a correlation could say how many it counted.** It says what the rule asks for ("10 or more") and shows the four lines that there are. The guide of the rule explains it. A chart of failed sign-ins counts a folded line once.
5. **Reading an escape costs a buffer each time.** Most of the time of an address made of escapes goes there: half a millisecond for each pass over 8,000 characters.
6. **`test/parsers/deformed.test.ts` passes only from the root of the repository,** where `npm test` runs it: it looks for `rules` in the folder that it is run from.

## What could not be shown

- **SQL Server, Oracle and SQLite.** What is said of them is what their manuals say. The databases that answered are MariaDB and PostgreSQL.
- **IIS,** and a server on Windows.
- **PHP behind nginx, Apache and Traefik for R06.** The page that opens a file was behind Caddy. The other three hand the query to the application as it came, which a page that says what it got showed for each request.
- **Traefik over HTTP/2.** The requests went over HTTP/1.1.
- **A MikroTik.** Its manual says that the name of an account has letters, digits and `*`, `_`, `.`, `@`, so none of the characters of R10 can be in whoever changes something. How a name with a space is sent is what S66 left open.
- **Fluent Bit.** It was not built. Lines were given to the parsers and to the rules as they are in the logs.
- **Docker Hub is not reached from the machine,** so no program came from an image.
- **Other versions.** Each program is the one named above.

## The second part, as far as it got

It is written below this line as it is done.
