# Version 0.4.4, before it is published: review

A session that wrote none of this code reviews `release/0.4.4` at `88075dc7`, which is `main` as it will be published and still says 0.4.3 inside. It works on `review/version-0.4.4`. Each file of `docs/decisions/` is read as a list of claims and none as proof. Every suspicion becomes a failing test or a measurement before any code changes; what cannot be shown is at the end, apart. Nothing is added that the product did not do: each change is a fix with its regression test, in a commit of its own.

**This page is being written while the review goes on.** What is below is done and pushed. What is still to do is in "Where the review is", which goes away when it ends.

## Where the review is

Done: the rules of Windows on recorded events (part 1 of the assignment), the reader of event logs, the same attack with another method and long lines (S77), and of what the two reviews left to decide (S79) the rule for whoever tries first, the page of an alert and the quotes of a log.

To do: the turn of the server (S79-05), the first day (S78), old logs beside the live ones (S80), what takes the square of its length (S81), the fixes of the two reviews, the upgrade from 0.4.3, the first installation, a week of use, and what it costs.

## VERSION-R01 — An empty log said that one of its events could not be read (2026-12-29, review)

Fixed in `2d95f502`. Severity: medium. The fix of BEFORE-NEXT-R08 gives a line for each event that a chunk says it has and that is not reached. A chunk that Windows has not used has no number for its first event nor for its last, both are `0xFFFFFFFFFFFFFFFF`, and the two being the same was read as one event. So a log with nothing in it was told as a log with one event that could not be read. The page did not know which log it was and, whichever was chosen, the server refused its only line and the page said that none of its first lines was of that log.

Most of the logs of a machine are empty. Of the 1,166 logs of the four machines that SigmaHQ tries its rules against ([evtx-baseline](https://github.com/NextronSystems/evtx-baseline): a Windows 7, a Windows 10, a Windows 11 and a Windows Server 2022), 807 said so. Whoever uploads the folder of logs of a machine got that for two files of every three.

Now a chunk that says no number has no events. With the same logs, the reader gives the 2,953,205 events that another program reads of them and two lines for the two events of a log that was cut in the middle of a chunk. Test: `packages/web/test/ingest-evtx.test.ts`, "gives no line for a log that has no events".

## VERSION-R02 — An event whose channel is an empty element was no event of Windows (2026-12-29, review)

Fixed in `73b32da5` and `81901638`. Severity: low. A trace of ETW that somebody saved as a log has an element for its channel with nothing in it, and a reader of logs, the one of the upload page among them, writes that as `null`. The envelope of the nested shape took only a text there, so the event was refused as `not a Windows event`. In the 278 logs of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) that was 29,524 of 37,364 events: all of the two traces of RPC that show PetitPotam and Zerologon.

Now the channel, the computer, the keywords, the provider and the time of the envelope are read as what says nothing when they are `null`, in the four shapes. Such an event has `{product: windows}` and its data. Tests: `packages/server/test/parsers/windows-event.test.ts`, "reads an event whose channel, computer or keywords are empty elements" and "reads the same in the other shapes".

## VERSION-R03 — Every record of NXLog was refused, with a reason that named its event ID (2026-12-29, review)

Fixed in `5dabdca0`, as far as it is a fault. Severity: low. NXLog writes the keywords of an event as a number with a sign (`-9214364837600034816` is `0x8020000000000000`), and the flat envelope took only a text: the 26,769 records of three public datasets that were recorded with it ([Security-Datasets](https://github.com/OTRF/Security-Datasets)) were refused as `EventID missing or invalid`, which was not what they lacked.

Now a number there is the mask, and anything else that is not a text in the envelope says nothing. Of those records, the 7,147 of Sysmon are read, by the time that Sysmon writes in their data, and the rules see them. The other 19,622 are refused as `missing timestamp`, which is true: NXLog has its own names for the time, the machine and the provider. Reading them is for David to decide, below. Test: "reads a flat record whose keywords are a number, and says what it does lack".

## VERSION-R04 — What Winlogbeat sends is not the event as Windows wrote it, and a document said that it was (2026-12-29, review)

Documented in `b15b7c51`. Severity: low. ARCHITECTURE §4.4 said that the same event in the nested form and in Winlogbeat's gives the same event, apart from its line. The 105 logs of Winlogbeat's own tests ([elastic/beats](https://github.com/elastic/beats), `x-pack/winlogbeat/module`) have the document that Winlogbeat wrote of each of their 340 events. Read here from the log and from the document, the rules said the same of 338.

- **A value that Windows writes as a code.** `%%8448` is "Success removed" in the viewer of Windows, in the language of the machine, and in what Winlogbeat sends. Thirteen rules of SigmaHQ ask for such a code, and see nothing in its documents: who took the audit of something away, who asked for a kind of access. Fluent Bit and a file of events have the code.
- The level of an event of the Security log is `information` for Winlogbeat, a 4 here, and Windows writes a 0 (113 of the 340). The keywords of an event of another provider are made from their name, so `0x4020000000000000` comes out as `0x8020000000000000` (25). A line ends with LF alone.
- The other event is the one of DETECTION's gaps: a rule that looks for words of the text of an event finds them in what Winlogbeat sends and not in a file.

ARCHITECTURE and the known gaps of DETECTION say it now. Test: `packages/server/test/detection/windows-data.test.ts`, "a value that Windows writes as a code", which also holds the number of those rules.

## VERSION-R05 — A log of 70 kB made for it kept the tab busy without saying anything (2026-12-29, review)

Fixed in `9c9f1157`. Severity: medium. BEFORE-NEXT-R07 bounded how much the events of a chunk can say. They can also ask for much and say nothing. An event of forty bytes used a template in which one value goes eight thousand times, and that value was another template that says it has sixteen thousand values: each time, the reader went over all of them. Forty such events, in a log of 69,632 bytes, took 91 seconds, and a chunk has room for five hundred. It is one step of the page, so the tab could not even be told to stop. A text read into an attribute that is never written (`xmlns`) did the same more slowly.

Whoever took a machine writes its logs, and this is the file that an analyst takes from it.

Now what an event asks to be read before anything is a node counts as nodes do, 50,000 for an event, and the events of a chunk have two million together, with the bytes of their values by the sixty-fourth. Past that the rest of the chunk is told as events that could not be read. In 1,549 real logs, 2.9 million events, the chunk that asked for the most asked for 19,500 and the event for 2,100. The same file takes 43 ms. Tests: "events that ask for more than their chunk has", four of them.

## VERSION-R06 — A log that was cut in its first bytes threw (2026-12-29, review)

Fixed in `fcae747d`. Severity: low. A file with the mark of an event log and fewer than 42 bytes threw where its chunks are looked for, and the page said that the file could not be read. Found by breaking the 278 real logs at random 254,000 times: nothing else was thrown, every line was JSON, and the slowest file took 32 ms. Test: "gives a line for each event of a file that is broken anywhere".

## VERSION-R07 — A `\x2F\x2A` that a client sent hid an injection behind Caddy and Traefik (2026-12-29, review)

Fixed in `e8388a13`. Severity: medium. S79-04 reads an address without what nginx and Apache write for a quote or a `\`. It did so for every server, and instead of the address as it came. Caddy and Traefik write a `\` as it came, so a client that sends the six characters `\x2F\x2A` to one of them had them read as `/*`: the opening of a comment that nobody sent and that no database saw. What followed it was taken out of the reading that has no comments, which is the only one where a vertical tab is the space that MariaDB takes it for.

Through Caddy 2.6.2, a careless page of PHP with MariaDB 10.11 gave every row that `/producto.php?id=1+AND+%27\x2F\x2A%27+UNION%0bSELECT+secret+FROM+users--+*/` asks for, and nothing was raised. The same request through nginx 1.24, which writes `\x5Cx2F`, was seen. S79-04 said that such a client "only gets one more way of being read"; it got one fewer.

Now an address is read as it is written, and as it was sent when that is different, and a rule sees both. Tests: `packages/server/test/detection/web-rules.test.ts`, "is seen behind what only looks like what a log writes", for each of the six logs, and `packages/server/test/parsers/web/address.test.ts`, "is read as it is written too".

## VERSION-R08 — The page of an alert showed as the line of a log what the line does not have (2026-12-29, review)

Fixed in `dd9eeb7b`. Severity: low. S79-01 says of the page of an alert that what it shows without a note is in the log, as it is shown, and its test asks for it in the attacks of the web guides. A rule that looks for words in the whole line has more than web servers. For an event of journald the line that the rules read begins with the program and its number, `sudo[4242]: `, which the stored line does not have. For an event of Windows that came as JSON the rules read its text without the escapes of JSON, and the page showed that as the line.

Over the 11,050 events of all the guides, 21,450 reasons were shown as of the log: 53 of journald and 23 of Windows and Sysmon had a text that is not in what was stored. Whoever writes a report from that page quotes the stored line, so it is what the page shows now, and where the rule needed the other reading the page shows it with a note that says so, for a line as for an address. Tests: `packages/server/test/detection/system-rules.test.ts`, "show as the line of the log only what the line has", for every guide of Windows and of Linux, and `packages/web/test/why.test.tsx`, "says it of a line too".

## VERSION-R09 — A sign-in tried by hand, with a space before the comment, was no probe (2026-12-29, review)

Fixed in `bf30c7c3`. Severity: medium. S79-02 says that what people write by hand is in the tests of Ámbar's own rule for whoever tries an injection, and names `admin'--`. It asked for the comment right after the quote. MySQL and MariaDB take two dashes for a comment only with a space after them, and the lists of what people try by hand have them with a space before too. On a careless sign-in of PHP with MariaDB 10.11 behind nginx 1.24, `user=admin' -- `, `user=admin' #` and `user=admin' -- -` each answered as `admin` with no password, and neither rule raised anything; `admin'-- ` and `admin'#` were seen.

Now a quote, a space and a comment are a probe where the value ends there. A search has words after them, `"rock" -- los 90` or `3" #8 wood screws`, and is left alone as before. Two texts with parentheses around each, `') or ('x')=('x`, which other lists than sqlmap's have, are seen too. The expressions of the rule ask for 381 together, under the 400 that a test holds every rule to. Tests: `packages/server/test/detection/web-rules.test.ts`, "is a probe with a space before what leaves the rest out" and "is not a probe with words after it".

## What was looked at and is as it says

- **The rules of Windows on events that a Windows wrote (S76).** The 278 logs of EVTX-ATTACK-SAMPLES were read by the reader of the upload page and by the parser, and given to the rules; the same logs and the same rules, `rules/sigma/windows`, `emerging-threats` and `category`, were given to two other programs. With [evtx-sigma-checker](https://github.com/NextronSystems/evtx-baseline) and SigmaHQ's own `tests/thor.yml`, which is what SigmaHQ tries its rules with: 660 pairs of a log and a rule in both, one only there and six only here. With [Chainsaw](https://github.com/WithSecureLabs/chainsaw) 2.9.3, which loads 2,593 of those rules: 462 in both and three only there. The four that another program sees and Ámbar does not:
  - _MSSQL Server Failed Logon From External Network_, by the checker: the client of that event is `10.0.2.17`, which the rule leaves out. Its data is a list of three texts, and the checker looks at the filter in another way. Ámbar is right.
  - _RunMRU Registry Key Deletion_, by Chainsaw, three logs: the events are of a key that was created (`CreateKey`), and Chainsaw gives event 12 to the rules for what is deleted whatever it is. The log that has the deletion raises it here too.
- The six that only Ámbar sees are right: a logon process that Windows ends with a space (S73-05), a module that Sysmon leaves empty, a list of data read as one text (S73), and the process of a 4688 by the names of the audit pipeline.
- The reader gives as many events of each of the 278 logs as Chainsaw does: 37,364.
- **0.4.3 and this version say the same of those logs**, rule by rule.
- **A real application that sends much with POST (S77).** A browser was driven through WordPress 6.4.3 and phpMyAdmin 5.2.1 behind nginx 1.24: installing, signing in, writing, searching, sorting tables. Of the 519 requests of its log, 128 are a POST, and no rule is raised by one of them. 0.4.3 raises nothing; this version raises _SQL Injection Strings In URI_ five times, all for a GET: two searches that were made for it (`s=order+by+phone`) and three links of phpMyAdmin that sort a table, which have `SELECT … ORDER BY` in the address. It is the false positive that S75 and the rule itself say.
- **A long line does not slow the others (S77).** With lines of the longest that each log takes, the time for an event grows with its length and no faster: 0.5 ms for a line of `sudo` of 60,000 characters (0.4 ms in 0.4.3), 0.3 ms for one of journald (0.1 ms) and 2.0 ms for one of nginx (1.2 ms).
- **The rule for whoever tries first, with other tools (S79-02).** The texts that seven other public lists ask with were read as data, with none of the programs run: ghauri, DSSS, Wapiti, the templates of nuclei, the rules of ZAP, PayloadsAllTheThings and SecLists. Of 1,491 that are a text of SQL, the rule of SigmaHQ sees 638 and the two see 1,338. What ghauri, DSSS, Wapiti, nuclei and ZAP send, written as each of them sends it, is seen whole. What is not seen is in the lists that people fill by hand, and it is so by choice: a letter compared with itself (`or a=a`), two empty texts and a sign (`' or ''-'`), a text joined to another (`1'||'a'||'`), a column that is asked for (`x' and email is null; --`), a comment that is opened and not closed (`admin'/*`, which MariaDB 10.11 refuses), and a quote alone. Each is what a search can have.
- **The same rule, with ordinary requests (S79-02).** It raises nothing in the 61,462 lines of the two public sites, nor in the 519 requests of the two applications above. Of 167 ordinary requests that were written here to look like a probe (searches, filters of OData, Jira, Solr and PostgREST, dates, formulas, code pasted in a search, other languages, and queries that the APIs of InfluxDB, ClickHouse and Salesforce take in an address), it takes 34 for one, 30 before R09: 9 of 13 formulas (`IF(1=1,"a","b")`), 9 of 31 pieces of code, 14 of 61 searches, half of them for the words of a database, one of 17 in another language, `anell d'or 18 = 750`, and one of 9 queries of the APIs. None of the 10 with dates nor of the 26 filters. S79-02 counted 8 of 79; the kinds are the same, and a calculator that takes a formula in its address is one more, which the rule names now among its false positives.

## For David to decide

1. **Event 26 of Sysmon as a deleted file (S76-03).** With the logs of the four machines that do nothing else, 2,915,499 events, three rules that 0.4.3 did not raise are raised now, all for that reason: _Potential PrintNightmare Exploitation Attempt_, a high alert, once on the Windows Server 2022 and fifteen times on the Windows 11, each time that the print spooler clears the drivers that it replaced; _EventLog EVTX File Deleted_ and _Process Deletion of Its Own Executable_, medium, once each. For SigmaHQ's `tests/thor.yml` and for pySigma's pipeline for Sysmon (3.1.0) event 26 is not of those rules, which is why SigmaHQ's own trial against these logs never saw it. The rest of what those logs raise is the same here and in the checker, rule by rule, but for a GUID that the checker writes without its braces.
   - _Leave it as it is._ A configuration that asks for event 26 has the twelve rules about deleted files, and one of them is noisy. The known gaps say it since this review.
   - _Go back to the taxonomy._ Event 26 has no rule of SigmaHQ, and a ransomware that deletes is not seen where the copies are not kept.
   - I would leave it, and say in the notes of the version that a Windows with a print spooler raises that high alert.
2. **NXLog.** Its records have `Hostname`, `SourceName` and `EventTime`, in the time of the machine and without its zone, and an `EventType` of its own, which is also the name of what Sysmon says of a registry event. No document says that Ámbar reads them, and it does not, but for the events of Sysmon (R03). Reading them is a fifth shape, with a decision about the zone. I would not do it before somebody asks.

## What can be better, most useful first

## What could not be shown
