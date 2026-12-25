# Sessions S25, S29, S30, S30b and S30c review

A session that wrote none of this code reviewed the engine of regular expressions (S30c), the rules written in the dashboard (S30), the modifiers of Sigma 2.1 (S30b), the names of the fields (S25) and what the connected sources can see (S29). It worked on the branch `review/s25-s30`, from `main` at `b54f260`. Each file of `docs/decisions/` was read as a list of claims and none as proof. Every suspicion became a failing test or a measurement before any code changed; what could not be shown is at the end, apart. Nothing was added that the product did not do, but for two limits, which are decisions of this review (R03).

It was asked to think as whoever has an analyst's session, whoever gets the analyst to open a page of theirs, and whoever writes the logs that a rule will look at. The first could hold the server for seconds with one request (R02), fill its memory (R03) and take the place of a rule in a correlation without touching either (R01). The third could make a rule with `?` in its patterns take seconds for an event (R04). The second gets nothing from it: the routes of the rules are behind the session, the role and the CSRF token like the others, which their tests walk.

Files touched. Inside the reviewed sessions' paths: `packages/server/src/detection/` (`check.ts`, `coverage.ts`, `event-view.ts`, `rules/ruleset.ts`, `sigma/characters.ts`, `sigma/literal-index.ts`, `sigma/pattern.ts`, `sigma/regex.ts`, `sigma/regex-places.ts`), `src/db/own-rules.ts`, and the tests beside them (`test/detection/` `add-rules`, `check`, `coverage`, `pattern` and `regex`, and the new `test/db/own-rules.test.ts`). Outside them: `docs/ARCHITECTURE.md` §5.6, §5.11 and §5.12 and two rows of `docs/THREAT_MODEL.md`, where they said what is no longer so.

## S25-S30-R01 — A rule called as the id of another took its place in a correlation (2026-12-25, review)

Fixed in `4361718`. Severity: medium. A correlation refers to a rule by its name or by its id. The reference was looked for among the names first, and the check let a rule of the dashboard have the id of another rule as its `name`: it compared the name with the names, and the id with the ids. Shown: a rule `name: <id of SSH authentication failure>` is kept without a problem, and a correlation that names that rule by its id then counts the new one. Nothing is written about the correlation, whose text did not change. The threat model said that "the id of another rule is refused". pySigma looks for an id first (`SigmaCollection.__getitem__`: "Try UUID first"), and ARCHITECTURE §5 says to follow it. A reference is now an id before it is a name, so a rule that was kept like that takes no place either, and the check refuses a name that is the id of another rule (`name-taken`) and an id that is how another rule is called (`id-taken`). The correlations of the repository name their rules by name and were not affected. Tests: `add-rules.test.ts`, "counts the rule that a correlation names by its id, whatever another one is called"; `check.test.ts`, "does not take the id of another rule for its name, nor a name for its id".

## S25-S30-R02 — An expression that names the scripts of Unicode held the server for seconds (2026-12-25, review)

Fixed in `43e15d9`. Severity: medium. S30 asks that "texts made to break the server are answered in a second or two". The characters of `\p{Greek}` were read by asking JavaScript about each of the 1,114,112 codes, once for each name and again for the form that does not mind the case: 45 ms a name. Measured: an expression of 2,037 characters with the 163 scripts took 3.6 s the first time it was checked, and 3.9 s more with `|re|i`, in which the server did nothing else. JavaScript knows each script by a short name too, and those were other names to read. One pass over Unicode now reads every script, and another every category: 57 ms for that expression. A script has the name that RE2 has for it, as §5.6 said it did: `\p{Grek}`, `\p{Zzzz}` and `\p{Unknown}` were taken, RE2 refuses them, and they are refused now. The 18 scripts that are newer than RE2 are still taken (S30c-02). Tests: `regex.test.ts`, "the classes of Unicode": every code is compared with what JavaScript says of it, for the 174 scripts and the 29 categories, which also fails when a newer Node knows a script that the list does not have; "are read once for all the names, and not once for each" counts the questions.

## S25-S30-R03 — What an expression keeps in memory had no limit (2026-12-25, review)

Fixed in `76b153b`. Severity: medium. S30c counts what an expression asks for each character. A class of characters that are not next to each other asks for almost nothing and keeps a range for each in every table. Measured: `[一丂丄…]` with 24,989 characters, 27 KB of text, has a `work` of 9 and kept 2.7 MB. A rule of the dashboard fits two, so the 500 rules that there can be came to 2.7 GB. The thousand expressions that `compileRegex` remembers came to the same without keeping a rule, for anybody who asks to check texts: 200 of them took 546 MB.

Decisions of this review: an expression says what it keeps (`size`: the numbers of its tables and of its classes), and 60,000 is the most for one, also in a file, and for all those of a rule of the dashboard, which has the error that it had for `work` (`too-much`). Those of the rule of SigmaHQ that keeps most keep 2,004; `\pL{500}` keeps 26,017 and `(?i)\pL{1000}` 47,991, so what S30c-02 says that is taken still is. What is remembered of the compiled ones has a limit of two million numbers, and the cuts and the first rows of a table are typed arrays. The biggest that is still taken keeps 0.5 MB, so 300 of them 159 MB, and the cache 12 MB. Tests: `regex.test.ts`, "is too much when it would keep megabytes", "does not remember without end what it compiled" and "keeps little in memory for those of the rules"; `check.test.ts`, "with those that keep megabytes and ask for little".

## S25-S30-R04 — A pattern with `?` took 45 ms with one value, and nothing counted it (2026-12-25, review)

Fixed in `f763a88`. Severity: medium. `pattern.ts` (S2) says that a pattern costs what the length of the value says. A part between two `*` that has a `?`, or a dash of `|windash`, was looked for at each place where its longest run of text is. With a run of one letter and a value that is that letter again and again, each place is tried for the length of the part. Measured: `*a?a?…b*` of 4,099 characters with 8,192 times `a` took 45 ms; a pattern of 19 characters, 2.2 ms. The rules of the repository have long runs and do not come near, but S30 lets somebody write a list of such patterns, and then a line that an attacker chooses takes seconds for one rule, where the expressions of a rule have a limit that comes to 15 ms. After eight places where the run is and the part is not, the part is now looked for with one bit for each of its places, as the expressions are: 1.2 ms and 0.08 ms for the same two. It finds the same place. Tests: `pattern.test.ts`, "reads a value once for a segment, however many times its anchor is there" (7,347,200 characters read before, fewer than 32,768 now), and 6,000 comparisons with a reference on long values.

## S25-S30-R05 — What a rule of the dashboard had looked for stayed in the index for good (2026-12-25, review)

Fixed in `088756d`. Severity: low. `addRules` registered the literals of the own rules in the index of the repository, which is built once. A comment said so. Measured: a rule with 4,000 values that is changed 60 times left 68 MB, 1.13 MB a change, until the server started again, and each event went on being compared with all of it. The same happened with a text that was only refused by `brokenBy`. The index of the added rules now has that of the repository under it and registers nothing in it: 5 MB after the same 60 changes. Test: `add-rules.test.ts`, "leaves the literals of the first set as they were"; "is as if all of them had been read together" still passes.

## S25-S30-R06 — A correlation that waits for two of its rules was ready with the logs of one (2026-12-25, review)

Fixed in `bc6862f`. Severity: low. S29: a correlation "that waits for all of them to match" needs the logs of all, and any other of one. `temporal` and `temporal_ordered` with a number, as `gte: 2` over three rules, are neither: with the logs of one rule the page said that it had something to look at, and nothing could trigger it. It now needs as many of its rules as its number asks for; in a sequence a rule can be several of the steps, and then the fewest rules that can be that many. No correlation of the repository has a number. Test: `coverage.test.ts`, "that waits for two of its three rules needs the logs of two, and not of one".

## S25-S30-R07 — A rule written again was said to be of who wrote the first one (2026-12-25, review)

Fixed in `6461bc5`. Severity: low. A rule that was deleted can be written again with its id, and its versions go on. `createdBy` and `createdAt` came from version 1, so the rule that one person wrote was shown as created by whoever had written, and deleted, another one before. They are now of the first text after the last deletion. The audit log was right. Test: the new `test/db/own-rules.test.ts`.

## S25-S30-R08 — Left open: 500 rules of 60,000 characters are more than a server holds (2026-12-25, review)

Not changed: it needs a decision. A rule is limited and so is their number, and not what all of them come to. Measured with rules of 59,700 characters that are one list of values: 0.3 to 0.5 s to check one, 125 to 245 ms to compile it each time that any rule changes, which happens twice for a change (`brokenBy`, then `readOwnRules`) and once at each start, and from 11 to 24 MB in the engine. Five hundred of them would be minutes for each change and several gigabytes. It takes 500 requests that the audit log has, so it is not a way in; it is a limit that is missing. Options: (a) a limit for the text of all the rules of the dashboard together, 1,000,000 characters, checked where `MAX_OWN_RULES` is, which needs no migration; (b) a smaller rule, 20,000 characters, which still leaves 10 MB; (c) compile again only the rule that changed, which makes a change cheap and leaves the start and the memory as they are. (a) first, and (c) when somebody has many rules.

Nothing limits how many versions a rule has either: each change keeps its whole text (S30-06), so a program with a session can write as much as the disk takes, 60 KB at a time. A limit of changes for each rule in a day would be enough.

## S25-S30-R09 — Left open: names of the taxonomy that the logs have and no event answers to (2026-12-25, review)

Not changed: adding them is new behaviour. The taxonomy of Sigma has, for `category: proxy`, `r-dns`, `cs-bytes` and `sc-bytes`; for `firewall`, `username`; for `antivirus`, `Action`. A FortiGate writes the first in `hostname`, as `cs-host`, the next two in `sentbyte` and `rcvdbyte`, and the user in `user`. pySigma's pipeline for Zeek gives `r-dns` the same fields as `cs-host`. No rule of the repository asks for any of them, so nothing is missed today; a rule that somebody writes with `r-dns` finds nothing and is only told that no event has such a field.

## S25-S30-R10 — Checked and left as it is (2026-12-25, review)

- **The engine next to RE2 (S30c).** 5,200 expressions made at random from a larger grammar than that of `regex.test.ts` (flags inside groups, lazy and counted repetitions, `\A`, `\z`, `\B` with texts of ASCII, classes of POSIX and of Unicode inside and outside brackets, `\Q…\E`, empty alternatives, long expressions), 57,749 texts, 13,052 matches: the same answer, the same start, and an end that RE2 confirms to be a match with none longer from that start. A third of it was run after R02 and R03 changed the engine. RE2 took none that was refused here but 29 that asked for too much, each longer than anybody writes.
- **What an expression costs at its limit.** `.{1,1000}x` nine times asks for 1,761 and takes 6.5 ms with the worst of five lines of 8,192 characters: 15 ms at 4,000, within the 30 that `regex.ts` says.
- **Texts made to break the check (S30).** Flow sequences 29,000 deep, maps 9,000 deep, aliases of aliases, conditions with 20,000 parentheses or `not`: each refused in 3 to 110 ms. The slowest that is not refused are fields that nobody knows, 0.2 ms each, which is under a second for a text as long as a rule can be.
- **What an event writes in the draft of a rule.** `quoted` was given 180,000 texts made of quotes, line breaks, `: `, `#`, NEL, U+2028, the byte order mark, control characters and lone surrogates, as a value, as a key and inside a map: all were read back as they were, and none added a key.
- **The modifiers of S30b against the specification 2.1.0 and pySigma 2.5.0.** `neq` is pySigma's `SigmaNegateModifier`, which negates the whole item, so a missing field is different and `all` is "not all of them". A part of a date is a number for pySigma (`SigmaTimestampPart` is a `SigmaNumber`), so `hour|gte` is taken there too, and `gte|hour` by neither. `fieldref` with `contains`, `startswith` and `endswith` is what its `starts_with` and `ends_with` are. `exists` asks for the field only. Where they differ it is refused and not read otherwise: `re|contains`, `cased` with `fieldref`, a part of a date that is not a whole number.
- **The names of S25.** A field with several values is what pySigma does with a field that it maps to several: one of them is enough, with `all` everything for the same one, and a `not` leaves the event out when one holds. A field that the event has under the name of the rule is not looked at. The names are those of the taxonomy. No official pipeline has names for a FortiGate, for Microsoft Defender or for the DNS events of Sysmon to compare one by one: those of Windows and of Sysmon have nothing for these categories.
- **What arrives (S29).** Only the logsources that a rule asks for are written down, those of the dashboard's rules too, so what a log says does not make it grow; `auditd` and a line that says that it is of Sysmon are left out as S29-02 says.
- **Who can do what (S30).** Writing, checking and trying take an analyst, the versions a viewer; the changes go one at a time and say from which version they were begun; after a read that failed everything is loaded again before the next change.

## S25-S30-R11 — Not checked, and suspected without proof (2026-12-25, review)

Not checked:

- The pages of the dashboard where a rule is written (`features/rules/`), in either language, with a keyboard or on a phone.
- `db/arrivals.ts`, migration 018 and the page of ATT&CK. The parsers of the FortiGate and of Defender, and what `guide-logs.test.ts` says of them, were taken as they are.
- `why.ts` with the two names of a field, and a rule over the stored events (S21) with the rules of the dashboard.
- Many people trying rules at once: the queue of `createTrials` has no limit, and each waits for the one before it.
- A real FortiGate, as S25-06 says.
- Windows and macOS. Everything ran on Linux, Node 22 and PostgreSQL 16.

Suspected, read in the code and not shown with a test:

- A date that cannot be, as `2026-13-45 99:99:99`, is read as it is written, so `hour|gt: 20` holds for it. Whoever writes the log writes the date in any case.
- `fieldref` to a field that has several values (S25) looks at the first one only.
- The check reads the same text four times (`logsourceIn` twice, `readText`, the loader), and the line of each problem is looked for from the top of the document.
- Of a text that YAML cannot read for a reason that has no code of its own, the answer has the sentence of the parser in English, where §5.12 says that the server never sends sentences.
- The versions of a rule that was deleted are stored and no request reads them: `GET /api/rules/:id/versions` answers 404 once it is gone.
- `|all` with one value is taken without a word. The specification says that it is not allowed, and SigmaHQ's own checks refuse it.

## After the review: `main` merged in (2026-12-25)

`main` had not moved from `b54f260` when the review ended, so there was nothing to merge.
