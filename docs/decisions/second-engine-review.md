# The same rules in a second engine: review

Until now, whoever said that a rule of Ámbar works was Ámbar. On 25 December the rules of `rules/sigma` and the sample events of every guide of `content/sigma` went through another engine, and each difference was decided with the specification of Sigma and not with what most engines answer. It was done on the branch `review/second-engine`, by somebody who did not write the engine. Nothing was added that the product did not do.

The other engine was pySigma 2.5.0, in three ways: each rule converted to a query of SQLite with pySigma-backend-sqlite 2.4.0 and run over a table with the events, in its strict mode and in its portable one, and the matcher that pySigma has of its own (`sigma.matching`). They were installed on the machine of the review and nowhere else: pySigma is not a dependency of this repository, and the programs of the comparison are not in it.

Three sets went through the four engines:

- **The rules and their sample events.** 3,063 rules and 11,939 events, every rule against every event and not only against its own: 36,545,279 pairs for the 3,061 rules that both read.
- **Rules and events written for what those do not test.** 1,627 rules and 534 events: letters in both cases, wildcards, backslashes, lists, empty fields, fields that are not there, numbers written as text, networks, expressions, the parts of a date, and the conditions.
- **Correlations.** 47 of them over 102 events with their times: every type, the limits of a window, aliases, a correlation over another one, a field that is missing in the group.

Where two engines did not agree, one of them was wrong or the specification leaves it open. What was wrong here is fixed below, each with the test that failed before. What is wrong in pySigma, in its backend or in a rule of SigmaHQ is not in this document: nothing was published, and it is written apart for David.

## SECOND-ENGINE-R01 — An event that two rules of a correlation match counted twice (2026-12-25, review)

Fixed in `abe3f3dc`. Severity: low. A correlation can list several rules, and an event that two of them match was two matches for it. With a rule for any failed sign-in and another one for those of root, `event_count` with `gte: 2` raised its alert with one failure of root, and `value_sum` added the bytes of one event twice. An upper limit went wrong the other way: `eq: 1` never held for such an event. The specification counts events ("Counts events occurring in the given time frame specified by the referred Sigma rule or rules"), and the backend of SQLite counts each one once.

No correlation of the repository lists two rules that match the same event, so nothing that is shipped changes. A rule written in the dashboard can.

Now the second match of an event is left out when it falls in the same group and reads the same field. Two rules that say who in different fields, with an alias, still count the event once each, in two groups. The temporal types take every match as before, since what they ask is which rules matched. ARCHITECTURE.md §6 said "number of matches" and says this now. Test: `test/detection/correlation.test.ts`, "an event that two rules of one correlation match".

## SECOND-ENGINE-R02 — A network written with a zero in front was another network (2026-12-25, review)

Fixed in `987744ae`. Severity: low. The library that reads the network of a `cidr` also takes the old ways of writing an address. `010` is octal for it, so `192.168.010.0/24` was `192.168.8.0/24`, and the rule looked in a network that its author never wrote, without a word. `10/8` was `0.0.0.10/8`, and `0x0a.0.0.0/8` was `10.0.0.0/8`. pySigma refuses all of them. The addresses of the events were already read strictly (S2); only the side of the rule was not.

None of the 131 networks of the 20 rules of SigmaHQ that use `cidr` is written that way. Such a rule is unsupported now, with `modifier:cidr-value`. The exceptions were not affected: their networks pass through `z.cidrv4()` first. Test: `test/detection/modifiers.test.ts`, "rejects a network whose address is not written as one, instead of reading another".

## SECOND-ENGINE-R03 — `all of *` asked for the selections that start with an underscore (2026-12-25, review)

Fixed in `a70c4a4b`. Severity: low. `them` leaves out the search identifiers that start with `_`, and for the specification a pattern is the same thing with fewer names ("Same as 1/all of them, but restricted to matching search identifiers"). Here a pattern took every name that it matched. A rule with `a`, `b` and a helper `_helper` and the condition `all of *` needed the helper too, and did not match what it matches in pySigma; with `1 of *`, the helper alone was enough.

No rule of SigmaHQ has such a name today, so nothing that is shipped changes. A pattern that starts with `_` itself still takes them, as in pySigma: whoever writes `1 of _helper*` asks for them. Test: `test/detection/condition.test.ts`, "a pattern takes an identifier that starts with \_ only when it starts with \_ itself".

## SECOND-ENGINE-R04 — A text with the shape of a date had the parts of one (2026-12-25, review)

Fixed in `8678b3e6`. Severity: low. S30b-03 says that the text of `hour`, `month` and the others has to be a date. Only its shape was looked at: `2026-13-01 10:00` had a month 13, which `month|gte: 12` took, `24:00` had an hour 24, and the 30th of February had a week, the one of the 2nd of March. Now the day has to be one that its month has, the hour at most 23, the minute at most 59 and the second at most 60. A year below 100 was also read as one of the 1900s when its week was counted.

The modifiers of S30b are also in the review of S25 to S30, which had not come to this file when this was written. Test: `test/detection/modifiers.test.ts`, "is not in a text that has the shape of a date and is none".

## SECOND-ENGINE-R05 — A search identifier with a hyphen made the rule unsupported (2026-12-25, review)

Fixed in `d5939e3f`. Severity: low. The specification sets no characters for the name of a search identifier, and pySigma reads letters, digits, underscores and hyphens. `sel-1 and not filter-main` converted there and was `condition:syntax (unexpected character '-')` here. It was said aloud, in the list of rules, and no rule of SigmaHQ has one. Test: `test/detection/condition.test.ts`, "an identifier can have hyphens".

## What was looked at and is as it says

- **The rules of SigmaHQ.** pySigma converts 3,061 of the 3,063 rules. The other two use a placeholder (`expand`) and are unsupported in both.
- **Every rule against every sample event.** 36,545,279 pairs. This engine says yes in 16,812 and the queries of SQLite in 16,813, in both modes. The one pair is `null`, which also takes the empty text here, on purpose (S30b-05); it is under "Left open". The matcher of pySigma says yes in 16,808 with 3,060 rules: it compares a number of a rule with a number of the event only, not with its text, in four pairs, and it refuses the rule that has a number among its keywords.
- **The labels of the guides.** 11,907 samples say what all four engines say. The 18 that fail (S31-05, `content/sigma-failures.json`) fail in all four: it is the samples that are wrong, and not the engine. The other 14 are of the two rules with a placeholder and of the two things of the matcher above.
- **The prefilter.** It never left out a rule that matches: none in the 36 million pairs, none in the 850,000 of the other set.
- **Texts.** Equality, `contains`, `startswith`, `endswith`, `cased` and `neq`, with some 110 patterns of wildcards, backslashes, `%`, `_` and quotes: the same as the strict mode of SQLite in everything but what is written down as different. That is `?` as one unit of UTF-16 (S2-01) and base64 with its case (S2-02). The special folding of Unicode (`ß` and `ss`, `ſ` and `s`) is done by neither Ámbar nor the portable mode, only by the strict one.
- **Values.** Numbers, numbers written as text, comparisons, `exists`, booleans, and fields that are empty, null or not there: the same, but for `null` (S30b-05) and for an integer above 2^53.
- **Conditions.** After R03 and R05, the same as pySigma in the 40 rules of the set. `AND` and `NOT` in capitals are read here and not there.
- **`windash`.** The same as the matcher of pySigma in every case (S2-03). The backend of SQLite changes every dash and slash of a value, as the text of the specification says, also one in the middle of a word. Of the 186 values of the 86 rules that use it, two have one there: `start/b` and `start/min`.
- **`fieldref`, `cidr`, expressions and the parts of a date.** What differs is written down or is of the other side: `fieldref|contains` with an empty field (§5.3); an IPv4 inside of an IPv6 address (S2); `$` before a last line feed and the classes of Unicode, where SQLite runs the expression with the `re` of Python and not with RE2; and a date with an offset, which SQLite turns to UTC and this engine reads as written, as the specification says ("not designed to handle timezone or format conversions").
- **How YAML is read.** pySigma reads YAML 1.1 and this engine 1.2, the version that the specification names. The typed values of the 3,063 rules are the same but in one, which is under "Left open".
- **Correlations.** The same groups, and the same time of the first alert of each one, for every type and both ends of a window (five minutes are inside, five minutes and one second are not). What differs is by design: one alert and a clean window, where the others repeat it with each event (§6); an upper limit, `eq`, an average, a median and a percentile decided when the window ends (S24); a correlation that another one names still alerting (D-010); and two events of the same instant taken in the order in which they came. The backend of SQLite folds the case of the values of a group, which the specification does not say.
- **A rule listed twice** in a correlation, by its name and by its id, counts once.
- **The fixes.** With them the 36 million pairs give the same 16,812, so no rule of SigmaHQ changed what it matches.

## Left open

These need a decision, so they were not changed.

- **`null` and the empty text, in one rule.** S30b-05 says that being strict would raise alerts for what 46 rules mean to leave out. Measured: 81 rules ask for `null`, and with the field as an empty text the answer changes in 45. In one of them the author told the two apart, and there the deviation loses alerts: `windows/builtin/firewall_as/win_firewall_as_add_rule.yml` leaves out a rule of the firewall without a path (`ApplicationPath: null`), and one with an empty path only when `svchost.exe` or `dllhost.exe` added it. Here an empty path is always left out. In three more rules `null` is in a selection, and an empty text raises an alert that pySigma does not. The options: leave it; be strict as the specification; or be strict only in a rule that also names the empty text for that field, which changes this one rule and none of the other 80. **Resolved** in [S57-03](S57.md), with the last one.
- **`generate` where the specification puts it.** Its text and its schema have `generate` at the top of a correlation, beside `level`. This engine and pySigma read it inside of `correlation:`, and one written at the top is dropped without a word: the rules that it lists stop alerting. The options: read it in both places; or say that the rule is unsupported. **Resolved** in [S57-01](S57.md): in both places.
- **A number with zeros in front.** One rule of SigmaHQ writes two values of eight digits that begin with zeros, without quotes. YAML 1.2, the version that the specification names, reads two numbers and drops the zeros, so this engine looks for the short number inside of the field. YAML 1.1, which pySigma uses, reads two texts, because their last digit is a 9 and that is no octal number. They are the only two values, in the 3,807 rules of SigmaHQ, that the two versions read differently. The fix belongs in the rule. Until it has it, the options are to leave it, or to read a number that is written with zeros in front as the text that was written. **Resolved** in [S57-02](S57.md): it is the text that was written.
- **An ordered pair that one event meets.** With two rules that match the same event, `temporal_ordered` over `[alpha, beta]` raises its alert with that one event and over `[beta, alpha]` it does not: it depends on which rule the engine tried first. The matcher of pySigma does the same, and the backend of SQLite raises neither. A step could ask for another event than the one before. **Resolved** in [S57-04](S57.md), which is that.
- **The example that the specification gives for `temporal_ordered`.** Many failed sign-ins, counted for each computer, and then a good one of the same user: the inner correlation groups by the computer and the outer one by the user, and a note says that the outer one only uses its own. Here the inner one must have every field of the outer one (§6), so that example is unsupported, aloud. The backend of SQLite takes the user from the events that the inner one counted.
- **The case of the value of a group.** `Admin` and `admin` are two groups, and two values for `value_count`; the backend of SQLite makes them one. The specification does not say. The correlations of the repository group by the address, by the host as the machine itself writes it, and by the account only where it is lower-cased (Microsoft 365, §4) or where its case counts (Linux). One that somebody writes over the accounts of Windows would count `Admin` apart. **Resolved** in [S63-09](S63.md), as that backend does.
- **Two things of `cidr`.** An address without a prefix is a network of one address in pySigma and unsupported here. And a network written as an IPv4 inside of IPv6 (`::ffff:10.0.0.0/104`) matches nothing, since the addresses of events of that kind are compared as IPv4. **Resolved** in [S57-06](S57.md), both.

## Not checked, and suspected without proof

- **Whether somebody reported the same before.** The branches of every open pull request of pySigma (to #712) and of its backend of SQLite (to #26) were read. Their lists of issues could not be: only a copy of September was to be had.
- **The other switches of the backend of SQLite** (`cidr_mode=expanded`, `modifier_mode=pysigma`, `week_mode=legacy`) and the rules with a placeholder.
- **The rules of the dashboard** go through the same code and were not tried apart.
- **Suspected:** a text with `ſ` (the long s) where a rule says `s` matches in an engine that folds Unicode fully and not here. No log is known to write it.

## After the review: `main` merged in (2026-12-25)

`main` was merged once, never rebased: `d64acb1e`, with S48 (`#90`) and S37 (`#91`). There was no conflict and `package-lock.json` did not change. Neither of them touches the detection.

The whole definition of done was run in a new clone of the branch at `d64acb1e`, pinned to two CPUs and with a database of its own: `npm ci`, `npm run lint`, `npm run typecheck`, `npm run db:migrate`, `npm test` and `npm run build`. All of it passed: 316 files of tests and 6,269 tests. Four more skip themselves by a condition of their own, a version or a folder, in files that this branch does not touch. The commit after that one changes this file and nothing else.
