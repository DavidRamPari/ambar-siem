# Nobody passes unseen: review

A session that wrote none of this code reviewed what makes a line reach a rule: the lines that nobody could read (S59), whoever tries accounts (S62, S63), whoever comes in by the firewall or the router (S64, S66), the logs of the web servers (S68) and what is long (S69, S70). It worked from `main` at `1e872c0`, and its commits were put again on `main` at `933de48` to be merged, where the hashes below are. R10 and R11 were found after that, when `main` was read again with the rest in it, and were put on `main` with #128. R12 is of the session that put them there. Each file of `docs/decisions/` was read as a list of claims and none as proof. Every suspicion became a failing test or a measurement before any code changed; what could not be shown is at the end, apart. Nothing was added that the product did not do: each change is a fix with its regression test, in a commit of its own.

It was asked to think as somebody who is watched and does not want to be seen. That person does not have to break anything. They write the same request in another way that the server also answers (R04, R05, R06), put what a rule looks for where no rule looks (R02, R07), choose the way in which a password is asked for (R09), or put in a command a character that ends a line for a regular expression (R10). Each of those was tried against the programs themselves, as Ubuntu 24.04.5 has them and with nothing changed that is not said: nginx 1.24.0, Apache 2.4.58, Caddy 2.6.2, PHP-FPM 8.3.6, OpenSSH 9.6p1, rsyslog 8.2312, sudo 1.9.15p5 and shadow 4.13. There was no Traefik to run, so its part came from the source of its version 3.8.3 and from a small server of Go 1.27.5, which is what Traefik is built on, and it was tried with a real one before this was merged.

Files touched. Inside the reviewed sessions' paths: `packages/server/src/detection/event-view.ts`; in `packages/server/src/parsers/`, `common.ts`, `linux-auth.ts`, `linux-auth-messages.ts` and `web/` (`access-log.ts`, `request.ts`, `caddy.ts`, `traefik.ts`); in `packages/server/src/ingest/`, `body.ts`, `lines.ts` and `recognize.ts`; and the tests beside them, four of which held what is no longer so (`test/parsers/web-access.test.ts`, `test/parsers/web/written.test.ts`, `test/parsers/json-line.test.ts`, `test/ingest/body.test.ts`). Outside them: `docs/ARCHITECTURE.md` (§2.3, §3.1, §4.1, §4.2, §5.3, §9), `docs/DETECTION.md` (known gaps), `docs/GUIDE.md` and `docs/GUIDE.es.md` (two paragraphs of "When something is not as you expect"), `docs/THREAT_MODEL.md` (two residual risks), and the guide of `centinela-web-request-cut` in `content/centinela/`, in both languages.

## UNSEEN-R01 — One line stopped the server for ever (2026-12-27, review)

Fixed in `main`, in `933de48` (#121), where it is S68-R01: `docs/decisions/S68.md` has it whole. Severity: high. It was in `main` and in 0.4.2, and whoever has a token of ingest could do it, so it was told apart, with a fix, and nothing of it was pushed until `main` had its own. What closes a JSON that was cut (`closeJson`) stayed in the same place at a space that JSON does not know, and the server read, evaluated and answered nothing more until somebody started it again.

One thing that entry does not say. Since S72 a file that is dropped on the upload page is read by every parser, to know which log it is (`ingest/recognize.ts`), and its lines keep the carriage return of Windows. A file of JSON written in several lines and saved there begins with `{` and one of those, so nobody had to mean it. On `main` at `36c4a99`, to recognize such a file of four lines did not end, and with the line ends of Linux it took 14 ms. No version that was released has both: 0.4.2 has the loop and not `recognize.ts`.

The fix of `main` was read as a claim, as the rest. Each of the 65,536 code units, in three places of a line, through `closeJson` and `readJsonLine`, and a line of each kind through the parsers of Caddy, Traefik and Windows and through what reads a delivery, in another process with a limit: all end, in 1.3 seconds. The file of four lines is recognized in 7 ms.

## UNSEEN-R02 — A word was not found in a line that is JSON (2026-12-27, review)

Fixed in `2b9f6b6`. Severity: medium. A rule that names no field looks for its words in the whole line (§5.3). A shipper writes an event of Windows as JSON, and Caddy and Traefik write their requests so: a quote is `\"` there, a backslash is two, a letter that is not of English is `\u00f1`, and Traefik writes `<`, `>` and `&` by their numbers. A word with one of those was never in the line as it was written. Of the 63 rules that are loaded and look for words, twelve have a quote or a backslash in one and twelve have `<`, `>` or `&`.

Shown with the lines that S68 recorded: the same script in an address raised _Cross Site Scripting Strings_ through nginx, Apache, Caddy and the text of Traefik, and nothing through the JSON of Traefik, which is the format that the panel gives. Three rules of SigmaHQ about ProxyShell in Exchange, two of them critical, could not match an event as Fluent Bit sends it, because their words have quotes and backslashes.

Now the line of those sources is read as it says things, each escape once (`lineAsSaid`). Of Traefik, whose text can begin like JSON, the line as it came stays too. The engine takes what it took: 20,100 to 20,900 events a second of Windows before and 20,800 to 21,500 after, and 120,000 to 127,000 of Linux and web before and after. A first way of doing it, with the line twice, cost a fifth of that and was not kept. Test: `test/detection/json-line-words.test.ts`.

## UNSEEN-R03 — The text of Traefik was read from the side where the client writes (2026-12-27, review)

Fixed in `7a5002a`, and said in the guide and in the threat model in `558f720`. Severity: medium. Traefik writes the address, the user and the query of a request as they came. Go hands over the query of an address asked over HTTP/2 with its spaces and its quotes, and the reader went from the left, where a space ended the address. So:

- a request with a space in its query was no line of Traefik: it was refused and no rule looked at it. An SQL injection written with spaces raised nothing, and with `%20` it raised its alert;
- a query that says ` HTTP/1.1" 404 0 "-" "x` made a request that was answered look like one that was not found, which the rules of SigmaHQ leave out;
- a line whose address begins with a brace, which is what somebody says of themselves when Traefik trusts a proxy, was taken for JSON and refused;
- with ` - ` in that address, the event named the address that the client chose and not the one that the proxy saw.

Now the line is read from its end, where only Traefik writes: what goes last, the user agent, the referer, the size and the status, whose quotes it escapes. The request is all that is between the time and that status. When what is before the time reads in more than one way, the event has it as it was written and names no address. Test: `test/parsers/web/traefik.test.ts`, "reads the request that was made" and the three after it.

What is left is not of the reader. What is before the time is the client's, so the text of Traefik is not proof of who asked, and only its JSON is. `docs/GUIDE.md` says it to whoever has the text, and `docs/THREAT_MODEL.md` has it among what remains.

## UNSEEN-R04 — A request that the server answered was read as garbage (2026-12-27, review)

Fixed in `8946e8d`. Severity: medium. A request line was one only as `METHOD SP target SP HTTP/x` (S1-04). nginx takes more than one space between its parts, and both nginx and Apache still answer a request without a version, which is of HTTP/0.9. Each was `http_malformed`, with no method and no address, and the rules of SigmaHQ that ask for a `GET` found nothing in it.

Shown with nginx 1.24.0 and Apache 2.4.58: the same SQL injection raised _SQL Injection Strings In URI_ asked for as usual, and nothing as `GET /buscar?q=...` without a version, which both answered with 200, nor with two spaces in nginx. The line that Apache writes of such a request was already among the ones that S68 recorded (`written/apache-vhosts.txt`), counted as malformed.

Now the line is read as the servers read it. A request without a version is one when its target is a path, so two words of a scanner are still none, and what the servers refuse (a tab between the parts, a space in the address) stays `http_malformed`. This reverses a part of S1-04. Test: `test/parsers/web/served.test.ts`, "a request that the server answered".

## UNSEEN-R05 — The path of a request had the site in it (2026-12-27, review)

Fixed in `e023757`. Severity: low. A client may write what it asks for with the site: `GET http://shop.example/wp-login.php HTTP/1.1`. nginx, Apache and Caddy answered it as they answer `/wp-login.php`, and each wrote the address as the client did. `cs-uri-stem` and `url.path` were then `http://shop.example/wp-login.php`: a search for the path, and a rule that asks for one or for how it begins, did not find the request.

No rule that is loaded today changes what it finds. The only one for a web server that asks for a whole path (`web_cve_2021_26858_iis_rce`) also looks for it in the line. A rule written in the dashboard with `startswith` would have missed it.

Now the stem and the query are read after the site, as the mapping of a FortiGate already does with a whole address (§5.10), and `url.original` is what was written. Test: `test/parsers/web/served.test.ts`, "a request for an address with its site".

## UNSEEN-R06 — A method that is not a word of letters was no request (2026-12-27, review)

Fixed in `9145e92`. Severity: medium. The method of a request had to be a word of at most 32 letters, digits, `_` and `-` that begins with a letter. A method is any token (RFC 9110, 5.6.2). nginx takes capitals, `_` and `-`, however many, and Apache every token, and each passes it on to the application. PHP runs the page whatever the method says.

Shown with nginx and Apache in front of PHP-FPM 8.3.6: a page of the plugin that _WordPress Wp2shell Webshell Plugin Access_ looks for, which is critical, and `?q=../../../etc/passwd`, got an answer of 200 when asked with `GE.T`, `G!T`, `GET~`, `_GET` or a method of 40 letters. Each was `http_malformed`, and neither that rule nor _Path Traversal Exploitation Attempts_ raised its alert. 34 of the 89 rules for a web server read the path or the query and ask for no method. (The message of the commit says 37: three of those read other fields.)

Now the method is any token of any length. What a client of TLS says first has a backslash where the servers escape it, which no token has, so it is still garbage. A request with an odd method that nginx refused is a request with its `400` now, and no longer garbage. Caddy, Traefik and Nginx Proxy Manager say the method apart, and their readers already took it as written. The reader takes the same time: 0.2 ms for a line of 60,000 characters made to be slow, before and after. Test: `test/parsers/web/served.test.ts`, "a method that is not a word of letters".

## UNSEEN-R07 — A header of Caddy after the first 8,192 characters was looked at by no rule (2026-12-27, review)

Fixed in `857d278`. Severity: medium. S70-01 says that `message` stays in 8,192 characters because "what the line says is in the fields", and S70-02 looks for the words of a rule in both. Caddy writes every header of a request, and only the user agent and the referer are fields. So a header after those characters was nowhere that a rule looks. No field was cut, so the event did not say `log.flags: truncated` and `centinela-web-request-cut` did not raise anything either: for whoever looked, the request was whole.

Shown with Caddy 2.6.2, which answered 200 to each: a request with Log4Shell in a header of its own raised _Log4j RCE CVE-2021-44228 Generic_ asked for as usual, and nothing behind an address of 8,200 letters, behind a user agent of as many, or behind another header. A header of half a megabyte was whole for the rule of S70-04.

Now, in a line that is longer than `message`, the headers are a field, `http.request.headers`: `Name: value` as the client sent them, one in each line. The same for the ones that Traefik is told to keep; the configuration of the panel keeps two, which are fields already. Headers of more than a field keeps are cut there and the event says so, which is what the rule of S70-04 looks for, and its guide names the field. A line that `message` holds whole has no such field, so an ordinary event keeps what it kept. A request of a megabyte costs what it did: 12 ms to read at most and 2 ms for the rules. Test: `test/parsers/web/headers.test.ts`.

## UNSEEN-R08 — A line of JSON could say what PostgreSQL does not keep (2026-12-27, review)

Fixed in `17a97ab`. Severity: low. JSON writes half a surrogate pair as `\ud800`, so a line can say one without having it. The readers of Caddy and of Traefik gave the texts of such a line to the event as they were decoded. PostgreSQL refuses half a pair in `jsonb`, and a refused event is never evaluated (§2.3): of two requests with the same SQL injection, the one with `&x=\ud800` behind it raised nothing. `buildEvent` says that "nothing of the event has what the database refuses" and took out only the NUL character.

Neither server writes that escape by itself, so it takes somebody who writes in its log or has the token of the host. The other eleven sources were tried in the same way, 5,000 lines made for it among all of them, and gave none.

Now `buildEvent` takes half a pair out of every text too. 5,000 such lines of Caddy took 3.29 s to be refused one by one, and take 1.00 s to be stored, as 5,000 ordinary ones do. Tests: `test/parsers/web/storable.test.ts`; `test/parsers/common.test.ts`, "leaves no half of a pair in an event".

## UNSEEN-R09 — A password that failed by keyboard-interactive was no failed sign-in (2026-12-27, review)

Fixed in `03654aa`. Severity: high where a server takes that method, which is not how Debian, Ubuntu and Red Hat come. Keyboard-interactive is how PAM asks for a password or for a code. OpenSSH takes it unless its configuration says no; FreeBSD leaves it on, and so does whoever has a second factor. The client chooses the method.

Of an account that exists, sshd writes `Failed` of a method that is not `password` only from the fourth failure of a connection on. Of the first three all that it writes is `error: PAM: Authentication failure for U from IP`, which was read as `other`, with no user and no address. S62 tried a server with passwords and one with keys, and not this.

Shown with OpenSSH 9.6p1 and `KbdInteractiveAuthentication yes`: twelve wrong passwords for one account in 31 seconds, three in each connection, left twelve of those lines and no `Failed`. `centinela-ssh-bruteforce` raised nothing, however many connections, and neither did `centinela-ssh-password-spraying` for one password in each account, nor the two alerts for whoever gets in afterwards.

Now that line is a failed sign-in. For an account that is not there it says `illegal user`, and the `Failed` line that always comes then, with the port, stays the failure, so such a try counts once. From the fourth failure of one connection sshd says each twice, and both count: six failures of a connection are nine. It is the one place where a line more is counted, and only in a connection that had four already. Test: `test/detection/ssh-keyboard.test.ts`.

## UNSEEN-R10 — A line separator in a command hid the line of sudo (2026-12-27, review)

Fixed in #128. Severity: medium, for it takes somebody who runs commands on a machine that is watched. In a regular expression of JavaScript `.` does not match a carriage return, U+2028 nor U+2029, and `\S` takes the last two and the other spaces of Unicode for a space. The expressions that read auth.log were written as if a line had none of them. sshd escapes what a client says. sudo writes a command and its directory as they came, and useradd, usermod and gpasswd write a name as it is (`useradd --badname`).

Shown with sudo 1.9.15p5, shadow 4.13 and rsyslog 8.2312, as Ubuntu 24.04.5 has them. `sudo id x<U+2028>y` by an account that is not in sudoers left a line of auth.log that was refused as `not a syslog line`: _Sudo attempt by a user not in sudoers_ was not raised, and without the character it was. From the journal and through the collector, which read the message with the same expressions, the event was `other` and nothing said so. A directory with the character (`PWD=`) did the same to a command that sudo ran. An account made with the character in its name and put in the group `sudo` raised none of _Local user account created_, _User added to a privileged group_ and _New account added to a privileged group_ from auth.log, where each of the fourteen lines with the character was refused. From the journal and through the collector the lines of useradd and usermod were read, and the one of `gpasswd` was `other`, so the last two were not raised when it was `gpasswd` that put the account there. It is in 0.4.2 too.

Now every expression of `linux-auth.ts` and `linux-auth-messages.ts` has the `s` flag and reads a word up to the next space of ASCII, which is what those programs put between two. A test holds the kind and not only the case: of the 180 lines that were recorded, wherever a letter leaves a line what it was, so does each of a carriage return, U+2028, U+2029, U+0085, U+00A0 and U+3000. Those are 9,479 places; before, 31,423 of the 54,198 tries at the places that there were lost what the line was. Of 17,856 lines made to be slow, to 262,144 characters, none throws and the slowest takes 4 ms, as before. Test: `test/parsers/separators.test.ts`, with `test/parsers/recorded/ubuntu-24.04-separator.log`.

## UNSEEN-R11 — A log with the line ends of Windows was refused whole (2026-12-27, review)

Fixed in #128. Severity: low, for nothing of it is silent, but such a file is of no use. A line of a delivery of text ended at the line feed and kept the carriage return before it: a test held that `a\r\nb` is `a\r` and `b`. The parsers of auth.log, nginx and Apache take no line that ends with one. So of a log that was saved or copied on Windows and sent as text, by the upload page, by the command that reads a file or by a script, every line was refused: the 162 lines of the auth.log that was recorded (`not a syslog line`), and each of 28 that nginx wrote and of 56 that Apache wrote (`not an access log line`). They were counted and shown as refused, and nothing in them raised an alert. The page that says which log a file is (S72) did not know such an auth.log, and took such a log of nginx for one of Traefik, whose parser reads it. But for that page it is in 0.4.2 too.

Now the carriage return before a line feed is of the line end: in a delivery (`ingest/body.ts`), for the command (`ingest/lines.ts`) and where a file is recognized. One that is anywhere else stays in its line. The line breaks at the end of a string of NDJSON, or of its `message`, were a space after it, and a failed password that a script sent with its line end was `other`, which no rule counts. They are where the string ends now. A host that was added in the dashboard sends the logs of a Linux, which have none of this.

Tests: `test/ingest/windows-line-ends.test.ts`, with each log that was recorded as a delivery and as a file; `test/ingest/body.test.ts`; and `test/ingest/recognize.test.ts`, which also holds that a file of JSON saved on Windows is no log and that reading it ends, which is how the upload page reached S68-R01.

## UNSEEN-R12 — The same character in a request, where nginx does not escape it (2026-12-27, after the review)

Fixed in #128. Severity: low, for it takes a format that somebody wrote. The review left it as something that was not tried. `log_format` of nginx has `escape=json` and `escape=none`, and one of them with the text of `combined` is what is written to read an address with accents. nginx 1.24.0 with each was asked for an SQL injection whose path has U+00A0, U+2028, U+2029 or U+3000. It answered 200 and wrote the character as it came, and the request was `http_malformed`, with no path and no query. No rule that asks for a `GET` looked at it.

Now the expressions of `web/access-log.ts` and `web/proxy-manager.ts` read a word up to the next space of ASCII and `.` is any character, as those of auth.log do since R10. The test holds the kind in the same way, with the lines of `test/parsers/web/written` that nginx and Apache wrote: `test/parsers/web/separators.test.ts`.

## What was looked at and is as it says

- **The lines that nobody could read (S59).** Of each reason of a stream the first three and the last three stay, in the call, between calls and in the row, and how many there were is added and never replaced. The reasons are a short list: 355,000 lines made to be wrong gave fifteen different ones at most for a source, and none has anything of the line in it, so nobody makes rows by writing. A line is shown as text in a `<pre>`, with the characters that are not seen written out (S55), and no page of the dashboard writes HTML of its own. What S59 left open is as it says: a line in the middle of many of one reason is counted and not kept.
- **What reads a delivery (S69).** 24 MB of each of seventeen bodies made to be slow, in pieces of 64 KB: nothing is thrown and nothing grows faster than the body. The slowest are 387,000 lines that are not JSON (5.3 s) and six lines of 4 MB of nested arrays that are cut (5.6 s); see what can be better.
- **The parsers, to the lengths that S68 to S70 raised.** 174,000 lines made from real ones of the thirteen sources, with one of 93 fillers at each of their marks, to 20,000, 65,536, 262,144 and 1,048,576 characters. None throws, and the time grows with the length alone: 300 ms for each megabyte at the worst, in a journal entry with a field that is a list of thousands of texts.
- **The rules, with those events.** 23,000 events with a field of 32,000 or 140,000 characters of each filler, with every rule: 7.5 ms the slowest, and none throws. S70-01 says 14.8 ms for a text with everything that the rules look for.
- **What whoever writes in a log can cost.** A request of a megabyte to Caddy, with its header of letters, quotes, control characters or words that the rules look for: 12 ms to read and 4 ms for the rules at most.
- **A word in a long field of Windows.** Behind 8,300 letters in a field of the event it is found, as S70-02 says.
- **Who asked, in nginx and Apache.** 28 requests written to break a line (a user with spaces, brackets, quotes and line breaks, a host with a quote, headers that end like a line) through nginx, the three formats of Apache and Caddy: none was refused, and each event had the address that the server saw.
- **The two formats of Nginx Proxy Manager.** Each part is a variable of nginx, which escapes it, and the lines that S68 recorded have what somebody would try.
- **A sentence of MikroTik is read from its end (S66-02).** What a client of DHCP calls itself is not a sign-in, with topics or without them.
- **A line separator in a request.** nginx 1.24.0 and Apache 2.4.58 write U+2028 as `\\xE2\\x80\\xA8` in the address, the user, the referer and the user agent, and sshd writes it in octal in a name. In the JSON of Caddy and of Traefik it is inside a text, and in the text of Traefik, in a line of a FortiGate and in one of a MikroTik it was put at every place: each line is what it was.
- **The correlations of S62 to S66 count what their guides say**, but for what R09 and the first thing to decide say. Capitals do not make another account (S63-09).

## For David to decide

Decided after the review: such a line counts for what it says (S75-05).

**rsyslog folds the lines that repeat, and a folded line counts once.** Ubuntu has `$RepeatedMsgReduction on` in `/etc/rsyslog.conf`. Six failed passwords of one SSH connection for an account that exists are two lines in `auth.log`, the second one `message repeated 5 times: [ Failed password for ...]`. The parser reads it (`syslog.repeat_count`, S1) and nothing uses the number. With OpenSSH 9.6p1 and that rsyslog: 24 failed passwords in four connections one after another, in 68 seconds, were eight events and raised nothing. In four connections at once the lines of each are between those of the others, none is folded, and the tenth raised `centinela-ssh-bruteforce`. For a name that is not there nothing is folded, because PAM writes a line between each two. The journal folds nothing, and the panel already says to choose it where there is one, so this is about whoever chose `auth.log` or uploads one.

- _Count such a line for what it says_, in `event_count` alone: `repeat_count` matches in place of one, at most as many as a group keeps. It is some twenty lines in `correlation/state.ts`, `tally.ts` and `closing.ts`. It is the one that the reviewer would choose. Its cost is that the engine would count one event several times, which the specification of Sigma does not say, and which SECOND-ENGINE-R01 just took out for another reason.
- _Say it in the guide_, with the line of rsyslog that turns it off. It costs nothing, and leaves it to whoever reads.
- _Leave it_: `docs/DETECTION.md` has it among the known gaps since this review.

## What can be better, most useful first

1. **A bound for how deep a line of JSON goes.** No log nests more than a few levels. A line of 4 MB that opens arrays and closes none takes a second in what reads a delivery, most of it in `JSON.parse`, and nobody else is served meanwhile. Whoever has a token can keep the server busy for 5.6 s with each delivery, and with what a token brings in a day (5 GB) for some nineteen minutes. That is within what the threat model accepts of a token; counting the depth before parsing would take most of it away.
2. **An address of IPv6 is one of 2^64 that its owner has.** Every rule that counts by address takes each for another source. Counting by the first 64 bits would close it for all of them at once.
3. **A sample of the refused lines that their order does not decide** (S59, left open). The three with the lowest digest, keyed with a secret of the server, are the same for the same input and cannot be pushed out by sending lines before and after.
4. **A line of text longer than 8,192 characters could say so.** The threat model has that its rest is not seen. Marking the event `log.flags: truncated` would let a search find them. A reverse shell behind 8,300 spaces in a line of the journal raised nothing and nothing said that there was more.
5. **The rules of SigmaHQ for SQL injection and XSS ask for a `GET`.** The same query with `POST` or `HEAD` raises nothing. A rule of Ámbar's own without the method would see them.
6. **Say when the fields of an event were more than are kept**: 256 of Windows and 256 pairs of a FortiGate are read and the rest is left out without a word. Nobody outside was found who decides how many there are.
7. **The guides of the rules that count do not say what goes below them.** `docs/DETECTION.md` does now, in one place. Only the one of Microsoft 365 says that many addresses are not seen.
8. **More than a hundred addresses in a forwarding of Microsoft 365 are not read** (`MAX_FORWARDING_ADDRESSES`), and the rest counts as inside. Exchange lets a rule forward to ten, so nobody was found who reaches it; reading past the limit as outside would cost a line.
9. **Apache writes `""` for a user that is empty**, and the event has that as its user.

## What could not be shown

- **Traefik,** in the review. Its binary could not be had on the machine, so what it writes was read in its source, and what Go hands it was tried with a server of the standard library. The same day, before this was merged, a Traefik 3.8.3 was asked over HTTP/2 for an address with spaces, for one with quotes and the end of another request in it, and with ` - ` and with a brace in `X-Forwarded-For`. It writes all of them as they came, and Ámbar read each request for what it was, from its text and from its JSON.
- **Caddy 2.10.** The one of Ubuntu is 2.6.2, which has no `client_ip`.
- **Fluent Bit.** It was not built. The lines were given to the parsers and to what reads a delivery as the earlier sessions recorded that it sends them.
- **A FortiGate, a MikroTik, a domain controller and Microsoft 365.** There was none. Two things were only thought and are not findings. First, whether a FortiGate escapes a quote inside a value: if it does not, whoever writes the value adds pairs after it, and a key keeps its first value, so they would only set the ones that come later in the line. Second, an account written in another way that the server takes for the same (`ana@corp.example` as an enterprise name in Kerberos, `CORP\ana` in a VPN that asks a RADIUS) would have a count of its own, since only capitals are left out.
- **A server on Windows.** There was none. That nginx and Apache write their logs there with the line ends of R11 is what their code says, and it was not seen; what was tried is a log of Linux with those line ends. Nor was Fluent Bit given such a file.
- **Other versions.** Each program is the one of Ubuntu 24.04.5.
- **The dashboard in a browser.** How a refused line is shown was read in the code and in its test.
