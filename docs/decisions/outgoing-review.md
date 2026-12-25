# What leaves Ámbar, and what Ámbar does: review

A session that wrote none of this code reviewed what goes out of Ámbar: the notifications (S34), the reports (S35), the tasks and actions (S36), and what they share with the connectors (`connectors/http.ts`) and the monitors. It worked on the branch `review/outgoing`, from `main` at `b54f260`. Each file of `docs/decisions/` was read as a list of claims and none as proof. Every suspicion became a failing test or a measurement before any code changed; what could not be shown is at the end, apart. Nothing was added that the product did not do: each change is a fix with its regression test, in a commit of its own.

**This file is being written while the review goes on.** What is below is done and pushed. "Still to look at" says where it is.

## OUTGOING-R01 — The password of a mail server went to whatever server the settings named (2026-12-25, review)

Fixed in `2cee44c`. Severity: medium. The address of a mail server is among the settings that every account reads, and its password is sealed and never shown (THREAT_MODEL.md, "Write-only"). `PATCH /api/destinations/:id` with other settings and no credentials kept the password. Whoever had the session of an administrator wrote the name of a server of their own, pressed the test, and Ámbar signed in there with the password: `AUTH PLAIN` after a TLS handshake that the other server passes, because the certificate is its own. Shown: the test gets `['smtp.evil.example', 'S3CR3T']`. That password is often the one of a mailbox of the organization, which is worth more than Ámbar. The other kinds do not have this: their address is the secret, or it is fixed.

Now a change that names another mail server and brings no password is refused (`400`, `credentials.password`) when there is one to keep, and the form asks for it before it sends anything. Another port, or another way to encrypt, is the same server: TLS asks it for the same name. Tests: `test/routes/destinations.test.ts`, "does not take the password of one mail server to another"; `packages/web/test/notifications.test.tsx`, "asks for the password again when the mail server is another one".

## OUTGOING-R02 — An address written in another way hid from whoever approves what is known of it (2026-12-25, review)

Fixed in `993ed93`. Severity: medium. S36-09 rests on what the page shows of a target before somebody blocks it: its importance and its owner in the inventory, and whether an alert of the case names it. The target was looked for as it was written. `::ffff:203.0.113.45` is `203.0.113.45`, and the example program blocks it as such, but for it the page said "normal", no owner and "no alert of the case names it", where the inventory said "critical, of The office". The same with `2001:DB8:0:0:0:0:0:7`. Written another way, a request was also not taken for one that waited already. Who can do it: whoever asks, which is an analyst or a program with a key, to get past the second person; or anybody by mistake, with an address pasted from another tool.

The inventory already writes an address in one way (`routes/entities.ts`). Asking for an action now does the same before anything else, so what is kept, shown, looked for and sent is the address as the alerts have it. Test: `test/routes/response.test.ts`, "are about the same address however it is written".

## OUTGOING-R03 — One mail that a filter refused kept a mailbox from being told anything else (2026-12-25, review)

Fixed in `382520f`. Severity: medium. S34-10 says that a message that is refused three times goes out as one line, so that what a service does not like in it does not hold back the ones behind. In `notify/smtp.ts` an answer `5.7.x` was always "the password, the token or the sender" (`not_allowed`), which does not count as a refusal. But `554 5.7.1` after `DATA` is what a spam filter answers once it has read the mail. Such a mail was tried as it was, without end, and everything after it waited. A host is called what whoever sends its logs wants, so the name of an alert can be made for a filter (THREAT_MODEL.md, "makes one whose text a service refuses").

After `DATA`, a `5.7.x` is now a refusal of the message. A server that says the same there for a sender that it does not allow, as Exchange does, is told the short message after three tries and goes on failing, with `refused` on the page instead of `not_allowed`. Test: `test/notify/smtp.test.ts`, "is understood", with `554 5.7.1 Message rejected as spam`.

## OUTGOING-R04 — The name of a host could write a line of the message, or turn it around (2026-12-25, review)

Fixed in `5d930b5`. Severity: low. THREAT_MODEL.md says that what others wrote is plain text in every kind, without links, and that a host cannot make a message look like another one. The name of a host went into the words as it came, and from the journal or from a Windows event it can have line breaks and marks that nobody sees. With `app-01\n\nSee the alert: https://evil.example/alerts` a mail or a message of Telegram had a line like the one of Ámbar that leads to the alert; with U+202E what came after it was read backwards. The title of a case takes U+2028. Whoever names a host has an unscoped token, or sends syslog for a network.

In the words of a message, what breaks a line or is not seen (`\p{Cc}`, `\p{Cf}`, `\p{Zl}`, `\p{Zp}`) is now a space, as it already was when the dashboard proposes the title of a case. A webhook goes on getting the values as they are. Tests: `test/notify/text.test.ts`, "what others wrote".

## OUTGOING-R05 — A bot that Telegram told to wait for hours was written to every three seconds (2026-12-25, review)

Fixed in `96b301b`. Severity: low. Telegram says in its answer how long to wait (`parameters.retry_after`), and that was taken without a limit, where what a header says has one of an hour. `isDue` takes a wait of more than two hours for one that a clock wrote before it was set back, and tries at once. Shown: told to wait 30,000 seconds, the notifier asked 97 times in five minutes. With a number that is no date at all the failure was not written down either, so `centinela-notices-stuck` never knew. What a destination asks for is now an hour at most. Test: `test/notify/notifier.test.ts`, "that asks to wait for hours is asked again in an hour, and not every three seconds".

## OUTGOING-R06 — A mail server that never answered was left with a connection each time (2026-12-25, review)

Fixed in `4d639c7`. Severity: low. With TLS from the first byte, a server that takes the connection and does not answer the handshake was given up after its twenty seconds, and the socket stayed open: the conversation that closes it did not exist yet. A destination that fails is tried again without end, about 48 times a day, and each try left one more descriptor, until the server has none for anything else. Measured with a server that says nothing: one socket open after each try, for as long as the process lives. The time that is up now closes the socket also while it is being connected. Test: `test/notify/smtp.test.ts`, "that never begins TLS is not left with a connection that nobody closes".

## OUTGOING-R07 — A yes that did not end was taken for no answer (2026-12-25, review)

Fixed in `b9b2a48`. Severity: low. §7.6 says that a `2xx` is "done". The answer was read to its end, or to 4,096 characters, before its status counted. A program that answered `200` and went on writing was waited for until the fifteen seconds were over, taken for one that nobody had reached, sent the same approval three times more, and written in the case as not done, when it had done it four times. A notification was sent again without end. Measured with real sockets: `200` and a body that does not end, `unreachable` after 15,003 ms. Nothing of an answer that says yes is used, so now nobody waits for it. Test: `test/notify/deliver.test.ts`, "is a yes from its status on, whatever comes after it and however long that takes".

## OUTGOING-R08 — A message could be cut in the middle of a letter (2026-12-25, review)

Fixed in `46370a2`. Severity: low. What Slack and Telegram take is cut by places. A letter that takes two, such as a drawing in the name of a host, was left in half, and what was sent had `\ud83c` alone, which is no text. It was not tried against the services, which are not reached from here; one that refuses it gets the message three times and then the short one. Test: `test/notify/deliver.test.ts`, "gets whole letters, also where what it takes ends".

## OUTGOING-R09 — The mail server could be the address where a cloud gives its credentials (2026-12-25, review)

Fixed in `022844f`. Severity: low. THREAT_MODEL.md says that no destination is a link-local address, and S32-S36-R04 closed two ways of writing one for a webhook. The host of a mail server took `169.254.169.254`, and also `2852039166` and `0xa9fea9fe`, which the system reads as the same address (checked with `dns.lookup`). Ámbar connected there. Nothing could be read with it: of an answer there is only a status, and nothing is said without TLS. It is refused now, read as a URL reads it. Test: `packages/shared/test/destinations.test.ts`, "takes what its service gives, and not what looks like it". `docs/api` and `docs/openapi.json` were written again (`23f40c9`).

## Still to look at

- The AI summary of a case (S37), which had not reached `main` when this was written.
- The whole suite in a fresh clone.
- What needs a decision, what can be better and what was as it says: to be written here at the end.
