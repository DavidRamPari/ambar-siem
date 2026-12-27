# Sessions S40 to S47 review

Whoever wrote these sessions read them again on 25 December: passkeys and the provider of the organization, the seals and the keys, the room of the disk, the installation, the upgrades, the copies, Health and the reference of the API. As with [S32 to S36](S32-S36-review.md), that is worth less than somebody else doing it and does not take the place of the review of S42. It was done on the branch `fix/second-reading`. Nothing was added that the product did not do.

This time the reading had two programs beside it. One sends each request of the reference as it should be, and then with one odd thing in each place of its path, its query and its body. The other one spoils the lines of every source, as they come from the generator and from real machines, and sends them.

What it found in the sign-in with a provider, before that was merged, is fixed there. Okta and GitLab answer with an error when they are asked to let somebody choose between several accounts, so only Google, Microsoft and whoever says that they know how are asked. And the log of the server had the address with which a provider sends the browser back, which has a code in it.

## S40-S47-R01 — A null character was an error of the server (2026-12-25, review)

Severity: low. PostgreSQL keeps no text with the character U+0000, nor compares with one, and fails. Seventeen endpoints passed one on: the filters of events and of alerts, the notes, the names of what is made, and the user name of a sign-in, for which nobody has to be signed in. The answer was a 500 and a line in the log. Nothing was read nor changed by it, but an error of the server is what somebody looks at when something is wrong, and anybody could make as many as the limit lets.

Some fields refused it already, each with a rule of its own, and whoever writes the next field has to remember it. Now it is refused in the one place through which every request goes, `http/validate.ts`, with the half of a character that JSON lets one write and PostgreSQL does not take in a `jsonb`. The program that found it stays as a test, `test/odd-input.test.ts`. It has every request of the reference, and one that is added and is not there makes it fail.

## S40-S47-R02 — The settings of a copy could say what the server runs (2026-12-25, review)

Severity: low. It is told in S45-11. Tests: `test/deploy/ambar.test.ts`, "takes from its settings only what Ámbar knows".

## S40-S47-R03 — The reference did not say which days the matrix of ATT&CK takes (2026-12-25, review)

Severity: low. `GET /attack` takes `from` and `to`, and neither the page nor the OpenAPI document had them. Its schema is the one of a range of time with one more check, and the generator read only the first name that it came to. Nothing else was missing. Test: `test/reference.test.ts`, "says all that a path and a query can have".

## What was looked at and is as it says

- **What arrives.** 150,000 spoiled lines of the ten sources: with pieces cut, repeated or put in other places, dates of the year 0 and of the year 275760, numbers that fit nowhere, null characters, broken XML and JSON with something else in each place. None was an error of the server, no batch took longer than a good one, and the pages that read what was stored went on answering.
- **Passkeys.** The number that was signed, what it was for, the page, the name of the site, whether the device knew who it was, the key and its strength, and the counter are each compared, and each has a test that changes only that.
- **The provider.** What began in one browser does not end in another, a code is good once, and an account is connected by its owner in a session that is still open.
- **Two at once.** The links of the audit log are taken at the end of a transaction, after everything else, so nobody waits for somebody who waits for them.
- **The first administrator.** Without the code of the installation nobody creates one, and with an administrator there is nothing to create, whatever the code.

## Left open

- **The log of nginx has the address with which a provider sends the browser back.** Its code is good once, and only for whoever has the secret of the client and the cookie of that browser. **Resolved** in [S61](S61.md).
- **Whoever can write in the folder of the copies decides what Ámbar has when one comes back**, accounts included (THREAT_MODEL.md, S45).
