# Sessions S32 to S36 review

Whoever wrote these sessions read them again on 24 December, before the last three were merged: accounts, cases, notifications, reports, and tasks and actions. That is worth less than somebody else doing it, and it does not take the place of the review of S42. It was done on the branch `review/s32-s36`, from `feat/response`. Each suspicion became a test that failed, or a measurement, before any code changed. Nothing was added that the product did not do.

Two things that it found were of S36, which was not merged yet, and are fixed there: a request that somebody approved while the server was going off was sent when it came back, hours later (S36-08), and nobody was told that an action was approved and not done (S36-11).

## S32-S36-R01 — Closing alerts and raising them could stop each other (2026-12-24, review)

Severity: medium. The alert sink takes the open alerts into which new events fold, and whoever closes a case, closes several alerts or adds an exception takes theirs. The first took them by when they were last seen, and the others in the order in which PostgreSQL found them. When two of them had an alert that the other one wanted, PostgreSQL waited a second and ended one of the two: the analyst got an error 500 and nothing was closed, or the alerts of a batch were held until the next one. No alert was lost, because the pipeline writes them again.

It is as old as the first button that closes several alerts (S4). The cases (S33) made it common: closing one changes up to five hundred alerts at once, most often while the attack goes on. Seen with everything at the same time against a real server, with a program that attacks some hosts, opens and closes cases as four people do, and answers badly to one message in five: once in two minutes and a half, between a batch of events and somebody who closed a case. After the change it did not happen in two minutes, which would prove little without the test.

Now everybody takes them by id. The lock is also the one that lets others refer to an alert, so putting it in a case does not wait for it. Test: `test/db/alert-locks.test.ts`, "do not wait for each other", with whoever closes them and with new events.

## S32-S36-R02 — Passwords and codes that were sent at once were more tries than they should (2026-12-24, review)

Severity: low. It is told in S32-14, with what it changes. A code was compared if the account was not waiting when the request came, so of thirty that came together 27 were compared and not five. Since the server checks four passwords at a time, in an installation it was three tries more in each turn. Tests: `test/auth/second-factor.test.ts`, "takes as many codes from whoever sends them all at once", and `test/auth/login-burst.test.ts`.

## S32-S36-R03 — A summary that takes long held back the alerts (2026-12-24, review)

Severity: low. The notifier takes a destination while it makes its message, and an alert that is raised writes a notice that refers to that destination. The lock was one that does not let others refer to it, so the alert waited, and with it the events behind it. Most messages take a few milliseconds. The summary of a week goes over all of its alerts, once a week. The notifier now takes the lock that lets others refer to the destination and still keeps another notifier away. Test: `test/db/alert-locks.test.ts`, "a long summary does not hold back an alert".

## S32-S36-R04 — Two ways to write the address of whoever hosts the machine (2026-12-24, review)

Severity: low. THREAT_MODEL.md says that a webhook never goes to a link-local address, which is where the providers of the cloud tell a machine its credentials. `https://[::ffff:169.254.169.254]/` is that address inside one of IPv6 and was taken, and so was `http://[fd00:ec2::254]/`, which is the same service of AWS among the private addresses of IPv6. Only an administrator can write one, what is sent is a message that such a service does not take, and only the status of its answer is shown, so nothing could be read with it. Both are refused now, for notifications and for actions. Test: `packages/shared/test/destinations.test.ts`.

## What was looked at and is as it says

- **Roles.** Each endpoint of S32 to S36 is in the table of `test/auth/roles.test.ts`, which tries them all as each role.
- **Two people at once in a case.** Whatever changes a case takes it first, and so does the responder. Of an approval and a rejection at the same moment one is taken, and the other one is told.
- **Sessions.** The role and the state of the account are read with each request. Its streams end when it is disabled or gets another password.
- **What others wrote.** Titles, comments, reasons, names of hosts and of rules go to Slack, Teams, Telegram, mail and webhooks as text, and none of them can end a header or a line of the conversation with a mail server.
- **The evidence.** The two readings of the file give the same bytes, and the pages between them do not lose or repeat an event at the same millisecond.

## Left open

- **The report of a case can take too long on a day that PostgreSQL has not looked at yet.** In the same run one report of 58 was given up after twenty seconds (`422`). Without statistics of a day, PostgreSQL looks for each event of the evidence by its time and not by its id: more than 100 seconds for 18,000 events in a day of 720,000, and 61 milliseconds with them. PostgreSQL takes them by itself in about a minute, so it needs a day that fills in its first minute, or a database that was just brought back from a copy. Asking again a minute later works. The restore of S45 has to end with `ANALYZE`, and does.

- **Many tries from many addresses** are still as many as there are addresses (THREAT_MODEL.md, distributed guessing). S41 counts an IPv6 client by its prefix.
- **While the database is down** the notifier and the responder write an error in the log every three seconds. **Resolved** in [S46](S46.md): each says it once.
