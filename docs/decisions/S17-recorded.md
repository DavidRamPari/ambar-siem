# Decisions — S17, after reading a real tenant

S17 built the Microsoft 365 connector from Microsoft's documentation, without a tenant ([S17.md](S17.md), S17-16). Since 8 December 2026 a connector in David's lab has read one: a Microsoft 365 Business Basic trial with one account that signs in with a second factor. On 21 December, 32 of its 280 records were anonymized and added to the tests. This file records what they showed. Its entries are numbered `S17-TNN`.

## S17-T01 — 32 records of a real tenant are in the tests (2026-12-22)

They are in `packages/server/test/connectors/m365-recorded.ndjson`, one per line, in the order they happened: nine of three sign-ins, with their second factor, on a computer and on a phone; four changes that signing in makes to the account, such as a passkey registered; seven of the mailbox, with mail read, written and sent and a folder's permissions changed; and twelve that Exchange and Entra ID write about a new tenant on their own. The other 248 repeat these shapes or are more of Exchange's installation.

**How they were anonymized.** On the machine that holds them, so that only the result left it. The tenant, the accounts, their object ids, mailbox ids, SIDs and passport ids, every address, every message id and subject, session and token ids, the telephone's name and push token, the key identifier of a passkey and the names of Microsoft's servers were replaced, the same value always by the same placeholder, and every time was moved by one constant, so the order and the gaps are the real ones. Ids of Microsoft's own applications stay, because they are the same in every tenant and rules test them. The 780 values replaced were then searched for in the result. One was found, a common word that is also part of the name of an Exchange service. Every line was read before it was committed. `test/connectors/m365-recorded.test.ts` fails if an id, an address, a name, a token or a key that is not a placeholder is ever added to the file.

`npm run captures:sanitize` was not used: it knows addresses, names and SIDs, but not the ids inside Microsoft's records, the JSON that some fields hold as text, or a passkey's identifier.

**What they prove.** The parser reads all 32, the connector stores each once, and the rules raise nothing on them, which is right: it is one person signing in with a second factor and using mail. `test/connectors/m365-connector.test.ts` replays them through the connector, the pipeline and PostgreSQL.

**What they do not.** None of what the rules look for was recorded: wrong passwords, a role granted, mail forwarded outside, a second factor turned off or removed. Those tests still use records built from the documentation, so the connector stays experimental. The list in S17.md, "What David should record from a tenant", still holds for them.

## S17-T02 — `Not Available` is not an account (2026-12-22)

Nine of the 33 sign-in records the tenant sent say `"UserId": "Not Available"`. They are the steps of a second factor (`RequestType` `SAS:BeginAuth` and `SAS:EndAuth`, `UserType` 4). The account is in `UserKey` and in `Actor`, as its object id, which is also the `UserKey` of that account's own sign-ins. Microsoft's schema does not mention the value.

The parser took it for a user name, so the steps of every account were one account called `not available`. `centinela-m365-bruteforce` counts failures by account. Ten people who each let one approval expire within ten minutes raised "Many failed Microsoft 365 sign-ins for one account", and the next step that anyone completed raised "Microsoft 365 sign-in after many failures for the account", both `high`. In the lab, with one account, it never came to ten.

Now such a record takes the account's object id as its user, in lower case. Ten missed steps of one account do raise the brute force, which is what an attacker who has the password and keeps asking the owner to approve looks like. A record whose `UserKey` is not an object id either has no user and takes no part in a correlation by account (ARCHITECTURE §6). `UserId` keeps Microsoft's words among the fields.

The object id is less readable than a name. The parser reads one record at a time and cannot look the name up; searching for the id finds the account's other sign-ins, which carry both. Events stored before the change keep the name they had.

## S17-T03 — The error number is `ErrorNumber` (2026-12-22)

The schema calls the AADSTS code of a sign-in `ErrorCode`. The tenant's 33 sign-in records call it `ErrorNumber`, and none has an `ErrorCode`. The parser read only the documented name, so the number never took part in the outcome. Nothing was read wrongly in the lab, because the two failures also say `UserLoginFailed` and carry a `LogonError`; a record with only the number would have been a success. Both names are read now, and either one other than `0` is a failure. The records the tests build use the real name.

## S17-T04 — Seen, and left as it was (2026-12-22)

- **A sign-in that waits for the second factor counts as failed**, as S17-09 decided. The recorded one is `UserLoginFailed` with 50074, `UserStrongAuthClientAuthNRequiredInterrupt`: the password was right. Microsoft's own brute-force rule for its portal also counts that number as a failure ([SigninBruteForce-AzurePortal.yaml](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/SigninBruteForce-AzurePortal.yaml), read on 22 December). One person needs ten in ten minutes to raise the alert.
- **`ClientIP` is not null in sign-ins.** The schema says it is for Entra ID records. All 33 carry the address there and the same one in `ActorIpAddress`. The parser already read `ClientIP` first.
- **Some Exchange records carry Microsoft's own address or a loopback address** as the client: a server acted on the tenant. They are stored as they come.
- **A client secret works.** S17-02 left open whether Microsoft accepts one for this API. The connector has used one since 8 December.
- **Records come late, and by kind.** Between the time of a record and the moment it was stored, by a connector that asks every five minutes, and leaving out the first day, whose records were already waiting: Exchange administration, 5 minutes at the median and 8 at most (142 records); sign-ins, 4 hours at the median and 8.5 at most (33); mail, the same as sign-ins (24). An alert on a sign-in can therefore be hours late whatever Centinela does.
