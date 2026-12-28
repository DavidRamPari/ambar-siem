# The API of Ámbar

Everything that the dashboard does goes through this API, so a program can do it too. It is JSON over HTTP, under `/api`.

These pages are made by `npm run api:reference` from the schemas with which the server checks each request, and in the tests each answer is held against them. For a program that reads it, the same is in [openapi.json](../openapi.json), in the OpenAPI 3.1 format. Until version 1.0 something may change from one version to another, and [its notes](../releases) say what.

## To send events

A machine sends with a token, which is made in Hosts, with the configuration of Fluent Bit, or in Security for anything else:

```bash
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: text/plain' \
  --data-binary @/var/log/auth.log 'https://ambar.example.org/api/ingest?source=linux_auth&host=web-01'
```

It takes up to 24 MB each time, and none of a line is read past 4 MB. A `200` says in `rejected` how many of the lines are not events or did not fit, and why the first ones are not. A `429` or a `503` says in `Retry-After` when to send the same again, and then nothing is lost. Send it again too when there is no answer, and with a `502` or a `504`, which are of the proxy while Ámbar starts again: what had arrived is then stored twice, and counts twice for the rules that count. With a `500`, try some times and then put it aside, because it may be of those lines. Any other `4xx` is of the request or of its token, and sending it again as it is does not help.

## To ask, and to change something

A program has a key, which somebody makes in Your account. It begins with `amb_` and goes in each request:

```bash
AMBAR=https://ambar.example.org
curl -H "Authorization: Bearer $AMBAR_KEY" "$AMBAR/api/alerts?status=new&level=high,critical"

curl -X PATCH -H "Authorization: Bearer $AMBAR_KEY" -H 'Content-Type: application/json' \
  -d '{"status":"acknowledged","note":"Ticket 1042"}' \
  "$AMBAR/api/alerts/01a2ac70-54c1-74c8-ad97-6280e5d8cb14"
```

A key reads, or it also works with alerts, cases, rules and exceptions, and never does more than the account that made it. No key does what is for administrators, and these pages say of each thing whether a key can do it. It lasts a year at most: then a `401` says why it does not work any more. It can ask 300 times a minute (`RATE_LIMIT_KEY_PER_MINUTE`), and have four live streams at once.

The dashboard has a session instead, with two cookies: the second one goes back in the header `X-CSRF-Token` in every request that changes something. To know of each alert when it happens there is no need to ask: a destination of the kind webhook gets it, signed ([What is connected](what-is-connected.md)).

## What every answer has in common

- **Lists** come by pages. `nextCursor` goes in `cursor` to ask for the next one, and is null in the last one.
- **Times** are in UTC: `2026-12-25T08:00:00.000Z`. A time in a query may have any offset.
- **Errors** are `application/problem+json`: `title` and `detail` say what happened, and `errors` what is wrong with each field, by its `path`.

| | What it means |
| --- | --- |
| `400` | Something in the request is not right |
| `401` | Nobody is signed in, or the key or the token does not work |
| `403` | The role of the account or of the key is not enough, the token is not for that, or the header of the second cookie is missing |
| `404` | It is not there |
| `409` | It cannot be done as things are now; the `path` of the errors says why, in one word |
| `413`, `415` | The body is too long, or of a type that is not taken |
| `422` | A search took more than twenty seconds; `detail` says it, and `errors` what to do about it |
| `429` | Too many requests: `Retry-After` says when |
| `500` | Something went wrong in the server, and its log says what |
| `503` | The database cannot be used now, or there is too much to do: `Retry-After` says when |

## Ingest

What the machines send. It takes a token of its own (`Authorization: Bearer …`), which is made in Hosts or in Security.

| | | For |
| --- | --- | --- |
| [`POST /api/ingest`](ingest.md#post-apiingest) | Lines of one source, as the machine writes them. The body may be compressed with gzip | a program, with its token |
| [`POST /api/ingest/upload`](ingest.md#post-apiingestupload) | A file that somebody uploads in the dashboard, with the session instead of a token. A line that is stored already is not stored again | analysts |
| [`POST /api/ingest/recognize`](ingest.md#post-apiingestrecognize) | Which log the first lines of a file are of. Nothing is stored | analysts |

## Events

What arrived, event by event.

| | | For |
| --- | --- | --- |
| [`GET /api/events`](events.md#get-apievents) | The events that a search finds, the newest first | whoever can look |
| [`GET /api/events/histogram`](events.md#get-apieventshistogram) | How many events a search finds, and when | whoever can look |
| [`GET /api/events/values`](events.md#get-apieventsvalues) | The most frequent values of some fields among the events that a search finds | whoever can look |
| [`GET /api/events/export`](events.md#get-apieventsexport) | The events that a search finds, as a file with 100,000 at most | analysts |
| [`GET /api/events/{id}`](events.md#get-apieventsid) | One event | whoever can look |
| [`GET /api/searches`](events.md#get-apisearches) | The searches that were saved | whoever can look |
| [`POST /api/searches`](events.md#post-apisearches) | Save a search | analysts |
| [`DELETE /api/searches/{id}`](events.md#delete-apisearchesid) | Forget a search | analysts |
| [`GET /api/archive`](events.md#get-apiarchive) | The days that left the database and are in files | whoever can look |
| [`POST /api/archive/restore`](events.md#post-apiarchiverestore) | Bring some days back, for some time | analysts |
| [`POST /api/archive/release`](events.md#post-apiarchiverelease) | Let days that were brought back go before their time | analysts |

## Alerts

What the rules found, and what somebody decided about it.

| | | For |
| --- | --- | --- |
| [`GET /api/alerts`](alerts.md#get-apialerts) | The alerts, the last to happen first | whoever can look |
| [`GET /api/alerts/histogram`](alerts.md#get-apialertshistogram) | How many alerts are like that, and when | whoever can look |
| [`GET /api/alerts/{id}`](alerts.md#get-apialertsid) | One alert, with its rule, its first 100 events and why it was triggered | whoever can look |
| [`PATCH /api/alerts/{id}`](alerts.md#patch-apialertsid) | Say how it goes: its state, how it ended and a note | analysts |
| [`POST /api/alerts/bulk`](alerts.md#post-apialertsbulk) | The same for several alerts at once | analysts |
| [`GET /api/stream`](alerts.md#get-apistream) | What changes, as it happens: `alert.created`, `alert.updated`, `case.changed` | whoever can look |
| [`GET /api/stats/overview`](alerts.md#get-apistatsoverview) | The numbers of the Overview | whoever can look |
| [`GET /api/exceptions`](alerts.md#get-apiexceptions) | What the rules leave out, those in force or those of before | whoever can look |
| [`POST /api/exceptions`](alerts.md#post-apiexceptions) | Leave something out of a rule, or of every one, for some days | analysts |
| [`POST /api/exceptions/reach`](alerts.md#post-apiexceptionsreach) | What an exception would have left out in the last 30 days; it changes nothing | analysts |
| [`PATCH /api/exceptions/{id}`](alerts.md#patch-apiexceptionsid) | Another reason, or more days from now on | analysts |
| [`POST /api/exceptions/{id}/end`](alerts.md#post-apiexceptionsidend) | End an exception now | analysts |
| [`GET /api/noise`](alerts.md#get-apinoise) | The rules that repeat the most | whoever can look |

## Cases

What people do about the alerts, together and with its history.

| | | For |
| --- | --- | --- |
| [`GET /api/cases`](cases.md#get-apicases) | The cases, the last to be opened first | whoever can look |
| [`POST /api/cases`](cases.md#post-apicases) | Open a case | analysts |
| [`GET /api/cases/people`](cases.md#get-apicasespeople) | Who can have a case | whoever can look |
| [`GET /api/cases/times`](cases.md#get-apicasestimes) | How many wait, and how long those of the last 30 days took | whoever can look |
| [`GET /api/cases/near`](cases.md#get-apicasesnear) | The alerts and the cases that could go with an alert | whoever can look |
| [`GET /api/cases/loose-alerts`](cases.md#get-apicasesloose-alerts) | The open alerts that are in no case | whoever can look |
| [`GET /api/cases/{id}`](cases.md#get-apicasesid) | One case, with all that was done | whoever can look |
| [`PATCH /api/cases/{id}`](cases.md#patch-apicasesid) | Another title, or somebody else | analysts |
| [`POST /api/cases/{id}/alerts`](cases.md#post-apicasesidalerts) | Bring alerts into it | analysts |
| [`POST /api/cases/{id}/alerts/remove`](cases.md#post-apicasesidalertsremove) | Take alerts out of it | analysts |
| [`POST /api/cases/{id}/comments`](cases.md#post-apicasesidcomments) | Write what was found or done | analysts |
| [`POST /api/cases/{id}/close`](cases.md#post-apicasesidclose) | Close it with its alerts, and say how it ended | analysts |
| [`POST /api/cases/{id}/reopen`](cases.md#post-apicasesidreopen) | Open it again | analysts |
| [`GET /api/cases/{id}/summary`](cases.md#get-apicasesidsummary) | What an AI would be told of it, to write a summary | analysts |
| [`POST /api/cases/{id}/summary`](cases.md#post-apicasesidsummary) | Have an AI write a summary of it, which stays in the case | analysts |
| [`GET /api/cases/{id}/guides`](cases.md#get-apicasesidguides) | What the guides of its rules say to do | whoever can look |
| [`POST /api/cases/{id}/tasks`](cases.md#post-apicasesidtasks) | Add something to do, in one’s own words or from a guide | analysts |
| [`PATCH /api/cases/{id}/tasks/{taskId}`](cases.md#patch-apicasesidtaskstaskid) | Say that it is done or not needed, or open it again | analysts |
| [`POST /api/cases/{id}/runs`](cases.md#post-apicasesidruns) | Ask for an action; nothing is sent until somebody approves it | analysts |
| [`POST /api/cases/{id}/runs/{runId}/approve`](cases.md#post-apicasesidrunsrunidapprove) | Approve an action, and then it is sent | analysts |
| [`POST /api/cases/{id}/runs/{runId}/reject`](cases.md#post-apicasesidrunsrunidreject) | Say no to an action | analysts |
| [`GET /api/cases/{id}/report`](cases.md#get-apicasesidreport) | The report of a case, as it is now | whoever can look |
| [`GET /api/cases/{id}/evidence`](cases.md#get-apicasesidevidence) | Every event of its alerts, once each, in a file whose SHA-256 is in the report | analysts |
| [`GET /api/reports/week`](cases.md#get-apireportsweek) | The summary of a week | whoever can look |

## Rules

What is looked for: the rules of the repository and those written in the dashboard.

| | | For |
| --- | --- | --- |
| [`GET /api/rules`](rules.md#get-apirules) | The rules | whoever can look |
| [`POST /api/rules`](rules.md#post-apirules) | Keep a new rule, which is off | analysts |
| [`GET /api/rules/new`](rules.md#get-apirulesnew) | The text to begin a rule with, from another rule or from an event | analysts |
| [`POST /api/rules/check`](rules.md#post-apirulescheck) | What is wrong with the text of a rule, and what it would do | analysts |
| [`POST /api/rules/try`](rules.md#post-apirulestry) | What the text of a rule would find; it keeps nothing | analysts |
| [`GET /api/rules/{id}`](rules.md#get-apirulesid) | One rule, with its text | whoever can look |
| [`PATCH /api/rules/{id}`](rules.md#patch-apirulesid) | Turn it on or off, or give its alerts another level | analysts |
| [`PUT /api/rules/{id}`](rules.md#put-apirulesid) | Another text for a rule of the dashboard | analysts |
| [`DELETE /api/rules/{id}`](rules.md#delete-apirulesid) | Delete a rule of the dashboard | analysts |
| [`GET /api/rules/{id}/versions`](rules.md#get-apirulesidversions) | Every text that a rule of the dashboard has had | whoever can look |
| [`GET /api/rules/{id}/playbook`](rules.md#get-apirulesidplaybook) | What to do when it is triggered | whoever can look |
| [`GET /api/playbooks/in-short`](rules.md#get-apiplaybooksin-short) | What some rules alert of, each in a sentence | whoever can look |
| [`GET /api/rules/{id}/hunt`](rules.md#get-apirulesidhunt) | The last time that it was run over the stored events | whoever can look |
| [`POST /api/rules/{id}/hunt`](rules.md#post-apirulesidhunt) | Run it over the stored events; it raises no alerts | analysts |
| [`POST /api/rules/{id}/hunt/stop`](rules.md#post-apirulesidhuntstop) | Stop it, and keep what it found | analysts |
| [`GET /api/attack`](rules.md#get-apiattack) | The matrix of ATT&CK, with the rules and the alerts of each technique | whoever can look |
| [`GET /api/coverage`](rules.md#get-apicoverage) | What the rules have to look at, and what is missing for the others | whoever can look |

## Who and what

The machines and the people that the alerts are about, and what others know of them.

| | | For |
| --- | --- | --- |
| [`GET /api/entities`](who-and-what.md#get-apientities) | Hosts, users or addresses, those that ask most for a look first | whoever can look |
| [`GET /api/entities/{kind}/{name}`](who-and-what.md#get-apientitieskindname) | One of them, with why it has its points of risk | whoever can look |
| [`PATCH /api/entities/{kind}/{name}`](who-and-what.md#patch-apientitieskindname) | How much it matters, who looks after it and a note | analysts |
| [`GET /api/inventory`](who-and-what.md#get-apiinventory) | The inventory, as a file for a spreadsheet | analysts |
| [`POST /api/inventory`](who-and-what.md#post-apiinventory) | Put an inventory in, or say what it would change | analysts |
| [`GET /api/indicators/lists`](who-and-what.md#get-apiindicatorslists) | The lists of threats | whoever can look |
| [`POST /api/indicators/lists`](who-and-what.md#post-apiindicatorslists) | A new list, with nothing in it | analysts |
| [`PATCH /api/indicators/lists/{id}`](who-and-what.md#patch-apiindicatorslistsid) | What is said of a list, and whether it is on | analysts |
| [`DELETE /api/indicators/lists/{id}`](who-and-what.md#delete-apiindicatorslistsid) | Delete a list | analysts |
| [`POST /api/indicators/lists/{id}/file`](who-and-what.md#post-apiindicatorslistsidfile) | Bring what a list has, or say what it would change | analysts |
| [`GET /api/indicators/lists/{id}/indicators`](who-and-what.md#get-apiindicatorslistsidindicators) | What a list has | whoever can look |

## What is connected

Where events come from, and who is told.

| | | For |
| --- | --- | --- |
| [`GET /api/hosts`](what-is-connected.md#get-apihosts) | The hosts, with their last signal | whoever can look |
| [`POST /api/hosts`](what-is-connected.md#post-apihosts) | Add a host: its token and the configuration of Fluent Bit | administrators |
| [`PATCH /api/hosts/{name}`](what-is-connected.md#patch-apihostsname) | After how long without sending it raises an alert, and a note | administrators |
| [`DELETE /api/hosts/{name}`](what-is-connected.md#delete-apihostsname) | Take out one that was added and never sent anything, with its keys | administrators |
| [`GET /api/hosts/{name}/unread`](what-is-connected.md#get-apihostsnameunread) | What it sent that could not be read, by the reason, with some of the lines | whoever can look |
| [`POST /api/hosts/{name}/retire`](what-is-connected.md#post-apihostsnameretire) | Say that it is not going to send any more: its keys go, and what it sent stays | administrators |
| [`GET /api/devices`](what-is-connected.md#get-apidevices) | The devices that send syslog, and whether the collector of the installation works | whoever can look |
| [`POST /api/devices`](what-is-connected.md#post-apidevices) | Take syslog from one more device: a firewall, a switch | administrators |
| [`PATCH /api/devices/{name}`](what-is-connected.md#patch-apidevicesname) | Change what a device is, or the address that it sends from | administrators |
| [`DELETE /api/devices/{name}`](what-is-connected.md#delete-apidevicesname) | Take no more syslog from a device. What it sent stays | administrators |
| [`POST /api/collector/devices`](what-is-connected.md#post-apicollectordevices) | What the syslog collector asks every few seconds, with `SYSLOG_TOKEN`: from whom to take messages. It says who else sent some | a program, with its token |
| [`GET /api/connectors`](what-is-connected.md#get-apiconnectors) | The connectors, which read from a service by themselves | whoever can look |
| [`POST /api/connectors`](what-is-connected.md#post-apiconnectors) | Add a connector | administrators |
| [`PATCH /api/connectors/{id}`](what-is-connected.md#patch-apiconnectorsid) | Change a connector, or turn it on or off | administrators |
| [`DELETE /api/connectors/{id}`](what-is-connected.md#delete-apiconnectorsid) | Remove a connector; its events stay | administrators |
| [`POST /api/connectors/{id}/test`](what-is-connected.md#post-apiconnectorsidtest) | Ask the service whether it lets the connector in | administrators |
| [`GET /api/destinations`](what-is-connected.md#get-apidestinations) | Who is told | whoever can look |
| [`POST /api/destinations`](what-is-connected.md#post-apidestinations) | Tell somebody else | administrators |
| [`PATCH /api/destinations/{id}`](what-is-connected.md#patch-apidestinationsid) | Change a destination, or turn it on or off | administrators |
| [`DELETE /api/destinations/{id}`](what-is-connected.md#delete-apidestinationsid) | Delete a destination, with what waits for it | administrators |
| [`POST /api/destinations/{id}/test`](what-is-connected.md#post-apidestinationsidtest) | Send a message of trial now | administrators |
| [`GET /api/destinations/{id}/messages`](what-is-connected.md#get-apidestinationsidmessages) | Its last 20 messages | whoever can look |
| [`GET /api/actions`](what-is-connected.md#get-apiactions) | What can be asked for in a case | whoever can look |
| [`POST /api/actions`](what-is-connected.md#post-apiactions) | A new action | administrators |
| [`PATCH /api/actions/{id}`](what-is-connected.md#patch-apiactionsid) | Change an action, or turn it on or off | administrators |
| [`DELETE /api/actions/{id}`](what-is-connected.md#delete-apiactionsid) | Delete an action | administrators |
| [`POST /api/actions/{id}/test`](what-is-connected.md#post-apiactionsidtest) | Send a message of trial, which asks for nothing | administrators |

## Accounts

Who enters, with what and what they did.

| | | For |
| --- | --- | --- |
| [`POST /api/auth/login`](accounts.md#post-apiauthlogin) | Sign in. The answer sets two cookies: the session, and the one of `X-CSRF-Token` | anybody, without signing in |
| [`POST /api/auth/login/passkey/challenge`](accounts.md#post-apiauthloginpasskeychallenge) | What a passkey has to sign, once and in five minutes | anybody, without signing in |
| [`POST /api/auth/login/passkey`](accounts.md#post-apiauthloginpasskey) | Sign in with what a passkey signed, with no password nor code | anybody, without signing in |
| [`GET /api/auth/login/provider`](accounts.md#get-apiauthloginprovider) | A page that sends the browser to the provider of the organization | anybody, without signing in |
| [`GET /api/auth/login/provider/return`](accounts.md#get-apiauthloginproviderreturn) | Where the provider sends the browser back, signed in or with the reason why not | anybody, without signing in |
| [`POST /api/auth/login/provider/code`](accounts.md#post-apiauthloginprovidercode) | The code of whoever came back from the provider and has the second factor | anybody, without signing in |
| [`GET /api/auth/me`](accounts.md#get-apiauthme) | Who is signed in | whoever is signed in |
| [`POST /api/auth/logout`](accounts.md#post-apiauthlogout) | Sign out | whoever is signed in |
| [`POST /api/auth/password`](accounts.md#post-apiauthpassword) | Another password for one’s own account | whoever is signed in |
| [`POST /api/auth/second-factor/draft`](accounts.md#post-apiauthsecond-factordraft) | A secret for an authenticator app; it keeps nothing yet | whoever is signed in |
| [`POST /api/auth/second-factor`](accounts.md#post-apiauthsecond-factor) | Turn the second factor on | whoever is signed in |
| [`POST /api/auth/second-factor/off`](accounts.md#post-apiauthsecond-factoroff) | Turn the second factor off | whoever is signed in |
| [`POST /api/auth/recovery-codes`](accounts.md#post-apiauthrecovery-codes) | Other recovery codes, in the place of those of before | whoever is signed in |
| [`GET /api/auth/passkeys`](accounts.md#get-apiauthpasskeys) | One’s own passkeys | whoever is signed in |
| [`POST /api/auth/passkeys`](accounts.md#post-apiauthpasskeys) | Keep the passkey that the browser made | whoever is signed in |
| [`POST /api/auth/passkeys/draft`](accounts.md#post-apiauthpasskeysdraft) | What the browser needs to make a passkey; it keeps nothing yet | whoever is signed in |
| [`DELETE /api/auth/passkeys/{id}`](accounts.md#delete-apiauthpasskeysid) | Remove one of one’s own passkeys | whoever is signed in |
| [`GET /api/auth/provider`](accounts.md#get-apiauthprovider) | With which account of the provider one’s own opens | whoever is signed in |
| [`DELETE /api/auth/provider`](accounts.md#delete-apiauthprovider) | Disconnect one’s own account from the provider | whoever is signed in |
| [`POST /api/auth/provider/link`](accounts.md#post-apiauthproviderlink) | Where the browser goes to connect one’s own account with the provider | whoever is signed in |
| [`GET /api/auth/sessions`](accounts.md#get-apiauthsessions) | Where one’s own account is signed in | whoever is signed in |
| [`POST /api/auth/sessions/{id}/end`](accounts.md#post-apiauthsessionsidend) | End one of those sessions | whoever is signed in |
| [`POST /api/auth/sessions/end-others`](accounts.md#post-apiauthsessionsend-others) | End all of them but the one that asks | whoever is signed in |
| [`GET /api/auth/keys`](accounts.md#get-apiauthkeys) | The keys of one’s own programs, without their secret | whoever is signed in |
| [`POST /api/auth/keys`](accounts.md#post-apiauthkeys) | A new key; its secret is in this answer only | whoever is signed in |
| [`POST /api/auth/keys/{id}/revoke`](accounts.md#post-apiauthkeysidrevoke) | End one of one’s own keys | whoever is signed in |
| [`GET /api/auth/setup`](accounts.md#get-apiauthsetup) | What the sign-in page has to know: whether there is no administrator yet, whether somebody has a passkey, and the name of the provider | anybody, without signing in |
| [`POST /api/auth/setup`](accounts.md#post-apiauthsetup) | Create the first administrator, with the code of the installation | anybody, without signing in |
| [`GET /api/accounts`](accounts.md#get-apiaccounts) | The accounts | administrators |
| [`POST /api/accounts`](accounts.md#post-apiaccounts) | A new account, with a password for the first time | administrators |
| [`PATCH /api/accounts/{id}`](accounts.md#patch-apiaccountsid) | Another name or role, or turn it on or off | administrators |
| [`POST /api/accounts/{id}/password`](accounts.md#post-apiaccountsidpassword) | Another password for the first time, for whoever forgot theirs | administrators |
| [`POST /api/accounts/{id}/second-factor/off`](accounts.md#post-apiaccountsidsecond-factoroff) | For whoever lost the phone and the codes | administrators |
| [`GET /api/keys`](accounts.md#get-apikeys) | The keys of everybody’s programs, without their secret | administrators |
| [`POST /api/keys/{id}/revoke`](accounts.md#post-apikeysidrevoke) | End a key, whoever made it | administrators |
| [`GET /api/tokens`](accounts.md#get-apitokens) | The tokens of the machines, without their secret | administrators |
| [`POST /api/tokens`](accounts.md#post-apitokens) | A new token; its secret is in this answer only | administrators |
| [`POST /api/tokens/{id}/revoke`](accounts.md#post-apitokensidrevoke) | Revoke a token | administrators |
| [`GET /api/audit`](accounts.md#get-apiaudit) | What everybody did, the last first | administrators |
| [`GET /api/audit/check`](accounts.md#get-apiauditcheck) | Whether it and the history of the cases are as they were written | administrators |
| [`POST /api/audit/check`](accounts.md#post-apiauditcheck) | Look at all of it again now | administrators |
| [`POST /api/audit/accept`](accounts.md#post-apiauditaccept) | Take note of what was found, and say why it is so | administrators |

## Ámbar itself

Whether it works.

| | | For |
| --- | --- | --- |
| [`GET /api/health`](ambar-itself.md#get-apihealth) | Whether the server and its database answer. It needs no session | anybody, without signing in |
| [`GET /api/status`](ambar-itself.md#get-apistatus) | What the page of Health says | whoever can look |
| [`GET /api/metrics`](ambar-itself.md#get-apimetrics) | The same for Prometheus, with a token of its own (`METRICS_TOKEN`) | a program, with its token |
