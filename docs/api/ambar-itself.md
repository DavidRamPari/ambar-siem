# Ámbar itself

Whether it works. [The rest of the API](README.md).

### `GET /api/health`

Whether the server and its database answer. It needs no session.

For anybody, without signing in.

Answers `200`: [HealthResponse](#healthresponse).
The same with `503`: The database does not answer.

### `GET /api/status`

What the page of Health says.

For whoever can look, also with a key.

Answers `200`: [Status](#status).

### `GET /api/metrics`

The same for Prometheus, with a token of its own (`METRICS_TOKEN`).

For a program, with its token.

Answers `200`: `text/plain`: Text, version 0.0.4 of its format.

## What is sent and answered

### Disk

The disk of the database, or the one where the program runs when nobody says which it is.

| Field | What it is | |
| --- | --- | --- |
| `free` | number |  |
| `total` | number |  |
| `daysLeft` | number or `null` | Whole days until it fills, if the database goes on growing as it did this week. Null when it will not, because it does not grow or because the days that leave make room for the new ones. |

### HealthResponse

| Field | What it is | |
| --- | --- | --- |
| `status` | `ok` or `degraded` |  |
| `db` | `ok` or `down` |  |
| `version` | text |  |

### Late

A host that sends, and whose events do not say the hour at which they arrive.

| Field | What it is | |
| --- | --- | --- |
| `host` | text |  |
| `source` | text |  |
| `lagSeconds` | number | How long after they happened its last events came; less than nothing, before they did. |

### Status

`GET /api/status`.

| Field | What it is | |
| --- | --- | --- |
| `at` | time |  |
| `version` | text |  |
| `startedAt` | time |  |
| `problems` | list of [StatusProblem](#statusproblem) |  |
| `ingest` | object |  |
| `ingest.perMinute` | number | Events in a minute, of the last five. |
| `ingest.events` | number | Of the last 24 hours, and the lines that nobody could read. |
| `ingest.rejected` | number |  |
| `ingest.lastAt` | time or `null` |  |
| `detection` | object |  |
| `detection.rules` | number |  |
| `detection.delayMs` | number or `null` | The longest that an event of the last five minutes waited to be compared with the rules. Null when none arrived. |
| `detection.windowMs` | number | Of that, what an event waits on purpose. |
| `detection.busy` | number from 0 to 1 or `null` | The part of the last hour in which it was taking something in, from 0 to 1. Near 1 those who send begin to wait. Null when there is no sample of it. |
| `detection.waiting` | number |  |
| `database` | object |  |
| `database.bytes` | number |  |
| `database.perDay` | number or `null` | What it grew each day of this week; null until there are two days to compare. |
| `database.keepDays` | number or `null` | The days that are kept, and how much; null for no limit. |
| `database.keepBytes` | number or `null` |  |
| `disk` | [Disk](#disk) or `null` | The disk of the database, or the one where the program runs when nobody says which it is. |
| `copy` | object or `null` | The last good copy of the database. Null when there is none that Ámbar knows of. |
| `memory` | number | Of the program, in bytes. |
| `hours` | list of object | The last hours, some minutes in each point. Without a point the server was off. |
| `hours[].at` | time |  |
| `hours[].events` | number |  |
| `hours[].delayMs` | number or `null` |  |
| `days` | list of object | The size of the database at the end of each day. |
| `days[].day` | day |  |
| `days[].bytes` | number |  |
| `steps` | object | What there is to do after installing it, and whether it was done. |
| `steps.host` | `true` or `false` | Something that is not a file of a person has sent an event. |
| `steps.notices` | `true` or `false` | Somebody is told of the alerts without having the dashboard open: something got there. |
| `steps.noticesAdded` | `true` or `false` | There is where to be told, although nothing got there yet. |
| `steps.retention` | `true` or `false` | There is a limit for the events, so the disk does not fill with them. |
| `steps.people` | `true` or `false` | More than one account can enter. |

### StatusProblem

What is wrong, in the order in which it is said: the first ones lose something.

It is one of these:

Things in the audit log or in the history of the cases that are not as they were written.

| Field | What it is | |
| --- | --- | --- |
| `code` | `records_changed` |  |
| `entries` | number |  |

What left the server stuck in the last day, and it does not take any more.

| Field | What it is | |
| --- | --- | --- |
| `code` | `set_aside` |  |
| `times` | number |  |
| `at` | time | When the last one was. |
| `logs` | list of object (20 at most) | Of which logs, the last ones first. None when it was of the server itself. |
| `logs[].host` | text |  |
| `logs[].source` | text |  |
| `more` | number |  |

The database does not take the alerts, which wait in the memory of the server.

| Field | What it is | |
| --- | --- | --- |
| `code` | `alerts_held` |  |
| `alerts` | number |  |

What the server does each minute, and has not ended for five.

| Field | What it is | |
| --- | --- | --- |
| `code` | `work_stopped` |  |
| `works` | list of object |  |
| `works[].work` | `samples`, `monitors`, `notices` or `actions` | What the server does by itself again and again, and nobody would miss at once. |
| `works[].since` | time |  |

Only the room that is never used for events is left, and no event is taken.

| Field | What it is | |
| --- | --- | --- |
| `code` | `disk_full` |  |
| `disk` | [Disk](#disk) | The disk of the database, or the one where the program runs when nobody says which it is. |

| Field | What it is | |
| --- | --- | --- |
| `code` | `disk_low` |  |
| `disk` | [Disk](#disk) | The disk of the database, or the one where the program runs when nobody says which it is. |

Tokens that brought all they can in a day, by their label: what they send has to wait.

| Field | What it is | |
| --- | --- | --- |
| `code` | `token_spent` |  |
| `names` | list of text |  |

More arrives than it can take, and those who send are told to wait.

| Field | What it is | |
| --- | --- | --- |
| `code` | `ingest_busy` |  |
| `refused` | number |  |

Nobody takes what the devices send by syslog: the collector does not ask any more.

| Field | What it is | |
| --- | --- | --- |
| `code` | `collector_away` |  |
| `since` | time |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `lines_unread` |  |
| `hosts` | list of [Unread](#unread) (20 at most) |  |
| `more` | number |  |

The certificate that hosts and browsers see ends soon, or did.

| Field | What it is | |
| --- | --- | --- |
| `code` | `certificate_ending` |  |
| `endsAt` | time |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `hosts_silent` |  |
| `hosts` | number |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `hosts_late` |  |
| `hosts` | list of [Late](#late) (20 at most) |  |
| `more` | number |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `connectors_failing` |  |
| `names` | list of text |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `notices_stuck` |  |
| `names` | list of text |  |

| Field | What it is | |
| --- | --- | --- |
| `code` | `archive_stuck` |  |
| `since` | time |  |

The last copy is not good, or there is none for longer than a day and a half.

| Field | What it is | |
| --- | --- | --- |
| `code` | `copies_failing` |  |
| `why` | `folder`, `moved`, `dump`, `damaged`, `trial` or `null` | Null when nobody tried to take one. |
| `goodAt` | time or `null` | When the last good one was taken; null when there is none. |

The settings with a secret that was changed, which no start needs any more.

| Field | What it is | |
| --- | --- | --- |
| `code` | `secret_before` |  |
| `names` | list of text |  |

### Unread

A host that sends, and most of whose lines nobody can read.

| Field | What it is | |
| --- | --- | --- |
| `host` | text |  |
| `source` | text |  |
| `unread` | number | Of the last hour. |
| `lines` | number |  |
| `reason` | text or `null` | Why the last of them was refused, as the server says it to whoever sends. |
