# Events

What arrived, event by event. [The rest of the API](README.md).

### `GET /api/events`

The events that a search finds, the newest first.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `source` (optional) | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the line. |
| `host` (optional) | text (256 characters at most) | The machine it is of. |
| `user` (optional) | text (256 characters at most) |  |
| `ip` (optional) | text (256 characters at most) | The address it came from. |
| `action` (optional) | text (256 characters at most) | What happened, such as `ssh_login`. |
| `outcome` (optional) | `success`, `failure` or `unknown` | Whether it was done. |
| `q` (optional) | text (1,000 characters at most) | What the box of Events takes: `root and outcome:failure`. |
| `cursor` (optional) | text (256 characters at most) | Where the answer before ended, its `nextCursor`; without it, the first ones. |
| `limit` (optional) | number from 1 to 200 | The most that one answer has. |

Answers `200`: [EventsPage](#eventspage).

### `GET /api/events/histogram`

How many events a search finds, and when.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `source` (optional) | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the line. |
| `host` (optional) | text (256 characters at most) | The machine it is of. |
| `user` (optional) | text (256 characters at most) |  |
| `ip` (optional) | text (256 characters at most) | The address it came from. |
| `action` (optional) | text (256 characters at most) | What happened, such as `ssh_login`. |
| `outcome` (optional) | `success`, `failure` or `unknown` | Whether it was done. |
| `q` (optional) | text (1,000 characters at most) | What the box of Events takes: `root and outcome:failure`. |
| `bucket` | `5m`, `1h` or `1d` | The width of each step of time. `"1h"` when it is not said. |
| `utcOffset` | number | Minutes that the reader's clock is ahead of UTC: a day begins at their midnight. `0` when it is not said. |

Answers `200`: [EventHistogram](#eventhistogram).

### `GET /api/events/values`

The most frequent values of some fields among the events that a search finds.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `source` (optional) | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the line. |
| `host` (optional) | text (256 characters at most) | The machine it is of. |
| `user` (optional) | text (256 characters at most) |  |
| `ip` (optional) | text (256 characters at most) | The address it came from. |
| `action` (optional) | text (256 characters at most) | What happened, such as `ssh_login`. |
| `outcome` (optional) | `success`, `failure` or `unknown` | Whether it was done. |
| `q` (optional) | text (1,000 characters at most) | What the box of Events takes: `root and outcome:failure`. |
| `fields` | text | Names as a search takes them, with commas between: `user,process.name,EventID`. |
| `limit` | number from 1 to 50 | The most values of each field. `5` when it is not said. |

Answers `200`: [EventValues](#eventvalues).

### `GET /api/events/export`

The events that a search finds, as a file with 100,000 at most.

For analysts, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `source` (optional) | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the line. |
| `host` (optional) | text (256 characters at most) | The machine it is of. |
| `user` (optional) | text (256 characters at most) |  |
| `ip` (optional) | text (256 characters at most) | The address it came from. |
| `action` (optional) | text (256 characters at most) | What happened, such as `ssh_login`. |
| `outcome` (optional) | `success`, `failure` or `unknown` | Whether it was done. |
| `q` (optional) | text (1,000 characters at most) | What the box of Events takes: `root and outcome:failure`. |
| `format` | `csv` or `ndjson` | For a spreadsheet, or one JSON object in each line. `"csv"` when it is not said. |

Answers `200`: `text/csv`: CSV, or NDJSON when `format` asks for it.

### `GET /api/events/{id}`

One event.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [NormalizedEvent](#normalizedevent).

### `GET /api/searches`

The searches that were saved.

For whoever can look, also with a key.

Answers `200`: [SavedSearchList](#savedsearchlist).

### `POST /api/searches`

Save a search.

For analysts, also with a key.

Body: [SavedSearchBody](#savedsearchbody).

Answers `201`: [SavedSearch](#savedsearch).

### `DELETE /api/searches/{id}`

Forget a search.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `GET /api/archive`

The days that left the database and are in files.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |
| `to` (optional) | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |

Answers `200`: [ArchiveResponse](#archiveresponse).

### `POST /api/archive/restore`

Bring some days back, for some time.

For analysts, also with a key.

Body: [RestoreBody](#restorebody).

Answers `202`: [ArchiveResponse](#archiveresponse).

### `POST /api/archive/release`

Let days that were brought back go before their time.

For analysts, also with a key.

Body: [ReleaseBody](#releasebody).

Answers `200`: [ArchiveResponse](#archiveresponse).

## What is sent and answered

### ArchiveResponse

`GET /api/archive`.

| Field | What it is | |
| --- | --- | --- |
| `enabled` | `true` or `false` | False when the server has no folder to keep files in: what leaves the database is gone. |
| `problem` | `missing`, `changed`, `unreadable`, `no_space`, `denied`, `error` or `null` | Why the days that should leave the database are still in it; null when nothing is wrong. |
| `days` | list of [ArchivedDay](#archivedday) | The days that have files, oldest first. |

### ArchivedDay

| Field | What it is | |
| --- | --- | --- |
| `day` | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |
| `events` | number | About: two files of a day can have the same event. |
| `bytes` | number | What its files take. |
| `storedBytes` | number | What it took in the database, and will take again. |
| `state` | `archived`, `waiting`, `restoring`, `restored` or `failed` |  |
| `until` | time or `null` | When it leaves the database again. |
| `problem` | `missing`, `changed`, `unreadable`, `no_space`, `denied`, `error` or `null` |  |

### EventHistogram

| Field | What it is | |
| --- | --- | --- |
| `events` | number | The events the search finds. |
| `overTime` | list of object | Only the times that have any. |
| `overTime[].t` | time |  |
| `overTime[].count` | number |  |

### EventValues

| Field | What it is | |
| --- | --- | --- |
| `events` | number | The events that were counted. |
| `complete` | `true` or `false` | Whether those are all the events the search finds, or the newest of them. |
| `fields` | list of object |  |
| `fields[].field` | text |  |
| `fields[].events` | number | Of the events that were counted, the ones that have the field. |
| `fields[].different` | number | How many different values it has in them. |
| `fields[].values` | list of object | The most frequent ones. One too long to be searched for is cut (1,000). |
| `fields[].values[].value` | text |  |
| `fields[].values[].events` | number |  |

### EventsPage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [NormalizedEvent](#normalizedevent) |  |
| `nextCursor` | text (256 characters at most) or `null` |  |

### LogSource

A Sigma logsource. Keys a rule does not set are ignored when routing.

| Field | What it is | |
| --- | --- | --- |
| `product` (optional) | text |  |
| `service` (optional) | text |  |
| `category` (optional) | text |  |

### NormalizedEvent

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `ts` | time | When it happened, as its log says. |
| `ingestedAt` | time | When it arrived. |
| `source` | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote it. |
| `host` | text | The machine it is of. |
| `logsources` | list of [LogSource](#logsource) | Which rules look at it, as Sigma says it. |
| `category` | `authentication`, `iam`, `session`, `process`, `web`, `network`, `file`, `configuration`, `registry`, `driver`, `library` or `other` |  |
| `action` | text | What happened, such as `ssh_login`. |
| `outcome` | `success`, `failure` or `unknown` | Whether it was done. |
| `user` (optional) | text |  |
| `srcIp` (optional) | IPv4 address or IPv6 address | Where it came from. |
| `srcPort` (optional) | number from 0 to 65,535 |  |
| `message` | text (8,192 characters at most) | The line, as it was written. |
| `fields` | text, number, `true`, `false` or `null` by name | Everything that was read in it, by the names that the rules use. |

### ReleaseBody

`POST /api/archive/release`: they are not needed any more.

| Field | What it is | |
| --- | --- | --- |
| `from` | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |
| `to` | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |

### RestoreBody

`POST /api/archive/restore`: bring back the archived days from one to another, both included.

| Field | What it is | |
| --- | --- | --- |
| `from` | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |
| `to` | day | A UTC day, `2026-09-23`: events are kept, and leave, by days of the time they say. Not of the year 0000, which is a date for ISO 8601 and none for PostgreSQL. |
| `keepDays` | number from 1 to 365 | How long they stay once they are back. |

### SavedSearch

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `q` | text |  |
| `createdBy` | text |  |
| `createdAt` | time |  |

### SavedSearchBody

| Field | What it is | |
| --- | --- | --- |
| `name` | text (80 characters at most) |  |
| `q` | text (1,000 characters at most) | In the language of `parseSearch`; what is kept is what to look for, not when. |

### SavedSearchList

Every saved search, by name.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [SavedSearch](#savedsearch) |  |
