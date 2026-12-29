# Alerts

What the rules found, and what somebody decided about it. [The rest of the API](README.md).

### `GET /api/alerts`

The alerts, the last to happen first.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `status` (optional) | text | Any of these, with commas between them: `new`, `acknowledged`, `closed`. |
| `level` (optional) | text | Any of these, with commas between them: `informational`, `low`, `medium`, `high`, `critical`. |
| `ruleId` (optional) | text (256 characters at most) | Those of one rule. |
| `technique` (optional) | text | The id of a technique of ATT&CK, exactly: `T1110.001`. |
| `host` (optional) | text (256 characters at most) | Those that name this machine. |
| `ip` (optional) | text (256 characters at most) | Those that name this address. |
| `user` (optional) | text (256 characters at most) | Those that name this user. |
| `sort` | `recent` or `severity` | Which ones come first. A cursor goes on in the order in which it was given. `"recent"` when it is not said. |
| `cursor` (optional) | text (256 characters at most) | Where the answer before ended, its `nextCursor`; without it, the first ones. |
| `limit` (optional) | number from 1 to 200 | The most that one answer has. |

Answers `200`: [AlertsPage](#alertspage).

### `GET /api/alerts/histogram`

How many alerts are like that, and when.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `status` (optional) | text | Any of these, with commas between them: `new`, `acknowledged`, `closed`. |
| `level` (optional) | text | Any of these, with commas between them: `informational`, `low`, `medium`, `high`, `critical`. |
| `ruleId` (optional) | text (256 characters at most) | Those of one rule. |
| `technique` (optional) | text | The id of a technique of ATT&CK, exactly: `T1110.001`. |
| `host` (optional) | text (256 characters at most) | Those that name this machine. |
| `ip` (optional) | text (256 characters at most) | Those that name this address. |
| `user` (optional) | text (256 characters at most) | Those that name this user. |
| `bucket` | `5m`, `1h` or `1d` | The width of each step of time. `"1h"` when it is not said. |
| `utcOffset` | number | Minutes that the reader's clock is ahead of UTC: a day begins at their midnight. `0` when it is not said. |

Answers `200`: [AlertHistogram](#alerthistogram).

### `GET /api/alerts/{id}`

One alert, with its rule, its first 100 events and why it was triggered.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [AlertDetailResponse](#alertdetailresponse).

### `PATCH /api/alerts/{id}`

Say how it goes: its state, how it ended and a note.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [AlertPatchBody](#alertpatchbody).

Answers `200`: [Alert](#alert).

### `POST /api/alerts/bulk`

The same for several alerts at once.

For analysts, also with a key.

Body: [AlertBulkBody](#alertbulkbody).

Answers `200`: [AlertBulkResponse](#alertbulkresponse).

### `GET /api/stream`

What changes, as it happens: `alert.created`, `alert.updated`, `case.changed`.

For whoever can look, also with a key.

Answers `200`: `text/event-stream`: Server-sent events.

### `GET /api/stats/overview`

The numbers of the Overview.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |
| `bucket` | `5m`, `1h` or `1d` | The width of each step of time. `"1h"` when it is not said. |
| `utcOffset` | number | Minutes that the reader's clock is ahead of UTC: a day begins at their midnight. `0` when it is not said. |

Answers `200`: [StatsOverviewResponse](#statsoverviewresponse).

### `GET /api/exceptions`

What the rules leave out, those in force or those of before.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `ruleId` (optional) | UUID | Those of this rule and the ones that are for every rule. |
| `state` | `active` or `past` | `past`: those that are not in force any more, the newest of them. `"active"` when it is not said. |

Answers `200`: [ExceptionList](#exceptionlist).

### `POST /api/exceptions`

Leave something out of a rule, or of every one, for some days.

For analysts, also with a key.

Body: [ExceptionBody](#exceptionbody).

Answers `201`: [ExceptionCreated](#exceptioncreated).

### `POST /api/exceptions/reach`

What an exception would have left out in the last 30 days; it changes nothing.

For analysts, also with a key.

Body: [ExceptionReachBody](#exceptionreachbody).

Answers `200`: [ExceptionReach](#exceptionreach).

### `PATCH /api/exceptions/{id}`

Another reason, or more days from now on.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [ExceptionPatchBody](#exceptionpatchbody).

Answers `200`: [RuleException](#ruleexception).

### `POST /api/exceptions/{id}/end`

End an exception now.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [RuleException](#ruleexception).

### `GET /api/noise`

The rules that repeat the most.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `days` | `7`, `30` or `90` | How many days to look at. `"30"` when it is not said. |

Answers `200`: [Noise](#noise).

## What is sent and answered

### AddressFacts

| Field | What it is | |
| --- | --- | --- |
| `network` | `public`, `private`, `carrier`, `loopback`, `link-local`, `multicast`, `documentation` or `reserved` |  |
| `country` | text or `null` | ISO 3166-1; null when it is not known, or the server has no database of countries. |

### Alert

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `ruleId` | text |  |
| `ruleTitle` | text |  |
| `ruleType` | `sigma`, `correlation` or `system` | One event, several of them, or something that Ámbar says of itself. |
| `level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `status` | `new`, `acknowledged` or `closed` |  |
| `resolution` | `true_positive`, `false_positive`, `benign` or `null` | How it ended; null while it is not closed. |
| `note` | text or `null` | What whoever looked at it wrote. |
| `dedupKey` | text | What makes another match the same alert, while this one is not closed. |
| `groupKey` | text or `null` | What its events have in common, when the rule is about several. |
| `host` | text or `null` | Where it happened, when it was in one machine. |
| `techniques` | list of text | Of ATT&CK, by their ids. |
| `tactics` | list of text |  |
| `entities` | [Entities](#entities) | The addresses, users and hosts that its events name. |
| `firstSeen` | time | When its first event happened, and the last one. |
| `lastSeen` | time |  |
| `matchedAt` | time | When its rule matched for the last time, by the clock of the server. It is long after `lastSeen` when its events arrived late or when what was stored was compared with a new list of threats, and before it when a clock is wrong. The lists go by it. |
| `count` | number | How many times the rule matched. |
| `author` | text or `null` | Who wrote the rule, where it is and with which licence: whoever shows the alert says it. |
| `ruleUrl` | text or `null` |  |
| `license` | `DRL-1.1`, `MIT`, `AGPL-3.0-only` or `null` |  |
| `createdAt` | time |  |
| `updatedAt` | time |  |

### AlertBulkBody

| Field | What it is | |
| --- | --- | --- |
| `ids` | list of UUID (500 at most) |  |
| `status` | `new`, `acknowledged` or `closed` |  |
| `resolution` (optional) | `true_positive`, `false_positive`, `benign` or `null` |  |

### AlertBulkResponse

| Field | What it is | |
| --- | --- | --- |
| `updated` | number |  |

### AlertDetailResponse

| Field | What it is | |
| --- | --- | --- |
| `alert` | [Alert](#alert) |  |
| `rule` | [RuleMeta](#rulemeta) or `null` | Null when the rule is no longer loaded (for example, removed from `rules/`). |
| `monitor` | [MonitorMeta](#monitormeta) or `null` | The monitor of a `system` alert; null for alerts raised by rules. |
| `events` | list of [NormalizedEvent](events.md#normalizedevent) (100 at most) |  |
| `why` | [SigmaWhy](#sigmawhy), [CorrelationWhy](#correlationwhy) or `null` | Why the rule raised it; null for a monitor, and when the rule is not loaded or would not match the event any more. |
| `about` | list of [Entity](#entity) | What is known of the hosts, users and addresses that it names, but for the accounts that every machine has. |
| `countries` | [CountrySource](#countrysource) or `null` | Where the countries of `about` come from; null when none has one. |
| `threats` | list of [KnownThreat](#knownthreat) | What its addresses, names and files are in the lists of threat indicators, now. |
| `inCase` | [CaseLink](#caselink) or `null` | The case that it is in; null when it is in none. |

### AlertHistogram

| Field | What it is | |
| --- | --- | --- |
| `alerts` | number |  |
| `overTime` | list of object | Only the times that have any. |
| `overTime[].t` | time |  |
| `overTime[].count` | number |  |

### AlertPatchBody

| Field | What it is | |
| --- | --- | --- |
| `status` | `new`, `acknowledged` or `closed` |  |
| `resolution` (optional) | `true_positive`, `false_positive`, `benign` or `null` |  |
| `note` (optional) | text (4,000 characters at most) or `null` |  |

### AlertsPage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Alert](#alert) |  |
| `nextCursor` | text (256 characters at most) or `null` |  |

### CaseLink

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `number` | number | What people call it by: 1, 2, 3… |
| `title` | text |  |
| `state` | `open` or `closed` |  |

### CorrelationWhy

| Field | What it is | |
| --- | --- | --- |
| `type` | `correlation` |  |
| `counts` | `event_count`, `value_count`, `value_sum`, `value_avg`, `value_median`, `value_percentile`, `temporal` or `temporal_ordered` |  |
| `limits` | list of object | What the number has to be, all of it; empty when it waits for every rule. |
| `limits[].is` | `gt`, `gte`, `lt`, `lte`, `eq` or `neq` |  |
| `limits[].number` | number |  |
| `percentile` | number or `null` |  |
| `valueField` | text or `null` | The field whose values it counts or adds up; several, joined by ` + `. |
| `withinMs` | number |  |
| `silence` | `true` or `false` | It is triggered when nothing comes for that long. |
| `same` | list of object | What the events have in common, with the value that they had. |
| `same[].field` | text |  |
| `same[].value` | text or `null` |  |
| `rules` | list of object | The rules it counts or waits for, in the order of the rule. |
| `rules[].id` | UUID |  |
| `rules[].title` | text |  |

### CountrySource

Where the countries come from. Whoever shows one has to say it.

| Field | What it is | |
| --- | --- | --- |
| `name` | text |  |
| `url` | text or `null` | Null for a database whose terms Ámbar does not know. |
| `builtAt` | time or `null` |  |

### Entities

| Field | What it is | |
| --- | --- | --- |
| `ips` | list of IPv4 address or IPv6 address |  |
| `users` | list of text |  |
| `hosts` | list of text |  |
| `more` (optional) | list of `ips`, `users` or `hosts` | The kinds of which its events name more than the hundred that an alert holds. The ones that the inventory knows are kept before the others. |

### Entity

| Field | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` |  |
| `name` | text | As it was first written. Upper and lower case are the same name. |
| `importance` | `low`, `normal`, `high` or `critical` |  |
| `owner` | text or `null` |  |
| `note` | text or `null` |  |
| `stated` | `true` or `false` | Whether an analyst said something of it. |
| `knownSince` | time or `null` | Since when Ámbar knows it, and when it last had something of it (to the hour), by the clock of the server and not by what a log says. Null: it has never been seen. An account is seen when it gets in; one that only fails may not exist. |
| `lastSeenAt` | time or `null` |  |
| `isNew` | `true` or `false` | Known for less than a week, by an inventory that is older than that. |
| `points` | number |  |
| `risk` | `informational`, `low`, `medium`, `high`, `critical` or `null` |  |
| `openAlerts` | number | Its open alerts of the last 30 days, and when the last one matched. |
| `lastAlertAt` | time or `null` |  |
| `topRule` | text or `null` | Of what rule is the alert that adds most. |
| `address` | [AddressFacts](#addressfacts) or `null` | Of an address. |

### ExceptionBody

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | UUID or `null` | What it is for: the alerts of one rule, or of every one when it is null. |
| `conditions` | list of [ExceptionCondition](#exceptioncondition) (10 at most) | All of them have to be so. |
| `reason` | text (500 characters at most) |  |
| `days` | number from 1 to 365 | How long it is in force, from now. |
| `closeOpen` | `true` or `false` | Closes the alerts that are open and it would have left out. `false` when it is not said. |
| `closeAs` | `false_positive` or `benign` | What those are: a rule that was wrong, or something that did happen and is normal here, as the scanner of the house. `"false_positive"` when it is not said. |
| `alertId` (optional) | UUID | The alert that it is written from, which goes with them if what is kept of it holds. |

### ExceptionCondition

| Field | What it is | |
| --- | --- | --- |
| `field` | text (200 characters at most) | As the event names it. |
| `kind` | `is`, `starts`, `ends`, `contains` or `network` |  |
| `values` | list of text (2,000 characters at most) (50 at most) | One of them is enough. They are what they say: `*` is an asterisk. |

### ExceptionCreated

| Field | What it is | |
| --- | --- | --- |
| `exception` | [RuleException](#ruleexception) |  |
| `closed` | number | How many alerts it closed. |

### ExceptionList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [RuleException](#ruleexception) |  |

### ExceptionPatchBody

| Field | What it is | |
| --- | --- | --- |
| `reason` (optional) | text (500 characters at most) |  |
| `days` (optional) | number from 1 to 365 |  |

### ExceptionReach

`POST /api/exceptions/reach`: what an exception would have done in the last days.

| Field | What it is | |
| --- | --- | --- |
| `alerts` | number | The alerts of the rule, or of every one, in those days. |
| `looked` | number | Those it was tried on: the newest whose events are still there. |
| `covered` | number | Those there would not have been. |
| `partly` | object | The ones that count more events than they keep, when all those that they keep hold. What the others said is not known, so they are not among the covered ones. |
| `partly.alerts` | number |  |
| `partly.events` | number |  |
| `partly.kept` | number |  |
| `own` | `true`, `false` or `null` | Whether what is kept of the alert that it is written from holds. Null without one, when it is closed and when nothing of it is left. |
| `open` | number | The open ones that can be closed with it: the covered ones, and its own if that holds. |

### ExceptionReachBody

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | UUID or `null` | What it is for: the alerts of one rule, or of every one when it is null. |
| `conditions` | list of [ExceptionCondition](#exceptioncondition) (10 at most) | All of them have to be so. |
| `alertId` (optional) | UUID | The alert that it is written from. |

### KnownThreat

A value of an event or of an alert that is in a list now.

| Field | What it is | |
| --- | --- | --- |
| `kind` | `address`, `domain` or `file` |  |
| `value` | text |  |
| `note` | text or `null` | What the list says of it. |
| `link` | text or `null` | The page that the list gives for it; only `https` and `http`. |
| `addedAt` | time |  |
| `expiresAt` | time or `null` | After this it is no longer compared; null: while it is in the list. |
| `seen` | text | What the event says, which can be an address of a network of the list. |
| `list` | object |  |
| `list.id` | UUID |  |
| `list.name` | text |  |

### MatchReason

| Field | What it is | |
| --- | --- | --- |
| `field` | text or `null` | As the rule names it; null when it looks in the whole line. |
| `from` | list of text | The fields of the event that it is, when they have other names there. |
| `kind` | `is`, `contains`, `starts`, `ends`, `pattern`, `regex`, `network`, `lt`, `lte`, `gt`, `gte`, `exists`, `absent`, `same`, `contains-field`, `starts-field`, `ends-field`, `minute`, `hour`, `day`, `week`, `month`, `year`, `not` or `counts-as` |  |
| `wanted` | list of text | What the rule looks for and is there: one text or several. Empty for a field that only has to be there, or not. |
| `encoding` | `base64`, `utf16` or `null` | How `wanted` is written in the event, when it is not as such. |
| `said` | list of [SaidPart](#saidpart) or `null` | What the event says in that field; null when it says nothing. |
| `read` | `true` or `false` | `said` is not in the log as such. It is an address as the server that answers it reads it, and the log has it written in another way. |

### MonitorMeta

One of Ámbar's monitors: it watches Ámbar's own inputs instead of events and raises `system` alerts. Its texts come in both languages, since no rule file carries them.

| Field | What it is | |
| --- | --- | --- |
| `id` | text |  |
| `level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `title` | object |  |
| `title.en` | text |  |
| `title.es` | text |  |
| `description` | object |  |
| `description.en` | text |  |
| `description.es` | text |  |
| `techniques` | list of text |  |
| `tactics` | list of text |  |

### Noise

| Field | What it is | |
| --- | --- | --- |
| `days` | number |  |
| `from` | time | When those days begin. |
| `alerts` | number | The alerts of every rule in those days. |
| `rules` | list of [NoiseRule](#noiserule) (10 at most) |  |

### NoiseRule

| Field | What it is | |
| --- | --- | --- |
| `id` | text |  |
| `title` | text |  |
| `type` | `sigma` or `correlation` |  |
| `level` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The one its alerts have now; null when the rule is not there any more. |
| `enabled` | `true` or `false` |  |
| `alerts` | number | Its alerts in those days, and how many times it matched. |
| `matches` | number |  |
| `closed` | number |  |
| `harmless` | number | Of the closed ones, those that somebody said were a false alarm or something normal. |
| `often` | list of object | What is the same in most of its alerts, the most repeated first. |
| `often[].what` | `host`, `user` or `ip` |  |
| `often[].value` | text |  |
| `often[].alerts` | number |  |
| `exceptions` | number | Exceptions in force that are for this rule, and what they have left out. |
| `leftOut` | number |  |

### RuleException

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `ruleId` | UUID or `null` | What it is for: the alerts of one rule, or of every one when it is null. |
| `ruleTitle` | text or `null` | Null when it is for every rule, or when its rule is not there any more. |
| `conditions` | list of object |  |
| `conditions[].field` | text |  |
| `conditions[].kind` | `is`, `starts`, `ends`, `contains` or `network` |  |
| `conditions[].values` | list of text |  |
| `reason` | text |  |
| `createdBy` | text |  |
| `createdAt` | time |  |
| `until` | time | It leaves out what happened before this. |
| `state` | `active`, `expired` or `ended` |  |
| `endedBy` | text or `null` |  |
| `endedAt` | time or `null` |  |
| `leftOut` | number | How many times it kept a rule from raising an alert, and when the last one happened. |
| `lastLeftOut` | time or `null` |  |

### RuleMeta

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID | Sigma id. `z.guid()` accepts any 8-4-4-4-12 hex id, as some community rules are not RFC 9562. |
| `name` | text or `null` |  |
| `title` | text |  |
| `description` | text or `null` |  |
| `type` | `sigma` or `correlation` |  |
| `level` | `informational`, `low`, `medium`, `high` or `critical` | The one its alerts take. |
| `authorLevel` (optional) | `informational`, `low`, `medium`, `high` or `critical` | The one its author gave it, when another was chosen here. |
| `status` | text or `null` |  |
| `author` | text or `null` |  |
| `references` | list of text |  |
| `date` | text or `null` |  |
| `modified` | text or `null` |  |
| `tags` | list of text |  |
| `techniques` | list of text |  |
| `tactics` | list of text |  |
| `logsource` | [LogSource](events.md#logsource) or `null` | A Sigma logsource. Keys a rule does not set are ignored when routing. |
| `falsepositives` | list of text |  |
| `origin` | `sigmahq`, `centinela` or `own` |  |
| `path` | text | Repository-relative path, e.g. `rules/sigma/linux/builtin/lnx_shellshock.yml`. One that is written in the dashboard is in no file, and has one that nothing else has. |
| `url` | text or `null` |  |
| `license` | `DRL-1.1`, `MIT`, `AGPL-3.0-only` or `null` | Null for a rule that is written here and does not say it. |
| `supported` | `true` or `false` |  |
| `unsupportedReason` | text or `null` |  |
| `buildingBlock` | `true` or `false` |  |
| `enabled` | `true` or `false` |  |

### SaidPart

A part of what the event says: text, or how many characters were left out.

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `text` | text |  |
| `hit` | `true` or `false` | It is what the rule looks for. |

| Field | What it is | |
| --- | --- | --- |
| `cut` | number |  |

### SigmaWhy

| Field | What it is | |
| --- | --- | --- |
| `type` | `sigma` |  |
| `eventId` | UUID | The event it is about: the newest of the alert. |
| `reasons` | list of [MatchReason](#matchreason) | Empty when the rule takes everything but its exceptions. |
| `exceptions` | `true` or `false` | The rule also names cases that it leaves out, and the event is none of them. |

### StatsOverviewResponse

| Field | What it is | |
| --- | --- | --- |
| `events` | number |  |
| `alerts` | object |  |
| `alerts.total` | number |  |
| `alerts.byLevel` | number by name |  |
| `alerts.byStatus` | number by name |  |
| `eventsOverTime` | list of object |  |
| `eventsOverTime[].t` | time |  |
| `eventsOverTime[].count` | number |  |
| `alertsOverTime` | list of object |  |
| `alertsOverTime[].t` | time |  |
| `alertsOverTime[].count` | number |  |
| `topSourceIps` | list of object |  |
| `topSourceIps[].ip` | text |  |
| `topSourceIps[].count` | number |  |
| `topUsers` | list of object |  |
| `topUsers[].user` | text |  |
| `topUsers[].count` | number |  |
| `topRules` | list of object |  |
| `topRules[].ruleId` | text |  |
| `topRules[].title` | text |  |
| `topRules[].level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `topRules[].count` | number |  |
