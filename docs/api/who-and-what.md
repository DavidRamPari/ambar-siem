# Who and what

The machines and the people that the alerts are about, and what others know of them. [The rest of the API](README.md).

### `GET /api/entities`

Hosts, users or addresses, those that ask most for a look first.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` | Machines, people or addresses. `"host"` when it is not said. |
| `q` (optional) | text (200 characters at most) | Part of the name, the owner or the note. |
| `show` | `risk` or `all` | `risk`: with open alerts that add something; `all`: the whole inventory too. `"risk"` when it is not said. |
| `offset` | number from 0 to 1,000,000 | How many to leave out at the beginning. `0` when it is not said. |
| `limit` | number from 1 to 200 | The most that one answer has. `50` when it is not said. |

Answers `200`: [EntityList](#entitylist).

### `GET /api/entities/{kind}/{name}`

One of them, with why it has its points of risk.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` |  |
| `name` | text (512 characters at most) |  |

Answers `200`: [EntityDetail](#entitydetail).

### `PATCH /api/entities/{kind}/{name}`

How much it matters, who looks after it and a note.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` |  |
| `name` | text (512 characters at most) |  |

Body: [EntityPatchBody](#entitypatchbody).

Answers `200`: [Entity](alerts.md#entity).

### `GET /api/inventory`

The inventory, as a file for a spreadsheet.

For analysts, also with a key.

Answers `200`: `text/csv`: A row for each one.

### `POST /api/inventory`

Put an inventory in, or say what it would change.

For analysts, also with a key.

Body: [InventoryBody](#inventorybody).

Answers `200`: [InventoryResult](#inventoryresult).

### `GET /api/indicators/lists`

The lists of threats.

For whoever can look, also with a key.

Answers `200`: [IndicatorLists](#indicatorlists).

### `POST /api/indicators/lists`

A new list, with nothing in it.

For analysts, also with a key.

Body: [IndicatorListCreateBody](#indicatorlistcreatebody).

Answers `201`: [IndicatorList](#indicatorlist).

### `PATCH /api/indicators/lists/{id}`

What is said of a list, and whether it is on.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [IndicatorListPatchBody](#indicatorlistpatchbody).

Answers `200`: [IndicatorList](#indicatorlist).

### `DELETE /api/indicators/lists/{id}`

Delete a list.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `POST /api/indicators/lists/{id}/file`

Bring what a list has, or say what it would change.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `mode` | `replace` or `add` | `replace`: the list has what the file has and nothing else; `add`: also what it had. `"replace"` when it is not said. |
| `apply` | `true` or `false` | Without it nothing changes, and the answer says what would. `"false"` when it is not said. |

Body: `text/plain`: An indicator in each line, CSV, STIX 2.1 or MISP.

Answers `200`: [IndicatorFileResult](#indicatorfileresult).

### `GET /api/indicators/lists/{id}/indicators`

What a list has.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `q` (optional) | text (255 characters at most) | How the value begins. |
| `kind` (optional) | `address`, `domain` or `file` | Of one kind only. |
| `offset` | number from 0 to 2,000,000 | How many to leave out at the beginning. `0` when it is not said. |
| `limit` | number from 1 to 100 | The most that one answer has. `50` when it is not said. |

Answers `200`: [IndicatorPage](#indicatorpage).

## What is sent and answered

### EntityDetail

| Field | What it is | |
| --- | --- | --- |
| `entity` | [Entity](alerts.md#entity) |  |
| `reasons` | list of [RiskReason](#riskreason) | What the sum is made of, those that add most first. |
| `alerts` | list of [Alert](alerts.md#alert) (100 at most) | The alerts that are counted, the newest ones first. |
| `countries` | [CountrySource](alerts.md#countrysource) or `null` | Where the countries come from. Whoever shows one has to say it. |
| `threats` | list of [KnownThreat](alerts.md#knownthreat) | The lists of threat indicators that have it now, when it is an address. |

### EntityList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Entity](alerts.md#entity) | Those with more points first, and then by name. |
| `total` | number | How many there are, and how many of each kind have points. |
| `atRisk` | object |  |
| `atRisk.host` | number |  |
| `atRisk.user` | number |  |
| `atRisk.address` | number |  |
| `full` | text or `null` | The host that has brought so many names that no more are noted from it, if there is one. |
| `countries` | [CountrySource](alerts.md#countrysource) or `null` | Where the countries come from. Whoever shows one has to say it. |

### EntityPatchBody

| Field | What it is | |
| --- | --- | --- |
| `importance` (optional) | `low`, `normal`, `high` or `critical` |  |
| `owner` (optional) | text (200 characters at most) or `null` |  |
| `note` (optional) | text (1,000 characters at most) or `null` |  |

### Indicator

| Field | What it is | |
| --- | --- | --- |
| `kind` | `address`, `domain` or `file` |  |
| `value` | text |  |
| `note` | text or `null` | What the list says of it. |
| `link` | text or `null` | The page that the list gives for it; only `https` and `http`. |
| `addedAt` | time |  |
| `expiresAt` | time or `null` | After this it is no longer compared; null: while it is in the list. |

### IndicatorFileResult

| Field | What it is | |
| --- | --- | --- |
| `found` | object | What the file has that can be used, by kind and each one once. |
| `found.address` | number |  |
| `found.domain` | number |  |
| `found.file` | number |  |
| `added` | number | What the list did not have, and what it loses. |
| `removed` | number |  |
| `problems` | list of [IndicatorProblem](#indicatorproblem) |  |
| `applied` | `true` or `false` |  |

### IndicatorList

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `origin` | text or `null` | Where it comes from and under which terms, in the words of whoever brought it. |
| `terms` | text or `null` |  |
| `enabled` | `true` or `false` |  |
| `days` | number or `null` | For how many days it is good since it was last brought, and until when that is. Past it nothing is compared with the list. Null: until somebody changes it. |
| `goodUntil` | time or `null` |  |
| `counts` | object | What it has, and how many of them are past a date of their own. |
| `counts.address` | number |  |
| `counts.domain` | number |  |
| `counts.file` | number |  |
| `counts.expired` | number |  |
| `createdBy` | text |  |
| `createdAt` | time |  |
| `broughtBy` | text | When what it has was last brought, and by whom. |
| `broughtAt` | time |  |
| `matches` | number | Events that had something of it, and the last of them. |
| `lastMatchAt` | time or `null` |  |
| `lookBack` | [LookBack](#lookback) or `null` | The last search for it among what was stored; null when there was nothing to look for. |

### IndicatorListCreateBody

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `origin` (optional) | text (500 characters at most) or `null` |  |
| `terms` (optional) | text (500 characters at most) or `null` |  |
| `days` | number from 1 to 3,650 or `null` |  |

### IndicatorListPatchBody

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `origin` (optional) | text (500 characters at most) or `null` |  |
| `terms` (optional) | text (500 characters at most) or `null` |  |
| `days` (optional) | number from 1 to 3,650 or `null` |  |
| `enabled` (optional) | `true` or `false` |  |

### IndicatorLists

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [IndicatorList](#indicatorlist) (100 at most) |  |

### IndicatorPage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Indicator](#indicator) |  |
| `total` | number |  |

### IndicatorProblem

Lines that cannot be used, or not all of them, for one reason: how many, and the first ones.

| Field | What it is | |
| --- | --- | --- |
| `code` | `url`, `not-public`, `wide`, `one-word`, `empty-file`, `unknown`, `expired` or `bad-date` |  |
| `lines` | number |  |
| `examples` | list of object (5 at most) |  |
| `examples[].line` | number |  |
| `examples[].value` | text |  |

### InventoryBody

| Field | What it is | |
| --- | --- | --- |
| `text` | text (2,000,000 characters at most) | CSV with a row of titles. |
| `apply` | `true` or `false` | False: only says what it would do. |

### InventoryProblem

| Field | What it is | |
| --- | --- | --- |
| `line` | number | Of the file, from 1. |
| `code` | `no-titles`, `no-name`, `kind`, `address`, `shared`, `importance`, `long`, `character`, `repeated` or `quote` |  |
| `value` | text | What is written there, cut. |

### InventoryResult

| Field | What it is | |
| --- | --- | --- |
| `added` | number | The rows that can be used: new names, names with something different, and the same. |
| `changed` | number |  |
| `same` | number |  |
| `wrong` | number | Rows that cannot be used, and the first of them. With one, nothing is applied. |
| `problems` | list of [InventoryProblem](#inventoryproblem) (50 at most) |  |
| `applied` | `true` or `false` |  |

### LookBack

The search for what is new in a list among the events that were stored before it.

| Field | What it is | |
| --- | --- | --- |
| `state` | `waiting`, `running`, `done`, `too-many` or `failed` |  |
| `from` | time | The period, and up to where it was looked at, from the newest to the oldest. |
| `to` | time |  |
| `doneFrom` | time |  |
| `events` | number | Events that were looked at, and those that have something of the list. |
| `found` | number |  |

### RiskReason

One rule in the sum: it counts once, with the alert that adds most.

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | text |  |
| `ruleTitle` | text |  |
| `level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `alerts` | number | How many open alerts of it there are, and when the last one matched, by the clock of the server. |
| `lastSeen` | time |  |
| `points` | number | Before the importance. |
