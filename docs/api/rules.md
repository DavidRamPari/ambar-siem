# Rules

What is looked for: the rules of the repository and those written in the dashboard. [The rest of the API](README.md).

### `GET /api/rules`

The rules.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `q` (optional) | text (256 characters at most) | Part of its title, its name, its description, its id or its file. |
| `level` (optional) | text | Any of these, with commas between them: `informational`, `low`, `medium`, `high`, `critical`. |
| `technique` (optional) | text | The id of a technique of ATT&CK, exactly: `T1110.001`. |
| `origin` (optional) | `sigmahq`, `centinela` or `own` | Of SigmaHQ, of Ámbar or of this installation. |
| `supported` (optional) | `true` or `false` | Those that the engine can run, or the others. |
| `enabled` (optional) | `true` or `false` | Those that are on, or the others. |
| `waiting` (optional) | `true` or `false` | Those that nothing they look at arrives for, or the others. |
| `cursor` (optional) | text (256 characters at most) | Where the answer before ended, its `nextCursor`; without it, the first ones. |
| `limit` (optional) | number from 1 to 200 | The most that one answer has. |

Answers `200`: [RulesPage](#rulespage).

### `POST /api/rules`

Keep a new rule, which is off.

For analysts, also with a key.

Body: [NewRuleBody](#newrulebody).

Answers `201`: [RuleMeta](alerts.md#rulemeta).

### `GET /api/rules/new`

The text to begin a rule with, from another rule or from an event.

For analysts, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | UUID | The rule to copy. |
| `event` (optional) | UUID | The event that the rule has to find. |
| `language` | `en` or `es` | Of the comments in the text. `"en"` when it is not said. |

Answers `200`: [RuleDraft](#ruledraft).

### `POST /api/rules/check`

What is wrong with the text of a rule, and what it would do.

For analysts, also with a key.

Body: [RuleCheckBody](#rulecheckbody).

Answers `200`: [RuleCheck](#rulecheck).

### `POST /api/rules/try`

What the text of a rule would find; it keeps nothing.

For analysts, also with a key.

Body: [RuleTryBody](#ruletrybody).

Answers `200`: [RuleTry](#ruletry).

### `GET /api/rules/{id}`

One rule, with its text.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [RuleDetailResponse](#ruledetailresponse).

### `PATCH /api/rules/{id}`

Turn it on or off, or give its alerts another level.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [RulePatchBody](#rulepatchbody).

Answers `200`: [RuleMeta](alerts.md#rulemeta).

### `PUT /api/rules/{id}`

Another text for a rule of the dashboard.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [ChangedRuleBody](#changedrulebody).

Answers `200`: [RuleMeta](alerts.md#rulemeta).

### `DELETE /api/rules/{id}`

Delete a rule of the dashboard.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `GET /api/rules/{id}/versions`

Every text that a rule of the dashboard has had.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [RuleVersions](#ruleversions).

### `GET /api/rules/{id}/playbook`

What to do when it is triggered.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | In which language it is written. `"en"` when it is not said. |

Answers `200`: [PlaybookResponse](#playbookresponse).

### `GET /api/playbooks/in-short`

What some rules alert of, each in a sentence.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | In which language it is written. `"en"` when it is not said. |
| `rules` | text (8,000 characters at most) | The ids of the rules, with commas between them. |

Answers `200`: [InShortResponse](#inshortresponse).

### `GET /api/rules/{id}/hunt`

The last time that it was run over the stored events.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [HuntResponse](#huntresponse).

### `POST /api/rules/{id}/hunt`

Run it over the stored events; it raises no alerts.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [HuntBody](#huntbody).

Answers `201`: [HuntResponse](#huntresponse).

### `POST /api/rules/{id}/hunt/stop`

Stop it, and keep what it found.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [HuntResponse](#huntresponse).

### `GET /api/attack`

The matrix of ATT&CK, with the rules and the alerts of each technique.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `from` (optional) | time |  |
| `to` (optional) | time |  |

Answers `200`: [AttackResponse](#attackresponse).

### `GET /api/coverage`

What the rules have to look at, and what is missing for the others.

For whoever can look, also with a key.

Answers `200`: [CoverageResponse](#coverageresponse).

## What is sent and answered

### AttackResponse

| Field | What it is | |
| --- | --- | --- |
| `tactics` | list of object |  |
| `tactics[].id` | text |  |
| `tactics[].shortname` | text |  |
| `tactics[].name` | text |  |
| `tactics[].techniques` | list of object |  |
| `tactics[].techniques[].id` | text | ATT&CK technique or sub-technique id, e.g. `T1110` or `T1110.001`. |
| `tactics[].techniques[].name` | text |  |
| `tactics[].techniques[].url` | text |  |
| `tactics[].techniques[].rules` | number | Supported, enabled rules that map to the technique. |
| `tactics[].techniques[].waiting` | number | Those of them that nothing they look at arrives for. |
| `tactics[].techniques[].alerts` | number | Alerts in the time range that map to the technique. |

### ChangedRuleBody

| Field | What it is | |
| --- | --- | --- |
| `source` | text (60,000 characters at most) |  |
| `version` | number | The one that was being changed: it is refused when somebody changed it meanwhile. |

### CoverageResponse

| Field | What it is | |
| --- | --- | --- |
| `rules` | object |  |
| `rules.enabled` | number |  |
| `rules.waiting` | number |  |
| `techniques` | object | Techniques with an enabled rule, and those of them that a rule can see today. |
| `techniques.withRules` | number |  |
| `techniques.seen` | number |  |
| `feeds` | list of [FeedCoverage](#feedcoverage) | Those that rules look at, the ones that more rules wait for first. |
| `unknown` | number | Machines of which it is not known what they send: nothing since the last update. |

### FeedCoverage

| Field | What it is | |
| --- | --- | --- |
| `feed` | `windows_sysmon`, `windows_security`, `windows_powershell`, `windows_channels`, `linux_sysmon`, `linux_logs`, `web_access`, `fortigate`, `mikrotik`, `m365` or `threat_lists` |  |
| `rules` | number | Enabled rules that look at its logs. |
| `waiting` | number | Those of them that have nothing to look at, neither from this feed nor from another. |
| `techniques` | number | Techniques that no rule can see today, and that one of the rules that wait would. |
| `arrives` | `true` or `false` | Whether something of it has arrived. |
| `machines` | object | Machines that send it, and those of the same system that send other things and not this. |
| `machines.sending` | number |  |
| `machines.without` | number |  |
| `missing` | list of object | What it can send and does not arrive, with how many rules wait for it. |
| `missing[].logsource` | [LogSource](events.md#logsource) | A Sigma logsource. Keys a rule does not set are ignored when routing. |
| `missing[].rules` | number |  |

### Hunt

| Field | What it is | |
| --- | --- | --- |
| `from` | time | The period it looks at. |
| `to` | time |  |
| `state` | `running`, `done`, `stopped` or `failed` |  |
| `doneTo` | time | Everything before this is looked at. |
| `events` | number | The events that could match, which were given to the rule. |
| `matches` | number |  |
| `alerts` | number | The alerts they would be if nobody closed any: one lasts until it is not seen for a while. |
| `leftOut` | number | Matches that are not among those because an exception leaves them out. |
| `firstMatch` | time or `null` | When the first match happened, and the last one. |
| `lastMatch` | time or `null` |  |
| `bucket` | `5m`, `1h` or `1d` | Matches over time: by hours when the period is short and by days when it is long, those of whoever asked for it. Steps with none are left out. |
| `utcOffset` | number from -720 to 840 | Minutes the reader's clock is ahead of UTC: a day of a chart begins at their midnight. |
| `overTime` | list of object |  |
| `overTime[].t` | time |  |
| `overTime[].count` | number |  |
| `found` | list of [HuntMatch](#huntmatch) (50 at most) | The newest first. |
| `startedBy` | text |  |
| `startedAt` | time |  |
| `endedAt` | time or `null` |  |

### HuntBody

| Field | What it is | |
| --- | --- | --- |
| `from` | time |  |
| `to` | time |  |
| `utcOffset` | number from -720 to 840 | Minutes the reader's clock is ahead of UTC: a day of a chart begins at their midnight. `0` when it is not said. |

### HuntMatch

One match: an event or, for a correlation, the events that fulfil it.

| Field | What it is | |
| --- | --- | --- |
| `t` | time | When it happened; for a correlation, its last event or the end of the silence after it. |
| `silentSince` | time or `null` | When the last event happened, for a rule that waits for a silence; null for the others. |
| `events` | number | How many events it is, and the last one; null when that one is not stored any more. |
| `event` | [NormalizedEvent](events.md#normalizedevent) or `null` |  |

### HuntResponse

`GET /api/rules/:id/hunt`: null when the rule has had none.

| Field | What it is | |
| --- | --- | --- |
| `hunt` | [Hunt](#hunt) or `null` |  |

### InShortResponse

What each rule alerts of, in a sentence: the first one of its playbook.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of object | Those that have a playbook. |
| `items[].ruleId` | text |  |
| `items[].text` | text (300 characters at most) |  |

### NewRuleBody

| Field | What it is | |
| --- | --- | --- |
| `source` | text (60,000 characters at most) |  |

### OwnRule

Who wrote a rule, and which of the texts that it has had is the one it has now.

| Field | What it is | |
| --- | --- | --- |
| `version` | number |  |
| `createdBy` | text |  |
| `createdAt` | time |  |
| `changedBy` | text |  |
| `changedAt` | time |  |

### Playbook

| Field | What it is | |
| --- | --- | --- |
| `summary` | text (4,000 characters at most) |  |
| `whatItDetects` | text (4,000 characters at most) |  |
| `whyItMatters` | text (4,000 characters at most) |  |
| `triageSteps` | list of text (4,000 characters at most) (20 at most) |  |
| `falsePositives` | list of text (4,000 characters at most) (20 at most) |  |
| `responseSteps` | list of text (4,000 characters at most) (20 at most) |  |
| `severityRationale` | text (4,000 characters at most) |  |

### PlaybookResponse

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | UUID |  |
| `lang` | `en` or `es` |  |
| `playbook` | [Playbook](#playbook) |  |
| `rule` | object | Attribution of the rule the playbook was written from. |
| `rule.title` | text |  |
| `rule.author` | text or `null` |  |
| `rule.url` | text or `null` |  |
| `rule.license` | `DRL-1.1`, `MIT`, `AGPL-3.0-only` or `null` |  |
| `generated` | object |  |
| `generated.tool` | text |  |
| `generated.model` | text |  |
| `generated.at` | text |  |
| `generated.review` | text | `unreviewed` until a person checks the content. |
| `generated.notice` | text |  |
| `ruleChanged` | day or `null` | The day the rule was changed, when nobody has read the playbook with it since. |

### RuleCheck

| Field | What it is | |
| --- | --- | --- |
| `problems` | list of [RuleProblem](#ruleproblem) | In the order of the text. |
| `rule` | [RuleMeta](alerts.md#rulemeta) or `null` | What the rule says of itself; null while it has an error. |
| `logs` | object or `null` | What has to be connected for it to have logs, and whether they arrive; null for the same. |
| `silences` | list of object | The rules that raise no alerts of their own while this one is on. |
| `silences[].id` | UUID |  |
| `silences[].title` | text |  |
| `fields` | list of text | Those that its last events have, and then the ones that other rules ask for in its logs. |

### RuleCheckBody

| Field | What it is | |
| --- | --- | --- |
| `source` | text (60,000 characters at most) |  |
| `id` (optional) | UUID | The one that is being changed; none for a new one. |

### RuleDetailResponse

| Field | What it is | |
| --- | --- | --- |
| `rule` | [RuleMeta](alerts.md#rulemeta) |  |
| `source` | text | The rule's YAML source text. |
| `waiting` | `true` or `false` | Nothing that it looks at arrives. |
| `own` | [OwnRule](#ownrule) or `null` | Of a rule that was written in the dashboard; null for one of the repository. |

### RuleDraft

| Field | What it is | |
| --- | --- | --- |
| `source` | text (60,000 characters at most) |  |

### RuleListItem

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
| `matches` | number | Number of alerts the rule produced. |
| `waiting` | `true` or `false` | Nothing that it looks at arrives. |

### RulePatchBody

| Field | What it is | |
| --- | --- | --- |
| `enabled` (optional) | `true` or `false` |  |
| `level` (optional) | `informational`, `low`, `medium`, `high`, `critical` or `null` | The level that its alerts take; null gives it back the one its author chose. |

### RuleProblem

| Field | What it is | |
| --- | --- | --- |
| `severity` | `error` or `warning` |  |
| `code` | `yaml`, `yaml-tab`, `yaml-indent`, `yaml-quotes`, `yaml-escape`, `yaml-repeated`, `yaml-several`, `not-a-rule`, `too-much`, `missing`, `value`, `title-long`, `level`, `id`, `id-taken`, `id-changed`, `name-taken`, `status`, `attribution`, `selection-empty`, `selection`, `value-empty`, `value-null`, `modifier`, `modifier-together`, `modifier-expand`, `modifier-keyword`, `modifier-wildcard`, `network`, `exists`, `number`, `time`, `regex`, `timeframe`, `condition`, `condition-name`, `condition-names`, `condition-old`, `correlation`, `correlation-type`, `correlation-timespan`, `correlation-condition`, `correlation-rule`, `correlation-rule-broken`, `correlation-cycle`, `correlation-group`, `correlation-alias`, `key`, `selection-unused`, `field`, `logsource`, `lint-partial-path`, `lint-folder`, `lint-bad-start`, `lint-separator`, `lint-file-name`, `lint-cmd-space`, `lint-dword` or `lint-unsatisfiable` |  |
| `detail` | text or `null` | What it is about, as it is written: a key, a name, a value. |
| `suggestion` | text or `null` | What was probably meant. |
| `line` | number or `null` | Counted from 1; null when it is about something that is not there. |

### RuleTry

| Field | What it is | |
| --- | --- | --- |
| `hours` | `1`, `24`, `168` or `null` | What was looked at; null when it was one event, or a line. |
| `matched` | number | Of a correlation, how many times it would have been triggered. |
| `times` | list of time (5 at most) | When the last ones happened, the newest first. |
| `examples` | list of [TriedEvent](#triedevent) (5 at most) | Those that match, the newest first. When none does, the one that comes closest. |

### RuleTryBody

| Field | What it is | |
| --- | --- | --- |
| `source` | text (60,000 characters at most) |  |
| `id` (optional) | UUID | The one that is being changed; none for a new one. |
| `with` | object |  |

### RuleVersion

One of the texts that a rule has had.

| Field | What it is | |
| --- | --- | --- |
| `version` | number |  |
| `source` | text or `null` | Null when it was deleted then. |
| `writtenBy` | text |  |
| `writtenAt` | time |  |

### RuleVersions

The newest first.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [RuleVersion](#ruleversion) |  |

### RulesPage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [RuleListItem](#rulelistitem) |  |
| `nextCursor` | text (256 characters at most) or `null` |  |

### TriedEvent

| Field | What it is | |
| --- | --- | --- |
| `event` | [NormalizedEvent](events.md#normalizedevent) |  |
| `matched` | `true` or `false` |  |
| `otherLogs` | `true` or `false` | It is of a log that the rule does not look at, so what it says does not matter. |
| `parts` | list of [TriedPart](#triedpart) | Empty for a correlation, which looks at other rules. |

### TriedItem

One thing that a rule asks for, and what the event says there.

| Field | What it is | |
| --- | --- | --- |
| `key` | text | As written in the rule; `keywords` for what is looked for in the whole line. |
| `matched` | `true` or `false` |  |
| `said` | text or `null` | The beginning of it; null when the event does not have it. |

### TriedPart

| Field | What it is | |
| --- | --- | --- |
| `name` | text |  |
| `matched` | `true` or `false` |  |
| `leavesOut` | `true` or `false` | The rule leaves out what matches it. |
| `items` | list of [TriedItem](#trieditem) | Of the alternative that matches or, when none does, of the one that comes closest. |
