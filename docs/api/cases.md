# Cases

What people do about the alerts, together and with its history. [The rest of the API](README.md).

### `GET /api/cases`

The cases, the last to be opened first.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `state` (optional) | text | Any of these, with commas between them: `open`, `closed`. |
| `owner` (optional) | `me`, `nobody` or UUID | `me`, `nobody` or the id of an account. |
| `q` (optional) | text (200 characters at most) | Words of the title, or the number. |
| `cursor` (optional) | text (256 characters at most) | Where the answer before ended, its `nextCursor`; without it, the first ones. |
| `limit` (optional) | number from 1 to 200 | The most that one answer has. |

Answers `200`: [CasePage](#casepage).

### `POST /api/cases`

Open a case.

For analysts, also with a key.

Body: [CaseCreateBody](#casecreatebody).

Answers `201`: [CaseDetail](#casedetail).

### `GET /api/cases/people`

Who can have a case.

For whoever can look, also with a key.

Answers `200`: [CasePeople](#casepeople).

### `GET /api/cases/times`

How many wait, and how long those of the last 30 days took.

For whoever can look, also with a key.

Answers `200`: [CaseTimes](#casetimes).

### `GET /api/cases/near`

The alerts and the cases that could go with an alert.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `alert` | UUID | The alert for which a case is going to be opened. |

Answers `200`: [CaseNear](#casenear).

### `GET /api/cases/loose-alerts`

The open alerts that are in no case.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `about` (optional) | text (256 characters at most) | Part of the name of a machine, a user or an address that they name. |

Answers `200`: [LooseAlerts](#loosealerts).

### `GET /api/cases/{id}`

One case, with all that was done.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [CaseDetail](#casedetail).

### `PATCH /api/cases/{id}`

Another title, or somebody else.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseUpdateBody](#caseupdatebody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/alerts`

Bring alerts into it.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseAlertsBody](#casealertsbody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/alerts/remove`

Take alerts out of it.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseAlertsBody](#casealertsbody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/comments`

Write what was found or done.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseCommentBody](#casecommentbody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/close`

Close it with its alerts, and say how it ended.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseCloseBody](#caseclosebody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/reopen`

Open it again.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [CaseDetail](#casedetail).

### `GET /api/cases/{id}/summary`

What an AI would be told of it, to write a summary.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | In which language it is written. `"en"` when it is not said. |
| `written` (optional) | `true` or `false` | Also what people wrote in the case: its title, the comments, the notes and the reasons. |

Answers `200`: [CaseSummaryDraft](#casesummarydraft).

### `POST /api/cases/{id}/summary`

Have an AI write a summary of it, which stays in the case.

For analysts.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseSummaryBody](#casesummarybody).

Answers `200`: [CaseDetail](#casedetail).

### `GET /api/cases/{id}/guides`

What the guides of its rules say to do.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | Of what explains each rule. `"en"` when it is not said. |

Answers `200`: [CaseGuides](#caseguides).

### `POST /api/cases/{id}/tasks`

Add something to do, in one’s own words or from a guide.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [CaseTasksBody](#casetasksbody).

Answers `200`: [CaseDetail](#casedetail).

### `PATCH /api/cases/{id}/tasks/{taskId}`

Say that it is done or not needed, or open it again.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `taskId` | UUID |  |

Body: [CaseTaskUpdateBody](#casetaskupdatebody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/runs`

Ask for an action; nothing is sent until somebody approves it.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [RunCreateBody](#runcreatebody).

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/runs/{runId}/approve`

Approve an action, and then it is sent.

For analysts.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `runId` | UUID |  |

Answers `200`: [CaseDetail](#casedetail).

### `POST /api/cases/{id}/runs/{runId}/reject`

Say no to an action.

For analysts.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `runId` | UUID |  |

Body: [RunRejectBody](#runrejectbody).

Answers `200`: [CaseDetail](#casedetail).

### `GET /api/cases/{id}/report`

The report of a case, as it is now.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | Of what explains each rule. `"en"` when it is not said. |

Answers `200`: [CaseReport](#casereport).

### `GET /api/cases/{id}/evidence`

Every event of its alerts, once each, in a file whose SHA-256 is in the report.

For analysts, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: `application/x-ndjson`: One event in each line.

### `GET /api/reports/week`

The summary of a week.

For whoever can look, also with a key.

| In the query | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | Of what explains each rule. `"en"` when it is not said. |
| `week` | day | A week, by its Monday: `2026-12-14`. |
| `timeZone` | text (64 characters at most) | Where the reader is: a week begins at their midnight. |

Answers `200`: [WeekReport](#weekreport).

## What is sent and answered

### ActionRun

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `action` | object | The action as it was when somebody asked for it; `id` is null when it is not there now. |
| `action.id` | UUID or `null` |  |
| `action.name` | text |  |
| `action.description` | text |  |
| `action.host` | text |  |
| `action.approvers` | `other` or `anyone` |  |
| `target` | [ActionTarget](#actiontarget) | What it is done to. It comes from a log or from a person, and is only ever a value. |
| `named` | `true` or `false` | Whether some alert of the case names it. |
| `about` | object or `null` | What Ámbar knows of it now. |
| `signedIn` | object or `null` | The people who signed in to Ámbar from the target, when it is an address, in the last thirty days. Null when nobody did. |
| `reason` | text |  |
| `state` | `waiting`, `sending`, `done`, `failed`, `rejected` or `expired` | How it goes: it waits for somebody to approve it, it is being sent, the other side took it, it did not, somebody said no, or nobody said anything in time. |
| `askedAt` | time |  |
| `askedBy` | text |  |
| `expiresAt` | time | When it can no longer be approved. |
| `decidedAt` | time or `null` | Who approved it or said no, when, and why not. |
| `decidedBy` | text or `null` |  |
| `note` | text or `null` |  |
| `endedAt` | time or `null` | When the other side took it, or when it was given up. |
| `error` | [RunError](#runerror) or `null` | Why it was not taken the last time that it was tried. |

### ActionTarget

What it is done to. It comes from a log or from a person, and is only ever a value.

| Field | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` |  |
| `name` | text |  |

### AddedException

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `rule` | text or `null` | Null for every rule. |
| `reason` | text |  |
| `createdBy` | text |  |
| `until` | time |  |

### Case

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `number` | number | What people call it by: 1, 2, 3… |
| `title` | text |  |
| `state` | `open` or `closed` |  |
| `level` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The highest of its alerts; null while it has none. |
| `owner` | [CasePerson](#caseperson) or `null` | Somebody who can have a case: an account that is an analyst or an administrator. |
| `alerts` | number |  |
| `openAlerts` | number | Those of them that are not closed. |
| `firstAlertAt` | time or `null` | When the first of its alerts was raised, from which the times are counted. |
| `openedAt` | time |  |
| `openedBy` | text |  |
| `closedAt` | time or `null` |  |
| `closedBy` | text or `null` |  |
| `resolution` | `true_positive`, `false_positive`, `benign`, `mistake` or `null` |  |
| `summary` | text or `null` |  |
| `waitingActions` | number | Actions that somebody asked for in it and nobody has approved yet. |
| `updatedAt` | time | The last time that somebody did something in it. |

### CaseAction

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `kind` | `opened` |  |
| `alerts` | number |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `comment` |  |
| `text` | text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `added` |  |
| `alerts` | object | Some of the alerts that somebody added or took out, and how many they were. |
| `alerts.count` | number |  |
| `alerts.first` | list of object |  |
| `alerts.first[].id` | UUID |  |
| `alerts.first[].title` | text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `removed` |  |
| `alerts` | object | Some of the alerts that somebody added or took out, and how many they were. |
| `alerts.count` | number |  |
| `alerts.first` | list of object |  |
| `alerts.first[].id` | UUID |  |
| `alerts.first[].title` | text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `owner` |  |
| `from` | text or `null` |  |
| `to` | text or `null` |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `title` |  |
| `from` | text |  |
| `to` | text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `closed` |  |
| `resolution` | `true_positive`, `false_positive`, `benign` or `mistake` |  |
| `summary` | text |  |
| `alerts` | number | Alerts that were still open and were closed with it. |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `reopened` |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `tasks` |  |
| `count` | number |  |
| `first` | list of text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `task` |  |
| `text` | text |  |
| `state` | `open`, `done` or `skipped` |  |
| `note` | text or `null` |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `asked` |  |
| `run` | UUID |  |
| `action` | text |  |
| `target` | [ActionTarget](#actiontarget) | What it is done to. It comes from a log or from a person, and is only ever a value. |
| `reason` | text |  |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `approved` |  |
| `run` | UUID |  |
| `action` | text |  |
| `target` | [ActionTarget](#actiontarget) | What it is done to. It comes from a log or from a person, and is only ever a value. |

| Field | What it is | |
| --- | --- | --- |
| `kind` | `rejected` |  |
| `run` | UUID |  |
| `action` | text |  |
| `target` | [ActionTarget](#actiontarget) | What it is done to. It comes from a log or from a person, and is only ever a value. |
| `note` | text or `null` |  |

What came of it, which Ámbar writes down.

| Field | What it is | |
| --- | --- | --- |
| `kind` | `ran` |  |
| `run` | UUID |  |
| `action` | text |  |
| `target` | [ActionTarget](#actiontarget) | What it is done to. It comes from a log or from a person, and is only ever a value. |
| `state` | `done`, `failed` or `expired` |  |
| `error` | object or `null` |  |

An AI wrote it because somebody asked for it.

| Field | What it is | |
| --- | --- | --- |
| `kind` | `summary` |  |
| `text` | text |  |
| `lang` | `en` or `es` |  |
| `host` | text | Where the service is, without its path: `api.example.com`, `10.0.0.5:11434`. |
| `model` | text |  |

### CaseAlertsBody

`POST /api/cases/:id/alerts` and `POST /api/cases/:id/alerts/remove`.

| Field | What it is | |
| --- | --- | --- |
| `alertIds` | list of UUID (500 at most) |  |

### CaseCloseBody

`POST /api/cases/:id/close`: how it ended, for it and for its alerts that are open.

| Field | What it is | |
| --- | --- | --- |
| `resolution` | `true_positive`, `false_positive`, `benign` or `mistake` | `mistake` is for a case without alerts. |
| `summary` | text (4,000 characters at most) | What people write or paste, with its line breaks; it is only ever shown as text. |
| `seen` (optional) | UUID | The last entry of the case that whoever closes it has read. If somebody else did something in it afterwards it stays open (`something-new`), since closing it closes its alerts too. Without this it is closed as it is. |

### CaseCommentBody

`POST /api/cases/:id/comments`.

| Field | What it is | |
| --- | --- | --- |
| `text` | text (4,000 characters at most) | What people write or paste, with its line breaks; it is only ever shown as text. |

### CaseCreateBody

`POST /api/cases`. Its alerts that were new are acknowledged: somebody has them now.

| Field | What it is | |
| --- | --- | --- |
| `title` | text (200 characters at most) | One line, since it is shown in lists. |
| `alertIds` (optional) | list of UUID (500 at most) |  |
| `ownerId` (optional) | UUID or `null` | Null leaves it for whoever takes it. Without it, it is of whoever opens it. |

### CaseDetail

`GET /api/cases/:id`, and what each change of a case answers.

| Field | What it is | |
| --- | --- | --- |
| `case` | [Case](#case) |  |
| `alerts` | list of [Alert](alerts.md#alert) (500 at most) | The first to happen goes first. |
| `entries` | list of [CaseEntry](#caseentry) |  |
| `near` | list of [Alert](alerts.md#alert) (50 at most) | Open alerts of no case that name a host, a user or an address of its alerts, not far from them in time; the most severe first. None for a case that is closed. |
| `tasks` | list of [CaseTask](#casetask) | What there is to do, in the order in which it was added. |
| `runs` | list of [ActionRun](#actionrun) | The actions that somebody asked for, the last one first. |
| `writer` | [SummaryWriter](#summarywriter) or `null` | With whom a summary of it can be written; null where nobody said with whom. |

### CaseEntry

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `at` | time |  |
| `by` | text | The user name of whoever did it. |
| `key` (optional) | text | The name of the key, when it was a program of theirs that did it. |
| `action` | [CaseAction](#caseaction) or `null` | Null for one that a newer version wrote and this one cannot read. |

### CaseGuides

`GET /api/cases/:id/guides?lang=es`: what the guides of its rules say to do.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of object | The highest rule first; those without a guide are not there. |
| `items[].ruleId` | text |  |
| `items[].title` | text |  |
| `items[].level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `items[].steps` | list of object |  |
| `items[].steps[].part` | `triage` or `response` |  |
| `items[].steps[].index` | number |  |
| `items[].steps[].text` | text |  |
| `items[].steps[].added` | `true` or `false` | It is a task of the case already, in whatever language. |

### CaseNear

| Field | What it is | |
| --- | --- | --- |
| `alerts` | list of [Alert](alerts.md#alert) (50 at most) |  |
| `cases` | list of [CaseLink](alerts.md#caselink) | Open cases with an alert that is near this one. |

### CasePage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Case](#case) |  |
| `nextCursor` | text (256 characters at most) or `null` |  |

### CasePeople

`GET /api/cases/people`: who can have a case.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [CasePerson](#caseperson) |  |

### CasePerson

Somebody who can have a case: an account that is an analyst or an administrator.

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `username` | text |  |
| `name` | text |  |

### CaseReport

| Field | What it is | |
| --- | --- | --- |
| `at` | time | When it was made. A case goes on, and its report does not. |
| `case` | [Case](#case) |  |
| `alerts` | list of [Alert](alerts.md#alert) (500 at most) | The first to happen goes first. |
| `entries` | list of [CaseEntry](#caseentry) |  |
| `detections` | list of [Detection](#detection) (20 at most) | The most severe first. |
| `moreRules` | number | Rules that are not in `detections` because there are too many. |
| `involved` | object |  |
| `involved.items` | list of [Involved](#involved) (36 at most) | Of each kind, those that more alerts name go first. |
| `involved.more` | object | How many of each kind are not in `items`. |
| `involved.more.host` | number |  |
| `involved.more.user` | number |  |
| `involved.more.address` | number |  |
| `involved.countries` | [CountrySource](alerts.md#countrysource) or `null` | Where the countries come from. Whoever shows one has to say it. |
| `involved.threats` | list of [KnownThreat](alerts.md#knownthreat) | Values of its events that are in a list of threats. |
| `evidence` | [Evidence](#evidence) | The file with every event of the alerts of a case, by which it can be told from another. |

### CaseSummaryBody

`POST /api/cases/:id/summary`: asks for it, and leaves it in the case.

| Field | What it is | |
| --- | --- | --- |
| `lang` | `en` or `es` | In which language it is written. `"en"` when it is not said. |
| `written` | `true` or `false` | As in the query. `false` when it is not said. |
| `sha256` | text | Of what the person saw. If the case is another one since then, nothing is sent. |

### CaseSummaryDraft

| Field | What it is | |
| --- | --- | --- |
| `writer` | [SummaryWriter](#summarywriter) | With whom a summary is written, as the configuration of the server says. |
| `instructions` | text | What the AI is told to do, the same for every case. |
| `facts` | text | What it is told of the case, with a label in the place of each name. |
| `labels` | number | How many names have a label. |
| `written` | object | The words that somebody wrote which are in it, and how many of them are a label now. Whoever tries passwords tries `admin` and `mail`, so a name of the case can also be a word. |
| `written.words` | number |  |
| `written.labels` | number |  |
| `sha256` | text | Of the instructions and the facts: by it, what is sent is what somebody saw. |

### CaseTask

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `text` | text |  |
| `state` | `open`, `done` or `skipped` |  |
| `guide` | object or `null` | The rule whose guide it is a step of, which AI wrote; null for what somebody wrote. |
| `addedAt` | time |  |
| `addedBy` | text |  |
| `endedAt` | time or `null` | When it was done or left, by whom, and what they said; null while it is open. |
| `endedBy` | text or `null` |  |
| `note` | text or `null` |  |

### CaseTaskUpdateBody

`PATCH /api/cases/:id/tasks/:taskId`.

| Field | What it is | |
| --- | --- | --- |
| `state` | `open`, `done` or `skipped` |  |
| `note` (optional) | text (1,000 characters at most) or `null` |  |

### CaseTasksBody

`POST /api/cases/:id/tasks`. Steps that are tasks of the case already are left out.

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `text` | text (500 characters at most) | Somebody writes it in a line or two. |

| Field | What it is | |
| --- | --- | --- |
| `steps` | list of object (500 at most) |  |
| `steps[].ruleId` | UUID |  |
| `steps[].part` | `triage` or `response` |  |
| `steps[].index` | number from 0 to 100 |  |
| `lang` | `en` or `es` | In which language they are written in the case. |

### CaseTimes

| Field | What it is | |
| --- | --- | --- |
| `days` | number |  |
| `opened` | number |  |
| `closed` | number |  |
| `open` | number | Now, whenever they were opened. |
| `withoutOwner` | number | Of them, those that nobody has. |
| `toOpen` | number or `null` | Seconds that half of them took at most; null with none. |
| `toClose` | number or `null` | Seconds that half of them took at most; null with none. |

### CaseUpdateBody

`PATCH /api/cases/:id`.

| Field | What it is | |
| --- | --- | --- |
| `title` (optional) | text (200 characters at most) | One line, since it is shown in lists. |
| `ownerId` (optional) | UUID or `null` |  |

### Detection

What one rule raised in a case.

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | text |  |
| `title` | text |  |
| `level` | `informational`, `low`, `medium`, `high` or `critical` | The highest of its alerts. |
| `alerts` | number |  |
| `matches` | number | Times that it matched, also those whose events are not kept. |
| `kept` | number | Events of its alerts that are in the evidence. |
| `firstSeen` | time |  |
| `lastSeen` | time |  |
| `hosts` | list of text |  |
| `techniques` | list of text |  |
| `tactics` | list of text |  |
| `author` | text or `null` |  |
| `url` | text or `null` |  |
| `license` | `DRL-1.1`, `MIT`, `AGPL-3.0-only` or `null` |  |
| `explained` | [Explanation](#explanation) or `null` | What it means that a rule matched, for somebody who does not know it: the summary of its playbook, which AI wrote, or what Ámbar says of one of its own monitors. |
| `events` | list of [NormalizedEvent](events.md#normalizedevent) (3 at most) | In the order in which they happened. |

### Evidence

The file with every event of the alerts of a case, by which it can be told from another.

| Field | What it is | |
| --- | --- | --- |
| `events` | number | How many events it has, one on each line. |
| `bytes` | number |  |
| `sha256` | text |  |
| `missing` | number | Events that an alert had and the server has no more. |

### Explanation

What it means that a rule matched, for somebody who does not know it: the summary of its playbook, which AI wrote, or what Ámbar says of one of its own monitors.

| Field | What it is | |
| --- | --- | --- |
| `text` | text |  |
| `byAi` | `true` or `false` |  |

### Involved

Somebody or something that the alerts of a case name.

| Field | What it is | |
| --- | --- | --- |
| `kind` | `host`, `user` or `address` |  |
| `name` | text | As it was first written. Upper and lower case are the same name. |
| `importance` | `low`, `normal`, `high` or `critical` |  |
| `owner` | text or `null` |  |
| `address` | [AddressFacts](alerts.md#addressfacts) or `null` | Of an address. |
| `alerts` | number |  |

### LooseAlerts

| Field | What it is | |
| --- | --- | --- |
| `alerts` | list of [Alert](alerts.md#alert) (50 at most) |  |

### RunCreateBody

`POST /api/cases/:id/runs`: somebody asks for an action.

| Field | What it is | |
| --- | --- | --- |
| `actionId` | UUID |  |
| `target` | text (512 characters at most) | Of the kind that the action takes. |
| `reason` | text (1,000 characters at most) |  |

### RunError

| Field | What it is | |
| --- | --- | --- |
| `code` | `unreachable`, `certificate`, `refused`, `not_allowed`, `gone`, `busy`, `failing`, `unreadable`, `internal` or `late` |  |
| `status` | number or `null` | The status of the answer, of HTTP or of SMTP, when there was one. |
| `at` | time |  |

### RunRejectBody

`POST /api/cases/:id/runs/:runId/reject`, also by whoever asked and thought again.

| Field | What it is | |
| --- | --- | --- |
| `note` | text (1,000 characters at most) or `null` |  |

### SummaryWriter

With whom a summary is written, as the configuration of the server says.

| Field | What it is | |
| --- | --- | --- |
| `host` | text | Where the service is, without its path: `api.example.com`, `10.0.0.5:11434`. |
| `model` | text |  |
| `inside` | `true` or `false` | The service is in the own network, so what it is sent does not leave it. |

### WeekReport

| Field | What it is | |
| --- | --- | --- |
| `at` | time | When it was made. What people did later with its alerts and its cases is not in it. |
| `week` | day | A week, by its Monday: `2026-12-14`. |
| `timeZone` | text |  |
| `from` | time |  |
| `to` | time | When it ends. It can be in the future: then its numbers are until now. |
| `alerts` | object | Alerts by when they were raised. |
| `alerts.byLevel` | number by name | How many of each level; every level is there. |
| `alerts.before` | number by name | Of the week before. |
| `alerts.byDay` | list of object (7 at most) |  |
| `alerts.byDay[].day` | day |  |
| `alerts.byDay[].byLevel` | number by name | How many of each level; every level is there. |
| `alerts.outcome` | object | How those of the week are now. |
| `alerts.outcome.open` | number | Those of which nobody has said what they are: with the next three, all of them. |
| `alerts.outcome.openSevere` | number | Those of level high or critical that are not closed, whatever they are. |
| `alerts.outcome.truePositive` | number |  |
| `alerts.outcome.falsePositive` | number |  |
| `alerts.outcome.benign` | number |  |
| `cases` | object |  |
| `cases.opened` | number |  |
| `cases.closed` | number |  |
| `cases.toOpen` | number or `null` | From the first alert until somebody opened it, of those that were opened. |
| `cases.toClose` | number or `null` | Until it was closed, of those that were closed. |
| `cases.items` | list of [Case](#case) (10 at most) | Those that were open at some moment of the week; the most severe first. |
| `cases.total` | number | How many there are. |
| `rules` | list of [WeekRule](#weekrule) (5 at most) | What raised alerts; the most severe first, and then what raised more. |
| `moreRules` | number |  |
| `watched` | object |  |
| `watched.hosts` | number | Hosts that were sending. |
| `watched.events` | number or `null` | Events of the week; null when some of them have left the server. |
| `exceptions` | object | They leave out what a rule finds, so whoever reads this sees each one that was added. |
| `exceptions.items` | list of [AddedException](#addedexception) (10 at most) |  |
| `exceptions.added` | number |  |
| `exceptions.inForce` | number |  |
| `pending` | object or `null` | What there is to do now. Null for a week that ended long ago. |

### WeekRule

| Field | What it is | |
| --- | --- | --- |
| `ruleId` | text |  |
| `title` | text |  |
| `level` | `informational`, `low`, `medium`, `high` or `critical` |  |
| `alerts` | number |  |
| `hosts` | number |  |
| `falsePositives` | number | Those of its alerts that somebody closed as a false positive. |
| `author` | text or `null` |  |
| `url` | text or `null` |  |
| `license` | `DRL-1.1`, `MIT`, `AGPL-3.0-only` or `null` |  |
| `explained` | [Explanation](#explanation) or `null` | What it means that a rule matched, for somebody who does not know it: the summary of its playbook, which AI wrote, or what Ámbar says of one of its own monitors. |
