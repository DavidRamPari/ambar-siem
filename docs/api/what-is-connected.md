# What is connected

Where events come from, and who is told. [The rest of the API](README.md).

### `GET /api/hosts`

The hosts, with their last signal.

For whoever can look, also with a key.

Answers `200`: [HostList](#hostlist).

### `POST /api/hosts`

Add a host: its token and the configuration of Fluent Bit.

For administrators.

Body: [HostCreateBody](#hostcreatebody).

Answers `201`: [HostCreated](#hostcreated).

### `PATCH /api/hosts/{name}`

After how long without sending it raises an alert, and a note.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Body: [HostPatchBody](#hostpatchbody).

Answers `200`: [HostSummary](#hostsummary).

### `DELETE /api/hosts/{name}`

Take out one that was added and never sent anything, with its keys.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Answers `204`, with nothing in it.

### `GET /api/hosts/{name}/unread`

What it sent that could not be read, by the reason, with some of the lines.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Answers `200`: [UnreadLines](#unreadlines).

### `POST /api/hosts/{name}/retire`

Say that it is not going to send any more: its keys go, and what it sent stays.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Answers `200`: [HostRetired](#hostretired).

### `GET /api/devices`

The devices that send syslog, and whether the collector of the installation works.

For whoever can look, also with a key.

Answers `200`: [DeviceList](#devicelist).

### `POST /api/devices`

Take syslog from one more device: a firewall, a switch.

For administrators.

Body: [DeviceCreateBody](#devicecreatebody).

Answers `201`: [Device](#device).

### `PATCH /api/devices/{name}`

Change what a device is, or the address that it sends from.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Body: [DevicePatchBody](#devicepatchbody).

Answers `200`: [Device](#device).

### `DELETE /api/devices/{name}`

Take no more syslog from a device. What it sent stays.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host as the list has it: letters, digits, ".", "_" and "-". |

Answers `204`, with nothing in it.

### `POST /api/collector/devices`

What the syslog collector asks every few seconds, with `SYSLOG_TOKEN`: from whom to take messages. It says who else sent some.

For a program, with its token.

Body: [CollectorReportBody](#collectorreportbody).

Answers `200`: [CollectorDevices](#collectordevices).

### `GET /api/connectors`

The connectors, which read from a service by themselves.

For whoever can look, also with a key.

Answers `200`: [ConnectorList](#connectorlist).

### `POST /api/connectors`

Add a connector.

For administrators.

Body: [ConnectorCreateBody](#connectorcreatebody).

Answers `201`: [ConnectorSummary](#connectorsummary).

### `PATCH /api/connectors/{id}`

Change a connector, or turn it on or off.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [ConnectorPatchBody](#connectorpatchbody).

Answers `200`: [ConnectorSummary](#connectorsummary).

### `DELETE /api/connectors/{id}`

Remove a connector; its events stay.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `POST /api/connectors/{id}/test`

Ask the service whether it lets the connector in.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [ConnectorTestResult](#connectortestresult).

### `GET /api/destinations`

Who is told.

For whoever can look, also with a key.

Answers `200`: [DestinationList](#destinationlist).

### `POST /api/destinations`

Tell somebody else.

For administrators.

Body: [DestinationCreateBody](#destinationcreatebody).

Answers `201`: [DestinationCreated](#destinationcreated).

### `PATCH /api/destinations/{id}`

Change a destination, or turn it on or off.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [DestinationUpdateBody](#destinationupdatebody).

Answers `200`: [DestinationCreated](#destinationcreated).

### `DELETE /api/destinations/{id}`

Delete a destination, with what waits for it.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `POST /api/destinations/{id}/test`

Send a message of trial now.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [DestinationTest](#destinationtest).

### `GET /api/destinations/{id}/messages`

Its last 20 messages.

For whoever can look, also with a key.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [DestinationMessages](#destinationmessages).

### `GET /api/actions`

What can be asked for in a case.

For whoever can look, also with a key.

Answers `200`: [ActionList](#actionlist).

### `POST /api/actions`

A new action.

For administrators.

Body: [ActionCreateBody](#actioncreatebody).

Answers `201`: [ActionCreated](#actioncreated).

### `PATCH /api/actions/{id}`

Change an action, or turn it on or off.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [ActionUpdateBody](#actionupdatebody).

Answers `200`: [ActionCreated](#actioncreated).

### `DELETE /api/actions/{id}`

Delete an action.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `POST /api/actions/{id}/test`

Send a message of trial, which asks for nothing.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [DestinationTest](#destinationtest).

## What a webhook gets

Each request is signed as [Standard Webhooks](https://www.standardwebhooks.com/) says, and there are libraries for that in most languages. The key is shown once, when the webhook is made.

| Header | What it has |
| --- | --- |
| `webhook-id` | The same each time that the same thing is sent, so that nothing is done twice |
| `webhook-timestamp` | When it was sent, in seconds since 1970: one that is old is not of now |
| `webhook-signature` | `v1,` and the HMAC-SHA256, in base64, of the id, the time and the body, joined by dots |

With anything but a `2xx` it did not arrive: a notification is tried again later, and an action for about two minutes.

| | What it is |
| --- | --- |
| What a destination of the kind webhook gets | [WebhookBody](#webhookbody) |
| What an action sends when somebody approves it | [ActionBody](#actionbody) |

## What is sent and answered

### Action

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `description` | text | What it does, for whoever has to approve it. |
| `target` | `host`, `user` or `address` | What it is done to. |
| `approvers` | `other` or `anyone` |  |
| `enabled` | `true` or `false` |  |
| `host` | text | The host that is told: all that is shown of an address that may be a secret. |
| `lastRun` | object or `null` | The last time that it was approved, and how that went. |
| `createdAt` | time |  |
| `updatedAt` | time |  |

### ActionBody

The body of the webhook, signed as those of the notifications. `webhook-id` is the same each time that one approval is sent: whoever gets it twice does it once.

| Field | What it is | |
| --- | --- | --- |
| `type` | `action.run` or `test` |  |
| `timestamp` | time | When it was approved. |
| `data` | object |  |
| `data.action` | text |  |
| `data.target` | [ActionTarget](cases.md#actiontarget) or `null` | What it is done to. It comes from a log or from a person, and is only ever a value. |
| `data.reason` | text or `null` |  |
| `data.case` | object or `null` |  |
| `data.askedBy` | text or `null` |  |
| `data.approvedBy` | text or `null` |  |

### ActionCreateBody

`POST /api/actions`.

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `description` | text (500 characters at most) |  |
| `target` | `host`, `user` or `address` |  |
| `approvers` | `other` or `anyone` |  |
| `credentials` | [WebhookCredentials](#webhookcredentials) |  |

### ActionCreated

The key that signs is made by the server and shown once: null when it was not made now.

| Field | What it is | |
| --- | --- | --- |
| `action` | [Action](#action) |  |
| `signingSecret` | text or `null` |  |

### ActionList

`GET /api/actions`, by name.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Action](#action) |  |

### ActionUpdateBody

`PATCH /api/actions/:id`. What was asked for before a change can no longer be approved.

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `description` (optional) | text (500 characters at most) |  |
| `target` (optional) | `host`, `user` or `address` |  |
| `approvers` (optional) | `other` or `anyone` |  |
| `credentials` (optional) | [WebhookCredentials](#webhookcredentials) |  |
| `enabled` (optional) | `true` or `false` |  |

### CollectorDevices

What the collector is told: from whom to take messages, and what they are.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of object |  |
| `items[].name` | text | As its messages call it, and as the page of the hosts does. |
| `items[].address` | IPv4 address or IPv6 address | IPv4 or IPv6 address, normalized (no brackets, no zone). |
| `items[].kind` | `fortigate`, `mikrotik`, `linux` or `other` |  |
| `items[].timezone` | text | For the messages that do not say in which time zone their time is. |

### CollectorReportBody

What the collector says each time that it asks which devices there are.

| Field | What it is | |
| --- | --- | --- |
| `refused` | list of [RefusedAddressInput](#refusedaddressinput) (20 at most) |  |
| `unheard` (optional) | list of text (255 characters at most) (200 at most) |  |

### ConnectorCreateBody

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `kind` | `m365` |  |
| `name` | text (64 characters at most) | A connector's name. It is also the host of its events and of its delivery stream, so it follows the ingest endpoint's rule for host names, in lower case; it cannot be changed once the connector exists. |
| `settings` | [M365SettingsInput](#m365settingsinput) | Settings of a Microsoft 365 connector: the tenant and the application registered in it, what to read, the organization's mail domains and how often to poll. |
| `credentials` | [M365Credentials](#m365credentials) | The secret of the registered application. Write-only: the server encrypts it and no answer ever carries it back. Messages never repeat the value. |

### ConnectorError

| Field | What it is | |
| --- | --- | --- |
| `code` | `auth_failed`, `forbidden`, `throttled`, `unavailable`, `invalid_response`, `subscription`, `credentials_unreadable`, `missing_key`, `storage`, `log_closed` or `internal` |  |
| `message` | text (500 characters at most) |  |
| `at` | time |  |

### ConnectorList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [ConnectorSummary](#connectorsummary) |  |
| `unreadable` | list of [UnreadableConnector](#unreadableconnector) | Stored connectors this version cannot read; they are not among `items`. |
| `available` | `true` or `false` | False when the server has no `CONNECTOR_SECRET_KEY`: no connector runs and none can be added until it is set. |

### ConnectorPatchBody

Change what a connector reads, its secret, or whether it runs. Its name stays.

| Field | What it is | |
| --- | --- | --- |
| `enabled` (optional) | `true` or `false` |  |
| `settings` (optional) | [M365SettingsInput](#m365settingsinput) | Settings of a Microsoft 365 connector: the tenant and the application registered in it, what to read, the organization's mail domains and how often to poll. |
| `credentials` (optional) | [M365Credentials](#m365credentials) | The secret of the registered application. Write-only: the server encrypts it and no answer ever carries it back. Messages never repeat the value. |

### ConnectorProgress

| Field | What it is | |
| --- | --- | --- |
| `contentType` | text |  |
| `readThrough` | time or `null` | Content made available before this time has been read, or null before the first read. |

### ConnectorSummary

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `kind` | `m365` |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `settings` | [M365Settings](#m365settings) | Settings of a Microsoft 365 connector: the tenant and the application registered in it, what to read, the organization's mail domains and how often to poll. |
| `status` | `ok`, `waiting`, `failing`, `throttled`, `disabled` or `unavailable` |  |
| `lastRunAt` | time or `null` |  |
| `lastSuccessAt` | time or `null` |  |
| `nextRunAt` | time or `null` |  |
| `failures` | number | Failed runs in a row; the wait before the next one grows with it. |
| `lastError` | [ConnectorError](#connectorerror) or `null` |  |
| `progress` | list of [ConnectorProgress](#connectorprogress) |  |
| `contentLost` | number | Pieces of content the source no longer had, or that could not be read, and were passed. |
| `eventsStored` | number | Events stored from it, as its delivery stream counts them. |
| `createdAt` | time |  |
| `updatedAt` | time |  |

### ConnectorTestResult

What `POST /api/connectors/:id/test` found: a token, and the subscriptions it can see.

| Field | What it is | |
| --- | --- | --- |
| `ok` | `true` or `false` |  |
| `error` | [ConnectorError](#connectorerror) or `null` |  |
| `subscriptions` | list of text | Content types whose subscription is on for this application. |
| `checkedAt` | time |  |

### DeliveryError

| Field | What it is | |
| --- | --- | --- |
| `code` | `unreachable`, `certificate`, `refused`, `not_allowed`, `gone`, `busy`, `failing`, `unreadable` or `internal` |  |
| `status` | number or `null` | The status of the answer, of HTTP or of SMTP, when there was one. |
| `at` | time |  |

### Destination

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRules](#destinationrules) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text or `null` |  |
| `host` | text | The host that gets the messages: all that is shown of an address that is a secret. |
| `waiting` | number | What is still to be told, also what waits for the working hours. |
| `lastSentAt` | time or `null` |  |
| `proven` | `true` or `false` | Whether it took a message or a test since somebody wrote where it is and how to get in. |
| `failingSince` | time or `null` | Since when nothing goes out, and why; null when the last message or test did. |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |
| `nextAttemptAt` | time or `null` | When it is tried again. |
| `createdAt` | time |  |
| `updatedAt` | time |  |
| `kind` | `email` |  |
| `settings` | [EmailSettings](#emailsettings) |  |

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRules](#destinationrules) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text or `null` |  |
| `host` | text | The host that gets the messages: all that is shown of an address that is a secret. |
| `waiting` | number | What is still to be told, also what waits for the working hours. |
| `lastSentAt` | time or `null` |  |
| `proven` | `true` or `false` | Whether it took a message or a test since somebody wrote where it is and how to get in. |
| `failingSince` | time or `null` | Since when nothing goes out, and why; null when the last message or test did. |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |
| `nextAttemptAt` | time or `null` | When it is tried again. |
| `createdAt` | time |  |
| `updatedAt` | time |  |
| `kind` | `slack` |  |
| `settings` | object |  |

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRules](#destinationrules) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text or `null` |  |
| `host` | text | The host that gets the messages: all that is shown of an address that is a secret. |
| `waiting` | number | What is still to be told, also what waits for the working hours. |
| `lastSentAt` | time or `null` |  |
| `proven` | `true` or `false` | Whether it took a message or a test since somebody wrote where it is and how to get in. |
| `failingSince` | time or `null` | Since when nothing goes out, and why; null when the last message or test did. |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |
| `nextAttemptAt` | time or `null` | When it is tried again. |
| `createdAt` | time |  |
| `updatedAt` | time |  |
| `kind` | `teams` |  |
| `settings` | object |  |

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRules](#destinationrules) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text or `null` |  |
| `host` | text | The host that gets the messages: all that is shown of an address that is a secret. |
| `waiting` | number | What is still to be told, also what waits for the working hours. |
| `lastSentAt` | time or `null` |  |
| `proven` | `true` or `false` | Whether it took a message or a test since somebody wrote where it is and how to get in. |
| `failingSince` | time or `null` | Since when nothing goes out, and why; null when the last message or test did. |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |
| `nextAttemptAt` | time or `null` | When it is tried again. |
| `createdAt` | time |  |
| `updatedAt` | time |  |
| `kind` | `telegram` |  |
| `settings` | [TelegramSettings](#telegramsettings) |  |

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text |  |
| `enabled` | `true` or `false` |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRules](#destinationrules) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text or `null` |  |
| `host` | text | The host that gets the messages: all that is shown of an address that is a secret. |
| `waiting` | number | What is still to be told, also what waits for the working hours. |
| `lastSentAt` | time or `null` |  |
| `proven` | `true` or `false` | Whether it took a message or a test since somebody wrote where it is and how to get in. |
| `failingSince` | time or `null` | Since when nothing goes out, and why; null when the last message or test did. |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |
| `nextAttemptAt` | time or `null` | When it is tried again. |
| `createdAt` | time |  |
| `updatedAt` | time |  |
| `kind` | `webhook` |  |
| `settings` | object |  |

### DestinationCreateBody

`POST /api/destinations`.

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `email` |  |
| `settings` | [EmailSettingsInput](#emailsettingsinput) |  |
| `credentials` | [EmailCredentials](#emailcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `slack` |  |
| `settings` | object |  |
| `credentials` | [SlackCredentials](#slackcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `teams` |  |
| `settings` | object |  |
| `credentials` | [TeamsCredentials](#teamscredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `telegram` |  |
| `settings` | [TelegramSettings](#telegramsettings) |  |
| `credentials` | [TelegramCredentials](#telegramcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` | text (100 characters at most) |  |
| `language` | `en` or `es` | In which language the messages of a destination are written. |
| `rules` | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `webhook` |  |
| `settings` | object |  |
| `credentials` | [WebhookCredentials](#webhookcredentials) |  |

### DestinationCreated

What adding or changing one answers. The key that signs the messages of a webhook is made by the server and shown once: null when it was not made now.

| Field | What it is | |
| --- | --- | --- |
| `destination` | [Destination](#destination) |  |
| `signingSecret` | text or `null` |  |

### DestinationList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Destination](#destination) |  |
| `unreadable` | number | How many another version wrote that this one cannot read: they are told nothing. |

### DestinationMessages

`GET /api/destinations/:id/messages`: the last ones, the newest first.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of object |  |
| `items[].id` | UUID |  |
| `items[].title` | text | Its first line, in the language of the destination. |
| `items[].createdAt` | time |  |
| `items[].sentAt` | time or `null` | Null while it has not gone out. |

### DestinationRules

What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new.

| Field | What it is | |
| --- | --- | --- |
| `level` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The least level of a new alert; null for no alert. |
| `hours` | [WorkingHours](#workinghours) or `null` | Null when every hour is the same. |
| `cases` | `true` or `false` | When a case is opened, given to somebody, closed or opened again. |
| `summaryAt` | text or `null` | At what time it gets a summary; null for never. |
| `summaryOf` | `day` or `week` | Of the last 24 hours, every day; or of the week that ended, on Mondays. |
| `timeZone` | text (64 characters at most) | A time zone that this machine knows, by its name in the IANA list. |

### DestinationRulesInput

What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new.

| Field | What it is | |
| --- | --- | --- |
| `level` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The least level of a new alert; null for no alert. |
| `hours` | [WorkingHoursInput](#workinghoursinput) or `null` | Null when every hour is the same. |
| `cases` | `true` or `false` | When a case is opened, given to somebody, closed or opened again. |
| `summaryAt` | text or `null` | At what time it gets a summary; null for never. |
| `summaryOf` | `day` or `week` | Of the last 24 hours, every day; or of the week that ended, on Mondays. `"day"` when it is not said. |
| `timeZone` | text (64 characters at most) | A time zone that this machine knows, by its name in the IANA list. |

### DestinationTest

`POST /api/destinations/:id/test`: whether a message of trial went out.

| Field | What it is | |
| --- | --- | --- |
| `ok` | `true` or `false` |  |
| `error` | [DeliveryError](#deliveryerror) or `null` |  |

### DestinationUpdateBody

`PATCH /api/destinations/:id`. `kind` is the one that it has, and says how the rest is read; a destination does not become one of another kind.

It is one of these:

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `enabled` (optional) | `true` or `false` |  |
| `language` (optional) | `en` or `es` | In which language the messages of a destination are written. |
| `rules` (optional) | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` (optional) | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `email` |  |
| `settings` (optional) | [EmailSettingsInput](#emailsettingsinput) |  |
| `credentials` (optional) | [EmailCredentials](#emailcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `enabled` (optional) | `true` or `false` |  |
| `language` (optional) | `en` or `es` | In which language the messages of a destination are written. |
| `rules` (optional) | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` (optional) | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `slack` |  |
| `settings` (optional) | object |  |
| `credentials` (optional) | [SlackCredentials](#slackcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `enabled` (optional) | `true` or `false` |  |
| `language` (optional) | `en` or `es` | In which language the messages of a destination are written. |
| `rules` (optional) | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` (optional) | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `teams` |  |
| `settings` (optional) | object |  |
| `credentials` (optional) | [TeamsCredentials](#teamscredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `enabled` (optional) | `true` or `false` |  |
| `language` (optional) | `en` or `es` | In which language the messages of a destination are written. |
| `rules` (optional) | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` (optional) | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `telegram` |  |
| `settings` (optional) | [TelegramSettings](#telegramsettings) |  |
| `credentials` (optional) | [TelegramCredentials](#telegramcredentials) |  |

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) |  |
| `enabled` (optional) | `true` or `false` |  |
| `language` (optional) | `en` or `es` | In which language the messages of a destination are written. |
| `rules` (optional) | [DestinationRulesInput](#destinationrulesinput) | What a destination is told. An alert that is not told outside of the working hours is told when they begin, with the others of that time, if it is still new. |
| `dashboardUrl` (optional) | text (2,048 characters at most) or `null` | Where the links of the messages lead: the address with which people open the dashboard. |
| `kind` | `webhook` |  |
| `settings` (optional) | object |  |
| `credentials` (optional) | [WebhookCredentials](#webhookcredentials) |  |

### Device

| Field | What it is | |
| --- | --- | --- |
| `name` | text | As its messages call it, and as the page of the hosts does. |
| `address` | IPv4 address or IPv6 address | IPv4 or IPv6 address, normalized (no brackets, no zone). |
| `kind` | `fortigate`, `mikrotik`, `linux` or `other` |  |
| `timezone` | text | For the messages that do not say in which time zone their time is. |
| `createdAt` | time |  |
| `createdBy` | text |  |

### DeviceCreateBody

| Field | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host that is added or that sends, by the ingest endpoint's rule for `host` (`ingestQuerySchema`). It is not "." nor "..", which the address of its page cannot have. |
| `address` | text |  |
| `kind` | `fortigate`, `mikrotik`, `linux` or `other` |  |
| `timezone` | text (64 characters at most) |  |

### DeviceList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Device](#device) |  |
| `collector` | object |  |
| `collector.on` | `true` or `false` | Whether the installation has a collector, which `./deploy/ambar syslog on` gives it. |
| `collector.working` | `true` or `false` | Whether it asked which devices there are in the last minute: it asks every few seconds. |
| `collector.lastSeenAt` | time or `null` | When it last asked; null when it has not since the server started. |
| `collector.port` | number from 1 to 65,535 | Where it listens, over TCP and over UDP. |
| `collector.refused` | list of [RefusedAddress](#refusedaddress) | Who else sent something in the last hour, the last ones first. A firewall has many addresses, and the one that it sends from may not be the one that somebody wrote. |
| `collector.unheard` | list of text | The devices that it cannot listen to, as one of IPv6 in a machine that has none. |

### DevicePatchBody

| Field | What it is | |
| --- | --- | --- |
| `address` (optional) | text |  |
| `kind` (optional) | `fortigate`, `mikrotik`, `linux` or `other` |  |
| `timezone` (optional) | text (64 characters at most) |  |

### EmailCredentials

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) | Empty when the server does not ask for one. |

### EmailSettings

| Field | What it is | |
| --- | --- | --- |
| `host` | text (255 characters at most) | The name or the address of the mail server. Never the address where whoever hosts the machine answers, such as 169.254.169.254, however it is written. |
| `port` | number from 1 to 65,535 |  |
| `security` | `tls` or `starttls` | `tls` from the first byte (465), or `starttls`, which is asked for and not optional (587). |
| `username` | text (254 characters at most) | Empty for a server that does not ask who sends. |
| `from` | e-mail address | An address as mail servers take it, without a name or anything that could be a header. |
| `to` | any JSON |  |

### EmailSettingsInput

| Field | What it is | |
| --- | --- | --- |
| `host` | text (255 characters at most) | The name or the address of the mail server. Never the address where whoever hosts the machine answers, such as 169.254.169.254, however it is written. |
| `port` | number from 1 to 65,535 |  |
| `security` | `tls` or `starttls` | `tls` from the first byte (465), or `starttls`, which is asked for and not optional (587). |
| `username` | text (254 characters at most) | Empty for a server that does not ask who sends. |
| `from` | e-mail address | An address as mail servers take it, without a name or anything that could be a header. |
| `to` | list of e-mail address (20 at most) |  |

### HostCreateBody

| Field | What it is | |
| --- | --- | --- |
| `name` | text (255 characters at most) | The name of a host that is added or that sends, by the ingest endpoint's rule for `host` (`ingestQuerySchema`). It is not "." nor "..", which the address of its page cannot have. |
| `system` | `linux` or `windows` |  |
| `sources` | list of `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` (6 at most) |  |
| `channels` (optional) | list of `security`, `system`, `powershell`, `defender`, `openssh` or `sysmon` (6 at most) | For Windows: the channels to read. |
| `paths` (optional) | list of text (512 characters at most) (16 at most) for each of `nginx_access`, `apache_access`, `caddy_access` or `traefik_access` | For Linux: where each web log is, when it is not in `WEB_LOG_PATHS`. |
| `serverUrl` | text (2,048 characters at most) | Where Fluent Bit sends: Ámbar's address as the host reaches it. |
| `again` (optional) | `true` | The keys that were made for this host before and that it never used are not valid any more. |

### HostCreated

| Field | What it is | |
| --- | --- | --- |
| `host` | [HostSummary](#hostsummary) |  |
| `token` | [IngestToken](#ingesttoken) | A stored ingest token. The secret itself is shown once, when the token is created. |
| `secret` | text | Shown once, inside `config` too. |
| `config` | [ShipperConfig](#shipperconfig) |  |
| `authority` | object or `null` | What `config` needs next to it when the certificate of this server has an authority of its own: PEM, and its SHA-256. Null when every machine knows who signed it. |

### HostList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [HostSummary](#hostsummary) |  |

### HostPatchBody

| Field | What it is | |
| --- | --- | --- |
| `silentAfterSeconds` (optional) | number from 60 to 31,536,000 or `null` |  |
| `note` (optional) | text (1,000 characters at most) or `null` |  |

### HostRetired

`POST /api/hosts/:name/retire`: what was done, and what it could not do.

| Field | What it is | |
| --- | --- | --- |
| `host` | [HostSummary](#hostsummary) |  |
| `revoked` | number | Keys that were only of this host, and are not valid any more. |
| `stillAllowed` | list of [StillAllowed](#stillallowed) |  |

### HostSummary

| Field | What it is | |
| --- | --- | --- |
| `name` | text |  |
| `sources` | list of `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | Source types it sends, from its delivery streams. |
| `awaited` | list of `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | The ones that were chosen when it was added and of which nothing has ever come: a log that is in another place, or that nobody writes. The others may come, and hide it. |
| `firstSeenAt` | time or `null` |  |
| `lastSeenAt` | time or `null` | When Ámbar last received something from it. |
| `lastEventAt` | time or `null` | The newest event time it sent. |
| `lagSeconds` | number or `null` | `lastSeenAt − lastEventAt`, in seconds: how far behind its events arrive. |
| `eventsLast24h` | number |  |
| `linesRejected` | number | Lines refused since it was first seen: lines Ámbar could not read, or for another host than the token allows (the name typed when it was added differs from the one in its logs). |
| `lastRejectedAt` | time or `null` | When the last of them came, of those of the last thirty days; null for none. |
| `silentAfterSeconds` | number or `null` | Null: never silent. |
| `note` | text or `null` |  |
| `declared` | `true` or `false` | Whether an analyst added it or stated something about it. |
| `retiredAt` | time or `null` | When somebody retired it, and who. One that has sent since then says so too, with the status of any other host. |
| `retiredBy` | text or `null` |  |
| `status` | `ok`, `silent`, `waiting` or `retired` |  |

### IngestToken

A stored ingest token. The secret itself is shown once, when the token is created.

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `label` | text (100 characters at most) |  |
| `prefix` | text | First characters of the secret, so an operator can tell tokens apart. |
| `sources` | list of `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | Source types the token may send; empty: every source. |
| `hosts` | list of text | Host names, or prefixes ending in `*`, the token may send for; empty: every host. |
| `createdAt` | time |  |
| `lastUsedAt` | time or `null` |  |
| `revokedAt` | time or `null` |  |

### M365Credentials

The secret of the registered application. Write-only: the server encrypts it and no answer ever carries it back. Messages never repeat the value.

| Field | What it is | |
| --- | --- | --- |
| `clientSecret` | text (1,024 characters at most) |  |

### M365Settings

Settings of a Microsoft 365 connector: the tenant and the application registered in it, what to read, the organization's mail domains and how often to poll.

| Field | What it is | |
| --- | --- | --- |
| `tenantId` | text | A GUID, as Microsoft Entra writes tenant and application ids; kept lower-cased. |
| `clientId` | text | A GUID, as Microsoft Entra writes tenant and application ids; kept lower-cased. |
| `contentTypes` | any JSON |  |
| `domains` | any JSON |  |
| `pollSeconds` | number from 60 to 3,600 |  |

### M365SettingsInput

Settings of a Microsoft 365 connector: the tenant and the application registered in it, what to read, the organization's mail domains and how often to poll.

| Field | What it is | |
| --- | --- | --- |
| `tenantId` | text | A GUID, as Microsoft Entra writes tenant and application ids; kept lower-cased. |
| `clientId` | text | A GUID, as Microsoft Entra writes tenant and application ids; kept lower-cased. |
| `contentTypes` | list of `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint` or `Audit.General` (4 at most) |  |
| `domains` | list of text (50 at most) |  |
| `pollSeconds` | number from 60 to 3,600 | `300` when it is not said. |

### RefusedAddress

An address that sent something and is of no device: nothing of it was taken.

| Field | What it is | |
| --- | --- | --- |
| `address` | IPv4 address or IPv6 address | IPv4 or IPv6 address, normalized (no brackets, no zone). |
| `lastSeenAt` | time |  |
| `docker` (optional) | `true` or `false` | It is Docker, in the machine of the collector, and no device: what comes over IPv6 and what that machine sends to itself arrives from its address, so nobody can say whose it was. |

### RefusedAddressInput

An address that sent something and is of no device: nothing of it was taken.

| Field | What it is | |
| --- | --- | --- |
| `address` | IPv4 address or IPv6 address | IPv4 or IPv6 address, normalized (no brackets, no zone). |
| `lastSeenAt` | time |  |
| `docker` (optional) | `true` or `false` | It is Docker, in the machine of the collector, and no device: what comes over IPv6 and what that machine sends to itself arrives from its address, so nobody can say whose it was. |

### ShipperConfig

| Field | What it is | |
| --- | --- | --- |
| `filename` | text |  |
| `text` | text |  |

### SlackCredentials

The addresses of Slack's incoming webhooks: whoever has one can write in the channel.

| Field | What it is | |
| --- | --- | --- |
| `url` | text (2,048 characters at most) | An https address whose host is one of these or under it. |

### StillAllowed

What still lets a retired host send, because it is not only of that host: a key that is also of others, by its label; `INGEST_TOKEN`; or a connector, which goes on asking for its log.

| Field | What it is | |
| --- | --- | --- |
| `by` | `token`, `environment` or `connector` |  |
| `label` | text or `null` | The label of the key; null for the others. |

### TeamsCredentials

Those of a flow of the Workflows app of Teams, which took the place of its connectors.

| Field | What it is | |
| --- | --- | --- |
| `url` | text (2,048 characters at most) | An https address whose host is one of these or under it. |

### TelegramCredentials

What

| Field | What it is | |
| --- | --- | --- |
| `token` | text |  |

### TelegramSettings

| Field | What it is | |
| --- | --- | --- |
| `chatId` | text | The number of a chat, which is negative for a group, or the |

### UnreadLines

What a host sent in the last thirty days that is no event, by its log and by the reason. No rule saw these lines and no search finds them. The last ones first.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of object |  |
| `items[].source` | text |  |
| `items[].reason` | text | As whoever sent them was told. |
| `items[].lines` | number |  |
| `items[].firstAt` | time |  |
| `items[].lastAt` | time |  |
| `items[].samples` | list of [UnreadSample](#unreadsample) | The first ones and the last ones, the oldest first. |

### UnreadSample

A line that could not be read, as it came: whoever sends it writes what they want in it.

| Field | What it is | |
| --- | --- | --- |
| `at` | time | When it came. |
| `text` | text |  |
| `cut` | `true` or `false` | It was longer, and this is how it began. |

### UnreadableConnector

A stored connector this version cannot read: its kind or its settings do not validate, because another version wrote them, or someone did by hand. It does not run and shows only what names it; it can be removed, and added again.

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text (64 characters at most) |  |
| `kind` | text (64 characters at most) | The kind as stored, which this version may not know. |
| `updatedAt` | time |  |

### WebhookBody

The body of a webhook, in the shape that the Standard Webhooks specification recommends. The three headers of that specification say its id, its time and its signature.

| Field | What it is | |
| --- | --- | --- |
| `type` | `alerts.new`, `cases.changed`, `summary`, `summary.week` or `test` |  |
| `timestamp` | time |  |
| `data` | any JSON by name | What each type says; the messages of a chat say the same in words. |

### WebhookCredentials

| Field | What it is | |
| --- | --- | --- |
| `url` | text (2,048 characters at most) | An address that takes a POST: `https`, or `http` for a program in this machine or in the network of the house, where there are no certificates. Never one of whoever hosts it, 169.254.169.254 among them. |

### WorkingHours

The hours in which somebody works, in the time zone of the rules.

| Field | What it is | |
| --- | --- | --- |
| `days` | any JSON | 1 is Monday and 7 is Sunday. |
| `from` | text |  |
| `to` | text |  |
| `outside` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The least level that is told outside of them; null for none. |

### WorkingHoursInput

The hours in which somebody works, in the time zone of the rules.

| Field | What it is | |
| --- | --- | --- |
| `days` | list of number from 1 to 7 | 1 is Monday and 7 is Sunday. |
| `from` | text |  |
| `to` | text |  |
| `outside` | `informational`, `low`, `medium`, `high`, `critical` or `null` | The least level that is told outside of them; null for none. |
