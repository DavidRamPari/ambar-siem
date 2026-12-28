# Ingest

What the machines send. It takes a token of its own (`Authorization: Bearer …`), which is made in Hosts or in Security. [The rest of the API](README.md).

### `POST /api/ingest`

Lines of one source, as the machine writes them. The body may be compressed with gzip.

For a program, with its token.

| In the query | What it is | |
| --- | --- | --- |
| `source` | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the lines. |
| `host` | text (255 characters at most) | Default host for lines that do not carry one (web access logs). `"unknown"` when it is not said. |
| `tz` | text (64 characters at most) | IANA zone for timestamps without an offset (RFC 3164 syslog). `"UTC"` when it is not said. |
| `ack` | `evaluated` or `stored` | When the answer is sent: `evaluated` waits until the request's events went through detection, so the alert counts are final; `stored` answers once the events are stored and leaves detection to the reorder buffer (for shippers). `"evaluated"` when it is not said. |

Body: `text/plain`: One event in each line; or `application/x-ndjson`: One JSON value in each line.

Answers `200`: [IngestSummary](#ingestsummary).

### `POST /api/ingest/upload`

A file that somebody uploads in the dashboard, with the session instead of a token. A line that is stored already is not stored again.

For analysts.

| In the query | What it is | |
| --- | --- | --- |
| `source` | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` | What wrote the lines. |
| `host` | text (255 characters at most) | Default host for lines that do not carry one (web access logs). `"unknown"` when it is not said. |
| `tz` | text (64 characters at most) | IANA zone for timestamps without an offset (RFC 3164 syslog). `"UTC"` when it is not said. |
| `since` (optional) | UUID | For the next pieces of a file, `began` of the answer to its first one: what is stored since then is of the same file, which can have a line several times. Without it, whatever is stored already is of before. |

Body: `text/plain`: One event in each line; or `application/x-ndjson`: One JSON value in each line.

Answers `200`: [UploadSummary](#uploadsummary).

### `POST /api/ingest/recognize`

Which log the first lines of a file are of. Nothing is stored.

For analysts.

| In the query | What it is | |
| --- | --- | --- |
| `name` (optional) | text (255 characters at most) |  |

Body: `text/plain`: The first lines, 256 KB at most.

Answers `200`: [RecognizedLog](#recognizedlog).

## What is sent and answered

### IngestSummary

| Field | What it is | |
| --- | --- | --- |
| `accepted` | number |  |
| `rejected` | number |  |
| `rejections` | list of object (20 at most) | First 20 rejected lines (1-based line numbers). |
| `rejections[].line` | number |  |
| `rejections[].reason` | text |  |
| `alertsCreated` | number |  |
| `alertsUpdated` | number |  |
| `durationMs` | number |  |
| `pending` | number | Accepted events that had not been evaluated when the answer was written (`ack=stored`). |
| `late` | number | Accepted events that arrived behind events already evaluated. |
| `period` | object or `null` | When the first and the last of the accepted events were, by their own time; none, null. |

### Problem

| Field | What it is | |
| --- | --- | --- |
| `type` | text |  |
| `title` | text |  |
| `status` | number from 400 to 599 |  |
| `detail` (optional) | text |  |
| `errors` (optional) | list of object |  |
| `errors[].path` | text |  |
| `errors[].message` | text |  |

### RecognizedLog

Which log a file is, by its first lines.

| Field | What it is | |
| --- | --- | --- |
| `source` | `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald`, `m365_audit` or `null` | Null when nobody reads half of them. |
| `lines` | number | How many lines were looked at. |
| `read` | number | How many of them are of that log. |
| `from` | time or `null` | When the first of those was, to send the oldest file first; without one, null. |

### UploadSummary

What an upload answers. Its `period` is also of the lines that were there.

| Field | What it is | |
| --- | --- | --- |
| `accepted` | number |  |
| `rejected` | number |  |
| `rejections` | list of object (20 at most) | First 20 rejected lines (1-based line numbers). |
| `rejections[].line` | number |  |
| `rejections[].reason` | text |  |
| `alertsCreated` | number |  |
| `alertsUpdated` | number |  |
| `durationMs` | number |  |
| `pending` | number | Accepted events that had not been evaluated when the answer was written (`ack=stored`). |
| `late` | number | Accepted events that arrived behind events already evaluated. |
| `period` | object or `null` | When the first and the last of the accepted events were, by their own time; none, null. |
| `repeated` | number | Lines that were stored already, and are not stored again. |
| `began` | UUID or `null` | What the next pieces of the same file say in `since`; null when no line of it was read. |
