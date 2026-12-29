/**
 * Pipeline contracts (ARCHITECTURE §2.3). Implementations live in their owners' folders;
 * `index.ts` wires the defaults.
 */
import type {
  Alert,
  AlertRuleType,
  IngestAck,
  IngestSummary,
  Level,
  License,
  LogSource,
  NormalizedEvent,
  SourceType,
  UploadSummary,
} from '@centinela/shared';

export type { IngestSummary };

/** What an ingest call did; of a call with `once`, also what was stored before. */
export type IngestResult = IngestSummary & Partial<Pick<UploadSummary, 'repeated' | 'began'>>;

export interface IngestContext {
  source: SourceType;
  /** Default host when the line does not carry one. */
  host: string;
  receivedAt: Date;
  /** IANA zone for timestamps without offset; default 'UTC'. */
  timezone: string;
  /** For RFC 3164 timestamps; default receivedAt's year. */
  defaultYear?: number;
  /** Who delivers these lines (ARCHITECTURE §8.1); default: the command line. */
  stream?: { kind: StreamKind; tokenId: string | null };
  /**
   * `evaluated` (default): the call ends after its events went through detection, so the
   * summary's alert counts are final. `stored`: the call ends once the events are stored
   * and they wait in the reorder buffer for the horizon (ARCHITECTURE §6.2).
   */
  ack?: IngestAck;
  /**
   * For a token scoped to some hosts (S11): whether a parsed event's own host is one of
   * them. An event outside is rejected with `host not allowed for this token`.
   */
  acceptsHost?: (host: string) => boolean;
  /**
   * Lines that were lost before they came here, because the body was not what it said (S46). The
   * summary is only about the ones that did come; the counts of the stream have these too.
   */
  undecoded?: readonly { reason: string; text: string; lines?: number }[];
  /** The file that each line comes from, by its place, when whoever sends them says it (S68). */
  files?: ReadonlyArray<string | undefined>;
  /** The one of the line that a parser is given, from `files`. */
  file?: string;
  /**
   * Where this call's events are stored instead of the pipeline's own store (S17): a
   * connector's, which writes its position in the same transaction as the events it
   * covers. A call with one holds at most one batch of lines, so one transaction.
   */
  store?: EventStore;
  /**
   * Of a file that somebody uploads, what is stored already is not stored again (S80): each line
   * is there as many times as the file that has it more. `since` is where the first piece of the
   * same file began, when this is another one.
   */
  once?: { since: string | null };
}

/** `demo` is what `npm run demo` stored for its hosts of the last day, which nobody sends. */
export const STREAM_KINDS = ['token', 'upload', 'cli', 'collector', 'connector', 'demo'] as const;
export type StreamKind = (typeof STREAM_KINDS)[number];

/** One delivery path: who sent events, for which source and host. */
export interface StreamKey {
  kind: StreamKind;
  tokenId: string | null;
  source: SourceType;
  host: string;
}

export interface StreamCounts {
  accepted: number;
  rejected: number;
  late: number;
  /** Newest event time accepted in the call, if any. */
  lastEventTs: Date | null;
  /** What its events are for the rules (`Detector.arrivals`). */
  arrivals: ReadonlySet<string>;
  /** When the call was received. */
  at: Date;
}

/** A token already owns the maximum number of streams (the HTTP layer answers 403). */
export class StreamLimitError extends Error {
  constructor(limit: number) {
    super(`this token already delivers for ${limit} source and host pairs`);
    this.name = 'StreamLimitError';
  }
}

/**
 * Nothing of a log is read for a while, because too many of its lines left the server stuck (S74).
 * None of the call is stored: whoever sends it keeps it and brings it again (S90).
 */
export class LogClosedError extends Error {
  constructor(readonly until: Date) {
    super(`nothing of this log is read until ${until.toISOString()}`);
    this.name = 'LogClosedError';
  }
}

export interface StreamRegistry {
  /** The id of a stream, created on first use. Rejects with `StreamLimitError`. */
  resolve(key: StreamKey): Promise<string>;
  /** Add one call's counts to the stream and move its last signal forward. */
  record(id: string, counts: StreamCounts): Promise<void>;
}

/** A name in what arrives (S28): a host, or an account that got in or ran something. */
export interface SeenName {
  kind: 'host' | 'user';
  /** As the event writes it. */
  name: string;
  /** Who answers for the name: the host of the event, or who sent it when it is a host. */
  by: string;
}

/** The inventory of hosts and users, as the pipeline writes it (ARCHITECTURE §8.11). */
export interface EntityDirectory {
  /** Note the names of one call, received at `at`. */
  note(names: Iterable<SeenName>, at: Date): Promise<void>;
}

export type ParseResult =
  { ok: true; event: Omit<NormalizedEvent, 'id' | 'ingestedAt'> } | { ok: false; reason: string };

/**
 * What a parser reads (ARCHITECTURE §4): `line`, a log line; `object`, the JSON text of one
 * event. It decides what an `application/x-ndjson` line becomes (`ingest/body.ts`).
 */
export type ParserInput = 'line' | 'object';

export interface Parser {
  readonly source: SourceType;
  readonly input: ParserInput;
  parse(line: string, ctx: IngestContext): ParseResult;
}

/** Parsers by source type (`src/parsers/index.ts`). */
export type ParserRegistry = ReadonlyMap<SourceType, Parser>;

/** An event the store did not keep because the database refuses its data (S16-R09). */
export interface RefusedEvent {
  id: string;
  /** What the database answered; the orchestrator derives the rejection's reason from it. */
  error: unknown;
}

export interface EventStore {
  /**
   * Store the events. When the database refuses the data of some of them (the errors for
   * which `isTransientWriteError` is false), the others are stored and the refused ones
   * are returned. Any other failure rejects, and then none of the events is stored: the
   * orchestrator hands over one batch, which is stored whole, without its refused events,
   * or not at all.
   */
  insertMany(
    events: NormalizedEvent[],
    meta?: { streamId: string | null },
  ): Promise<readonly RefusedEvent[] | void>;
  /** How many times each event is stored with an id before `before` (`db/events-stored.ts`). */
  timesStored?(
    events: readonly NormalizedEvent[],
    before: string,
  ): Promise<ReadonlyMap<string, number>>;
}

/** Puts in an event what its source left out and earlier events say (S15b, ARCHITECTURE §4.7). */
export interface EventCompleter {
  /**
   * Changes the events of a batch, oldest first, before they are stored. It never rejects:
   * an event that cannot be completed is stored as it came.
   */
  complete(events: readonly NormalizedEvent[]): Promise<void>;
}

/** Reads stored events back for the detector after a restart (ARCHITECTURE §6.3). */
export interface EventReader {
  /** The events with these ids that still exist, in any order. */
  byIds(ids: readonly string[]): Promise<NormalizedEvent[]>;
  /**
   * Up to `limit` events with an id after `position` (all of them when it is null), in id
   * order, leaving out what the command line stored: its runs evaluate their own events.
   */
  after(position: string | null, limit: number): Promise<NormalizedEvent[]>;
  /** The id of the newest stored event, or null in an empty database. */
  newestId(): Promise<string | null>;
}

/** The detector's saved state (`detector_checkpoints`). */
export interface Checkpoint {
  /** Id of the last event handed to the reorder buffer. */
  position: string | null;
  version: number;
  /** The snapshot as it was saved; validated by whoever restores it. */
  state: unknown;
}

export interface CheckpointStore {
  load(): Promise<Checkpoint | null>;
  save(checkpoint: Checkpoint): Promise<void>;
}

/** Snapshot of the rule, so the sink can build a full Alert without a rule lookup. */
export interface AlertRuleInfo {
  id: string;
  title: string;
  /** `system`: one of Centinela's monitors (S14), not a rule. */
  type: AlertRuleType;
  level: Level;
  techniques: string[];
  tactics: string[];
  author: string | null;
  url: string | null;
  /** Null for a rule that is written here and does not say it (S30). */
  license: License | null;
}

export interface AlertCandidate {
  rule: AlertRuleInfo;
  dedupKey: string;
  groupKey: string | null;
  /** Contributing events, oldest first, at most 100. */
  eventIds: string[];
  /** ISO 8601 */
  firstSeen: string;
  lastSeen: string;
  /**
   * Only when it is about a silence: when the last of its events happened. `lastSeen` is then
   * the time until which nothing else did.
   */
  silentSince?: string;
  host: string | null;
  entities: { ips: string[]; users: string[]; hosts: string[] };
  /**
   * It is of long before somebody uploaded the log that has it, and whoever did is looking at
   * what comes of it: nobody else is sent a notice (S80, ARCHITECTURE §7.4).
   */
  untold?: true;
  /**
   * It was found in what is stored, which is looked at from today to the past (S27, §5.13): it goes
   * to the open alert of the same thing, however much later that one began.
   */
  lookedBack?: true;
}

export interface Detector {
  /**
   * Evaluate one event. The pipeline hands events over in detection-time order and passes
   * that time (epoch ms): the event's own time, or the receive time when the event claims
   * to come from the future. Without it the detector uses the event's own time.
   */
  process(event: NormalizedEvent, detectionTime?: number): AlertCandidate[];
  /** Advance event time without new events (end of a replay); returns pending matches. */
  flush(watermark: Date): AlertCandidate[];
  /** What exceptions kept from being an alert since the last time this was asked (S26). */
  takeLeftOut?(): LeftOut[];
  /** What an event with these logsources is for the rules, to know later what arrives (S29). */
  arrivals?(logsources: readonly LogSource[]): readonly string[];
  /** State to save across a restart, as plain JSON data; detectors without state omit it. */
  snapshot?(): unknown;
  /** Replace the state with a snapshot; throws when the snapshot is malformed. */
  restore?(snapshot: unknown): { restored: number; dropped: number };
}

/** What an exception kept from being an alert. */
export interface LeftOut {
  exceptionId: string;
  times: number;
  /** ISO 8601: when the last of it happened. */
  last: string;
}

export interface AlertSink {
  /** Writes the alerts and, with them, what exceptions left out meanwhile. */
  upsert(
    candidates: AlertCandidate[],
    leftOut?: readonly LeftOut[],
  ): Promise<{ created: Alert[]; updated: Alert[] }>;
}

export interface AlertPublisher {
  publish(change: { type: 'alert.created' | 'alert.updated'; alert: Alert }): void;
}

/** Who knows what the server has in its hands, and what it cannot take again (S74). */
export interface Guard {
  /** Whose are the lines that are read next. */
  from(source: string, host: string): void;
  /** Said before a line is read, before the rules look at an event, and after the last one. */
  line(text: string): void;
  event(id: string): void;
  nothing(): void;
  /** Until when nothing of a log is read; undefined when it is read. */
  closedUntil(source: string, host: string): Date | undefined;
  /** Whether it left the server stuck before, or its log is closed since the call began. */
  isLineAside(source: string, host: string, text: string): boolean;
  isEventAside(id: string): boolean;
  /**
   * Whether an event that was just read says what one of those says. The rules look at an event
   * after it is stored, and sometimes before whoever sent it has its answer: then the same line
   * comes again, and its event has another id.
   */
  isEventAgain(event: Pick<NormalizedEvent, 'source' | 'host' | 'ts' | 'message'>): boolean;
}
