import type { Pool } from 'pg';
import type { EventArchive } from './archive/index.js';
import type { Config } from './config.js';
import type { Connectors } from './connectors/index.js';
import type { Countries } from './context/countries.js';
import type { SearchLimits } from './db/search-reader.js';
import type { CollectorHeard } from './health/collector.js';
import type { Health } from './health/index.js';
import type { Room } from './health/room.js';
import type { Hunts } from './hunts.js';
import type { IndicatorRunner, Indicators } from './indicators/index.js';
import type { Logger } from './logger.js';
import type { Notifier } from './notify/index.js';
import type { Pipeline } from './pipeline/orchestrator.js';
import type { RuleCatalog } from './pipeline/rule-catalog.js';
import type { UnreadLines } from './pipeline/unread.js';
import type { SseHub } from './realtime/hub.js';
import type { Records } from './records/index.js';
import type { Responder } from './response/index.js';
import type { Summaries } from './summary/index.js';

/** Everything the HTTP layer needs; built once in `index.ts`, replaced by fakes in tests. */
export interface AppDeps {
  config: Config;
  logger: Logger;
  pool: Pool;
  pipeline: Pipeline;
  /** Loaded rules and their persisted enable/disable flags (the pipeline's detector). */
  rules: RuleCatalog;
  /** Rules over the stored events. */
  hunts: Hunts;
  /** The days of events that left the database. */
  archive: EventArchive;
  /** Live alert stream; also the pipeline's publisher. */
  hub: SseHub;
  /** Who is told about new alerts and cases (S34). */
  notifier: Notifier;
  /** Tells the programs of the organization what somebody approved (S36). */
  responder: Responder;
  /** Has an AI write the summary of a case (S37); absent, nobody writes any. */
  summaries?: Summaries;
  /** How the server itself is (S46). */
  health: Health;
  /** What keeps the disk from filling with events (S41). */
  room: Room;
  /** When the syslog collector of the installation asked for the last time (S65). */
  collector: CollectorHeard;
  /** Whether the audit log and the history of the cases are as they were written (S41). */
  records: Records;
  /** Connectors (S17); absent, they are off as without `CONNECTOR_SECRET_KEY`. */
  connectors?: Connectors;
  /** The lines that nobody could read (S59); absent, none is kept. */
  unread?: Pick<UnreadLines, 'flush'>;
  /** In which country an address is (S28); absent, none is shown. */
  countries?: Countries;
  /** The lists of threat indicators (S27); absent, nothing looks for what is new in them. */
  indicators?: Pick<IndicatorRunner, 'changed'> & Pick<Indicators, 'known'>;
  /** What searches may take of the database; absent, `SEARCH_LIMITS`. */
  searchLimits?: SearchLimits;
}
