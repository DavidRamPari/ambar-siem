# Centinela — build plan

Each session below is one Claude Code cloud session that ends with a pushed branch and a pull request. Sessions S1, S2 and S3 run in parallel; they own different paths so their pull requests merge without conflicts.

## Status

| Session | Title | Depends on | Status |
| --- | --- | --- | --- |
| S0 | Foundations | — | done (PR #1) |
| S1 | Ingestion, parsers and log generator | S0 | done (PR #2) |
| S2 | Detection engine (Sigma + correlation) | S0 | done (PR #4) |
| S3 | Dashboard on mocks | S0 | done (PR #5) |
| S4 | Integration, persistence and end-to-end detection | S1, S2, S3 | done (PR #6) |
| S5 | Windows Sysmon support | S4 | done (PR #7) |
| S6 | Authentication, hardening and threat model | S4 | done (PR #8) |
| S7 | Content pack in the product | S4 and `content/sigma/` | done (PRs #9 and #11) |
| S7b | Dashboard polish | S7 | done (PRs #10 and #12) |
| S8 | Documentation and local quick start | S5, S6, S7, S7b | done (PR #13) |
| S9 | Rule lint: `npm run rules:lint` | S8 | done (PR #16) |
| S10 | Roadmap and phase 1 contracts | S9 | done (PR #17) |
| S11 | Ingest v2 | S10, S12 | done (PRs #20 and #21) |
| S12 | Live detection | S10 | done (PR #18) |
| S13 | Windows event log | S10 | done (PR #22) |
| S14 | Add a host with Fluent Bit | S11, S12, S13 | done (PR #25) |
| S15 | Sysmon for Linux and journald | S10 | done (PR #29) |
| S16 | Syslog receiver | S11, S12 | done (PRs #24 and #26) |
| S17 | Microsoft 365 connector | S11, S12 | done (PR #30) |
| S15b | Linux on a real machine | S15 | done (PR #53) |
| S49 | The design contract, the name and the license | S7b | done (PR #37) |
| S50 | The new design on every screen, and its review (S50b) | S49 | done (PR #47) |
| S18 | What a month of events costs | S17 | done (PRs #44 and #66) |
| S19 | Events by day and their retention | S18 | done (PR #45) |
| S19b | Each value of an event once | S19 | done (PR #46) |
| S20 | Searching events | S19b | done (PR #49) |
| S20b | Smaller events | S20 | done (PR #50) |
| S21 | A rule over the stored events | S20 | done (PR #51) |
| S21b | Why an alert was triggered | S21 | done (PR #54) |
| S22 | The archive | S19 | done (PR #55) |
| S24 | The whole correlation specification | S12 | done (PR #56) |
| S26 | Exceptions, levels and noise | S24 | done (PR #57) |
| S31 | The rules of SigmaHQ, kept up to date | S9 | done (PR #58) |
| S25 | SigmaHQ's rules for no product | S31 | done (PR #59) |
| S29 | What the connected sources can see | S25, S31 | done (PR #60) |
| S30 | Rules written in the dashboard, and what was left of it (S30b, S30c) | S21, S24, S26, S29 | done (PRs #61, #62 and #64) |
| S28 | Who the alerts are about | S26, S30 | done (PR #67) |
| S27 | Threat indicators | S20, S28, S30 | done (PR #68) |
| S51 | A demo on the web | S28 | done (PR #69) |
| S52 | The response guides that were missing | S31 | done (PR #70) |
| S32 | Accounts, roles and a second factor | S6 | done (PRs #72 and #77) |
| S33 | Cases | S28, S32 | done (PRs #73 and #77) |
| S34 | Notifications | S33 | done (PRs #74 and #77) |
| S35 | Reports | S33 | done (PR #75) |
| S36 | Tasks and actions | S33, S34 | done (PRs #76 and #77) |
| S46 | How Ámbar itself is | S14 | done (PR #79) |
| S43 | An installation in one command | S32 | done (PR #80) |
| S45 | Copies that somebody tried to bring back | S43 | done (PR #81) |
| S44 | From one version to the next | S43, S45 | done (PR #82) |
| S47 | How it is used, by people and by programs | S43 | done (PR #83) |
| S41 | Hardening | S32 | done (PRs #84, #85 and #86) |
| S40 | Passkeys, sessions and the provider of the organization | S32 | done (PRs #87 and #88) |
| S48 | How many hosts, for how long | S46 | done (PR #90) |
| S37 | A summary that an AI writes | S33, S36 | done (PR #91) |
| S53 | The numbers of a month | S48 | done (PR #92) |
| S54 | What the first use found | S33, S34, S35 | done (PR #95) |
| S55 | When an alert counts, and what a page shows | S27, S28, S33 | done (PR #98) |
| S56 | Who is still signed in, and what leaves | S32, S34, S36, S37 | done (PR #99) |
| S57 | What a rule says, as its author wrote it | S25, S30, S31 | done (PR #100) |
| S58 | What stops without a word | S45, S46 | done (PR #101) |
| S59 | The lines that nobody could read | S11, S14, S46 | done (PR #103) |
| S60 | The rule that a guide was read with | S31 | done (PR #104) |
| S61 | What the reviews said that could be better | S27, S33, S40 | done (PR #105) |
| S62 | Whoever tries one user after another | S2, S13, S60 | done (PR #106) |
| S63 | The accounts of the whole organization | S13, S17, S62 | done (PR #107) |
| S64 | Who comes in by the firewall | S16, S24, S27 | done (PR #108) |
| S65 | The firewall, connected from the dashboard | S14, S16, S43, S64 | done (PR #109) |
| S66 | Whoever takes a MikroTik | S16, S64, S65 | done (PR #110) |
| S67 | Whoever leaves | S14, S54, S65 | done (PR #112) |
| S68 | The web log that each one has | S1, S14, S54, S67 | done (PR #113) |
| S69 | Nothing hides beside something long | S11, S14b, S54, S68 | done (PR #114) |
| S70 | A long text is read whole | S13, S30, S69 | done (PR #115) |
| S71 | The other browsers | S50, S54, S67 | done (PR #119) |
| S72 | The logs that one already has | S1, S50, S71 | done (PR #120) |
| S73 | The files that are not lines | S13, S17, S72 | done (PR #124) |
| S74 | Nothing stops it for good | S59, S68, S73 | done (PR #126) |
| S75 | The rules of the web, on what a web server writes | S1, S25, S68 | done (PR #127) |
| S76 | The rules of Windows and Linux, on what comes from one | S13, S15, S75 | done (PR #129) |
| S77 | The same attack, with another method or behind a long line | S70, S75 | done (PR #130) |
| S78 | What gets in the way on the first day | S54, S65, S67 | done (PR #131) |
| S79 | What the two reviews left to decide | S74, S75, S77 | done (PR #134) |
| S80 | The logs that one already has, beside the live ones | S12, S72, S73 | done (PR #135) |
| S81 | What takes the square of its length | S27, S73, S74 | done (PR #136) |
| S82 | An account for each connection | S28, S55 | done (PR #137) |
| S83 | Who comes in by SSH on a Windows | S13, S63 | done (PR #139) |
| S84 | The log where a Windows gathers the events of others | S73 | done (PR #138) |
| S85 | What a Windows wrote, for the rules about Windows | S63, S83 | done (PR #141) |
| S86 | The answer to a delivery that is not read to its end | S69 | done (PR #140) |
| S87 | Where a Windows keeps the key with which it sends | S54, S78 | done (PR #142) |
| S88 | What others recorded of a tenant, a firewall and a router | S17, S64, S66, S85 | done (PR #143) |
| S89 | What others recorded and Ámbar read otherwise | S17, S64, S88 | done (PR #144) |
| S90 | What the review of 0.4.4 left to decide | S74, S75, S79 | done (PR #147) |
| S91 | What the review of S82 to S90 found and left to decide | S82 to S90 | in progress |

Status values: `todo`, `in progress`, `done (PR #n)`, `partial (see notes)`. David updates this table when he merges a session; sessions do not edit it (parallel edits to adjacent rows conflict).

## Prompt for any session

```text
Read CLAUDE.md and docs/PLAN.md, then run session S<N> end to end.
Stay inside the paths that session owns. Don't ask me questions: decide, record the decision in docs/decisions/S<N>.md and continue.
Before finishing, run lint, typecheck, test and build, push your branch and end with a summary that includes the exact commands I can run to verify it locally.
```

---

## S0 — Foundations

**Goal.** A monorepo skeleton with the contracts (types, interfaces, schema, API stubs) fixed, so S1–S3 only fill in their own modules.

**Owns.** Everything except `rules/`, `data/` and `tools/`.

**Build.**

1. npm workspaces `packages/shared`, `packages/server`, `packages/web`, `packages/loggen`. Root scripts: `dev`, `build`, `test`, `lint`, `typecheck`, `format`, `db:migrate`, `ingest`, `loggen`, `rules:report` and `bench` (forwarding to their packages), `demo` (prints "available after S4").
2. `tsconfig.base.json` (strict, ESM, `NodeNext` for Node packages, `Bundler` for web) extended by each package; `@centinela/shared` importable from server, web and loggen.
3. ESLint flat config (typescript-eslint, react-hooks, react-refresh) + Prettier, with `dangerouslySetInnerHTML` banned repo-wide through `no-restricted-syntax` (selector `JSXAttribute[name.name='dangerouslySetInnerHTML']`); Vitest configured so `npm test` at the root runs every package.
4. Install every dependency in ARCHITECTURE §14 in the right workspace now, so S1–S3 rarely touch `package-lock.json`.
5. `packages/shared`: zod schemas and inferred types for `NormalizedEvent`, `Alert`, `RuleMeta` and every API request/response in ARCHITECTURE §§3 and 9; an ATT&CK helper that loads `data/mitre-attack/enterprise-attack.min.json` and maps technique IDs to name, tactics and URL.
6. `packages/server`:
   - zod-validated config with development defaults (ARCHITECTURE §15); pino logger; Express app factory with `helmet`, body limits and a problem+json error handler; graceful shutdown.
   - `GET /api/health` that checks the database.
   - Router registry (`src/routes/index.ts`) mounted by `app.ts`, with a stub returning `501` problem+json for every endpoint in ARCHITECTURE §9 except `GET /api/health` and the two ingest endpoints. The ingest routes are mounted from `src/ingest/router.ts`, which S0 creates as a stub and S1 implements.
   - Pipeline interfaces, orchestrator and `createPipeline()` wiring exactly as in ARCHITECTURE §2.3, with stub modules `src/parsers/index.ts` and `src/db/events-write.ts` (S1), `src/detection/index.ts` (S2), an in-memory `AlertSink` and a no-op publisher.
   - CLI entry points as stubs that print which session implements them: `src/ingest/cli.ts` (S1), `src/detection/cli/report.ts` and `src/detection/cli/bench.ts` (S2), wired to the `ingest`, `rules:report` and `bench` scripts in `packages/server/package.json`.
   - Migration `001` creating the schema in ARCHITECTURE §8 with `node-pg-migrate`.
   - Test helper `test/helpers/db.ts`: creates a throwaway schema, runs the migrations into it, returns a pool plus a cleanup function. Every database test in every session uses it.
7. `packages/web`: Vite + React + TypeScript + Tailwind v4 shell — sidebar layout (Overview, Alerts, Events, ATT&CK, Rules, Ingest), placeholder pages, router, TanStack Query provider, i18n (`en`/`es`, toggle persisted in `localStorage` inside try/catch), typed API client, MSW enabled when `VITE_USE_MOCKS=true` and in tests, Vite proxy for `/api`.
8. `packages/loggen`: package with a CLI entry that prints help (implementation in S1).
9. `docker-compose.yml` with services named `postgres` (postgres:16, same credentials as the default `DATABASE_URL`, port 5432), `server` and `web`; multi-stage Dockerfiles running as a non-root user; `.env.example` extended. `docker compose up -d postgres` alone must be enough to run the tests locally.
10. Confirm `scripts/cloud-session-start.sh` works end to end in the cloud session (PostgreSQL up, `npm ci`, `npm run db:migrate`). Adjust it if needed.
11. `README.md`: quick start with and without Docker, scripts table, project status.

**Acceptance.**

- `npm ci && npm run lint && npm run typecheck && npm test && npm run build` passes from a clean clone.
- `npm run db:migrate` creates every table in ARCHITECTURE §8; running it twice is a no-op.
- `GET /api/health` returns `200 {"status":"ok","db":"ok"}` with the database up and `503 {"status":"degraded","db":"down"}` when it is unreachable (both tested).
- Every endpoint in ARCHITECTURE §9 except health and the two ingest endpoints exists and returns `501` problem+json (one table-driven test; later sessions delete rows as they implement endpoints).
- `npm run ingest`, `npm run rules:report` and `npm run bench` run and print their stub message.
- `npm run dev` serves the web shell; navigation works in English and Spanish; a test covers the language toggle.
- Every shared schema has a test that parses a valid sample and rejects an invalid one.

**Not in S0.** Real parsing, detection, real endpoints, authentication.

---

## S1 — Ingestion, parsers and log generator

**Goal.** Raw log lines in, validated `NormalizedEvent`s out and stored in PostgreSQL; plus a realistic, labeled demo-data generator.

**Owns.** `packages/server/src/parsers/**`, `packages/server/src/ingest/**`, `packages/server/src/db/events-write.ts`, `packages/loggen/**`, `samples/**`.

**Build.**

1. Parsers implementing `Parser` (ARCHITECTURE §2.3, §4):
   - `linux_auth`: RFC 3164 timestamps (`Oct 25 14:03:12 host prog[pid]: msg`, year and timezone from the ingest context, year rollover) and RFC 3339 timestamps (`2026-10-25T14:03:12.123456-05:00 host prog[pid]: msg`). Every message type in ARCHITECTURE §4.1 maps to action, outcome, user, source IP/port and `fields`. Unknown messages become `action: "other"`; nothing is dropped.
   - `nginx_access` and `apache_access`: combined log format, with an optional trailing request time. Split the request line into method, URI stem, query and version; map to the Sigma webserver fields and ECS-style fields in ARCHITECTURE §4.2. Unparseable request lines become `action: "http_malformed"`; lines that are not access-log lines at all are rejected with a reason.
   - Every event carries `logsources` as defined in ARCHITECTURE §4 so rule routing works.
2. Ingest:
   - `POST /api/ingest` (ARCHITECTURE §9): plain text lines or NDJSON, `source`/`host`/`tz` query parameters, bearer token `INGEST_TOKEN` compared in constant time, 5 MB limit, rate limit. Returns accepted/rejected counts and up to 20 rejection samples.
   - `POST /api/ingest/upload` for the dashboard (ARCHITECTURE §9): same pipeline and limits, no token, enabled only when `NODE_ENV` is not `production` (S6 adds session auth and CSRF).
   - CLI `npm run ingest -- --source <type> --host <name> --file <path> [--tz <IANA zone>]` (implement `src/ingest/cli.ts`) streaming large files in batches of 1,000 through `createPipeline()` and printing counts and lines per second.
3. `db/events-write.ts`: batched inserts (multi-row `INSERT` or `COPY`), at most one round trip per 1,000 events.
4. `packages/loggen`: seeded generator (own PRNG such as mulberry32, never `Math.random`) for the fictional company "Andes Retail":
   - Hosts `bastion-01`, `web-01`, `web-02`, `db-01`; default 3 days of background traffic plus every attack scenario in ARCHITECTURE §4.3, each tagged with its ATT&CK technique and expected detection.
   - Before writing a scenario that a SigmaHQ rule should catch, read that rule file in `rules/sigma/` and make sure the generated lines satisfy its detection logic.
   - Outputs `samples/<host>/auth.log`, `samples/<host>/access.log` and `samples/ground-truth.json` (scenario id, technique, host, start/end time, entities, expected rule names or ids).
   - Flags `--seed`, `--days`, `--start`, `--out`, `--small` (a few minutes of traffic around each scenario, for tests). Default run: about 200,000 lines in under 10 seconds.
   - `samples/` is generated, not committed (keep `samples/README.md`).

**Acceptance.**

- At least 40 parser tests covering every message type in ARCHITECTURE §4.1, both timestamp formats, year rollover, IPv6, malformed lines and very long lines (truncated to 8,192 characters).
- Same seed gives byte-identical output; different seeds differ (tested).
- Parsing the default sample stores 100% of lines (unknown ones as `other`) with zero exceptions; the CLI reports at least 20,000 lines/s parse-only on the cloud VM.
- `POST /api/ingest` answers `401` without or with a wrong token, `413` for an oversized body and `400` for an unknown source; `POST /api/ingest/upload` answers `404` when `NODE_ENV=production` (Supertest against a real database).
- `samples/ground-truth.json` uses the rule names from ARCHITECTURE §6.1 and the SigmaHQ file names from §4.3.

**Not in S1.** Detection, alert storage, UI.

---

## S2 — Detection engine (Sigma + correlation)

**Goal.** Compile Sigma rules into fast matchers and run correlation rules over event time.

**Owns.** `packages/server/src/detection/**`, `rules/centinela/**`, `rules/correlation/**`, `docs/rules-report.md`.

**Build.**

1. Loader for `rules/sigma/**` (excluding `rules/sigma/regression/`), `rules/centinela/**` and `rules/correlation/**`: one YAML document per file, zod validation, `RuleMeta` extraction as in ARCHITECTURE §3.3 (license `DRL-1.1` for `rules/sigma`, `MIT` for Centinela's own rules; SigmaHQ URL built from the commit in `rules/sigma/README.md`).
2. Compiler following ARCHITECTURE §5: selections (maps, lists of maps, keyword lists), every modifier in §5.3, the condition grammar in §5.4 (recursive descent, precedence `not` > `and` > `or`, parentheses, `1 of` / `all of` with wildcards and `them`, a list of conditions means OR). Unsupported constructs skip the rule with a machine-readable reason (§5.5).
3. Logsource routing (§5.2) with a precomputed index so each event is only tested against applicable rules.
4. Correlation engine (§6): `event_count`, `value_count`, `temporal`, `temporal_ordered`, chaining, `group-by`, `timespan`, `condition` (`gt`, `gte`, plus `field` for `value_count`), the `generate` flag, event-time sliding windows with eviction.
5. Alert candidates (`AlertCandidate` with its `rule` snapshot, §2.3) with deduplication and suppression (§7), returned by the `Detector` exported from `src/detection/index.ts` and consumed by the in-memory `AlertSink` from S0 (the PostgreSQL sink is S4).
6. Centinela's rules, exactly as listed in ARCHITECTURE §6.1 (names, logsources, detection, thresholds, levels, `generate`), each with `author: DavidRamPari`, ATT&CK tags, description and false positives.
7. `npm run rules:report` (implement `src/detection/cli/report.ts`): loaded and skipped counts by folder and reason, printed and written to `docs/rules-report.md`.
8. `npm run bench` (implement `src/detection/cli/bench.ts`): events per second through the engine for a Linux/web event mix and for a Windows process-creation mix.

**Acceptance.**

- At least 99% of the rules in `rules/sigma` compile; the report lists every skipped rule with its reason.
- Unit tests for each modifier (including `windash` variants, `base64offset`, `re` with `i`/`m`/`s`, wildcards and escapes, case-insensitivity, `null`, `exists`, `cidr`, numeric comparisons, `fieldref`) and each grammar construct: at least 60 tests.
- Golden tests: every event in `rules/sigma/regression/windows/process_creation/**` matches its rule, using `Event.EventData` as the field view (files are pretty-printed and some hold several objects; see ARCHITECTURE §4.4). At least 95% pass; failures are listed with reasons in the report.
- Correlation tests with hand-built event streams: thresholds at boundary values, window expiry, group isolation, ordered versus unordered temporal, chaining (`centinela-ssh-bruteforce-success` fires after `centinela-ssh-bruteforce` and a success, not after two failures and a success), `generate: false` suppressing only Sigma building blocks.
- Same input produces the same alerts in the same order (tested).
- `npm run bench` reports at least 5,000 events/s for the Linux/web mix.

**Not in S2.** Parsing real files, database writes, HTTP endpoints.

---

## S3 — Dashboard on mocks

**Goal.** The complete analyst UI, working against MSW mocks that follow the shared API contract.

**Owns.** `packages/web/**`.

**Build.**

1. Design system (ARCHITECTURE §11): dark-first SOC console with a light theme; severity tokens with WCAG AA contrast that never rely on color alone; monospace for raw logs; table, badge, card, drawer and empty/loading/error components.
2. Pages:
   - Overview: KPI cards, events and alerts over time, alerts by level, top source IPs and users, latest alerts.
   - Alerts: filterable table with bulk acknowledge; detail page with summary, ATT&CK techniques (linked to attack.mitre.org), entities, timeline of related events, rule panel showing author, rule link and license (DRL), status and resolution actions, and an empty "Playbook" panel reserved for S7.
   - Events: search by time range, source, host, user, IP, action, outcome and free text; keyset pagination; detail drawer with normalized fields and the raw message.
   - ATT&CK: tactic columns × technique cells colored by alert count, with a toggle for rule coverage; a cell links to the filtered alerts list.
   - Rules: table with level, techniques, status, origin, supported/unsupported with reason and match count; detail with the YAML source.
   - Ingest: upload a log file with source/host selection through `POST /api/ingest/upload`, a `curl` example for `POST /api/ingest` with a bearer token, results of the last uploads.
3. Live updates from `/api/stream` (Server-Sent Events): toast plus alerts list refresh; mocked in development with a fake event source.
4. i18n: every string in `en` and `es` (neutral Latin American Spanish); dates and numbers formatted with the selected locale; a test fails when a key is missing in either language.
5. MSW handlers and fixtures built from the shared schemas: at least 200 events and 30 alerts across levels, sources and techniques, including hostile strings (`<script>`, `' OR 1=1--`, very long lines).

**Acceptance.**

- Every page renders with mocks without console errors (tested); tables and the drawer are keyboard-navigable (tested).
- Layouts are responsive from 360 px to 1440 px with Tailwind breakpoints; jsdom cannot prove layout, so the summary lists the manual checks David should do at 360, 768 and 1440 px.
- Component tests for: alert filtering, alert status change, events filters synced with the URL, ATT&CK cell linking to filtered alerts, i18n key parity, SSE toast, hostile strings rendered as text.
- No `dangerouslySetInnerHTML` anywhere (a lint rule enforces it).
- `npm run build -w packages/web` emits no chunk above 500 kB (pages are code-split).

**Not in S3.** Real API calls; the typed client exists and S4 switches the mocks off.

---

## S4 — Integration, persistence and end-to-end detection

**Depends on.** S1, S2 and S3 merged.

**Owns.** `packages/server/src/routes/**`, `packages/server/src/db/**` (except `events-write.ts`), `packages/server/src/pipeline/**`, `packages/server/src/realtime/**`, `packages/web/src/api/**`, `scripts/demo.*`.

**Build.**

1. PostgreSQL `AlertSink` with transactional deduplication, queries for every endpoint in ARCHITECTURE §9 (keyset pagination, filters, full-text search on `message`, time buckets with `date_bin`), rule enable/disable.
2. Wire the pipeline: ingest → parse → sort by event time → store events → detect → upsert alerts → publish SSE.
3. Replace every `501` stub with a real handler validated with zod, with consistent problem+json errors.
4. `npm run demo`: generate data with loggen (fixed seed), migrate, ingest everything, print a detection summary.
5. End-to-end detection test: loggen `--small` through the real pipeline and a real database; every scenario in `samples/ground-truth.json` produces its expected alerts; prints `detected X/Y scenarios`.
6. Web uses the real API by default (mocks only in tests or with `VITE_USE_MOCKS=true`), with error and empty states.

**Acceptance.**

- End-to-end: 100% of ground-truth scenarios detected; background traffic produces at most 2 alerts of level `high` or `critical`.
- API tests for every endpoint: happy path, validation errors, pagination edges.
- `docker compose up -d` followed by `npm run demo` gives a populated dashboard; README lists the exact commands.

---

## S5 — Windows Sysmon support

**Depends on.** S4. Runs in parallel with S6.

**Owns.** `packages/server/src/parsers/sysmon/**`, Windows parts of `packages/loggen/**`, `rules/centinela/windows/**`.

**Build.** Sysmon ingestion as JSON lines, accepting both the nested `Event.EventData` shape used in `rules/sigma/regression/` and a flat shape (ARCHITECTURE §4.4; the regression files themselves are pretty-printed and some hold several objects, so the golden test reads them with a streaming decoder before feeding events one per line). Event IDs 1 (process creation), 3 (network connection) and 11 (file creation) with their Sigma logsources. Windows scenarios in loggen (encoded PowerShell, certutil download, rundll32/mshta/regsvr32 abuse, scheduled task creation, a credential-dumping tool command line, Office application spawning PowerShell) with ground truth. Golden tests that push the regression samples through parse → detect. The ATT&CK view shows the new techniques.

**Acceptance.** At least 95% of regression samples are detected through the full pipeline; every Windows scenario is detected in the end-to-end test.

---

## S6 — Authentication, hardening and threat model

**Depends on.** S4. Runs in parallel with S5.

**Owns.** `packages/server/src/auth/**`, `packages/server/src/security/**`, middleware wiring in `packages/server/src/app.ts`, `packages/web/src/features/auth/**`, `docs/THREAT_MODEL.md`, `docs/SECURITY.md`, new migrations for auth tables.

**Build.** Single admin login (argon2id, `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` from the environment, `npm run hash-password`), server-side sessions in PostgreSQL, `__Host-centinela` session cookie (httpOnly, `sameSite=strict`, and always `Secure`: browsers reject a `__Host-` cookie without it, and they accept `Secure` cookies on `http://localhost`), CSRF double-submit on state-changing requests including `POST /api/ingest/upload` (which now requires the session), login rate limiting with temporary lockout, ingest tokens stored hashed with create/revoke API and UI, audit log of analyst actions (alert status changes, token changes, logins), Content Security Policy and security headers, `npm run audit` (`npm audit --audit-level=high`). `docs/THREAT_MODEL.md` with a data-flow diagram, trust boundaries, a STRIDE table, the mitigations for attacker-controlled log content (XSS, SQL injection, ReDoS, log injection) and residual risks.

**Acceptance.** Tests for login, logout, lockout, CSRF rejection, token revocation, `401` on every protected route without a session (table-driven), CSP header present on HTML responses.

---

## S7 — Content pack in the product

**Depends on.** S4 and the files in `content/sigma/` produced by `tools/content-pack` (David runs it locally with his API key).

**Owns.** `content/**` (input; only pruning allowed), `packages/server/src/content/**`, `packages/web/src/features/alerts/playbook/**`, `docs/content-pack-report.md`.

**Build.** Load the content pack at startup; `GET /api/rules/:id/playbook?lang=es|en`; render the playbook (summary, what it detects, why it matters, triage steps, false positives, response steps) in the alert and rule detail pages with an "AI-generated — review before use" label and the DRL attribution. Validate every fixture through the engine: positives must match, negatives must not. Write `docs/content-pack-report.md`, move failing fixtures to `content/sigma-rejected/` with the reason, and turn passing fixtures into a regression suite that runs in `npm test`.

**Acceptance.** Playbooks visible for alerts whose rule has content, in both languages; the fixture pass rate is reported; the regression suite runs in under 30 seconds.

---

## S7b — Dashboard polish

**Depends on.** S7. Runs alone, before S8, because S8 takes the README screenshots and deploys the public demo.

**Owns.** `packages/web/**` (touch `src/api/**` only to fix a bug), `docs/screenshots/**`.

**Goal.** The dashboard works; make it look like a product a SOC team would choose. No new features and no API changes.

**Build.**

1. Start from the real thing: run `npm run demo`, sign in, and capture every page at 360, 768 and 1440 px, in both themes and both languages. Write down what looks weak.
2. Before coding, write a short design plan in `docs/decisions/S7b.md`: four to six named colours, the typefaces and their roles, the layout of the Overview, and the one element that should be memorable. Check it against the subject (a SOC console named Centinela, "sentinel", for analysts who triage alerts for hours) and revise whatever would fit any generic dashboard: identical rounded cards with the same shadow, gradient washes, all-caps labels above headings, monospace for ordinary labels, a near-black background with one neon accent.
3. Apply the plan through the design tokens in `src/index.css`: a type scale with tabular numbers, a spacing scale, radii that follow hierarchy, a severity palette that never relies on colour alone and passes WCAG AA in both themes, and chart colours that match. Fonts are self-hosted, with no requests to other origins, so S6's Content Security Policy stays strict. Monospace is for raw logs, ids and code only.
4. Brand: a simple Centinela mark as inline SVG, a matching favicon, and a sign-in page that looks finished.
5. The Overview is the demo's first screen: a clear reading order, KPI cards with a trend, charts whose axis labels fit (S4 found four-digit counts cut off), and latest alerts that invite a click.
6. Every other page: tables (density, sticky headers, right-aligned numbers, truncation that shows the full value on hover and focus), the alert detail page and its playbook panel, the ATT&CK matrix without ids flashing before the technique names, rules, the events drawer, ingest, security and sign-in. Empty, loading and error states say what to do next; focus is always visible; motion only answers an action and respects `prefers-reduced-motion`.
7. Known gaps: show Windows users as `DOMAIN\name` from `user.domain` and `user` (S5), and give the audit table's columns sensible widths (S6).
8. Copy: plain and in sentence case, with the same name for an action everywhere, in English and neutral Latin American Spanish.
9. Save the final screenshots as optimised PNGs in `docs/screenshots/` for S8: Overview, Alerts, an alert with its playbook, ATT&CK and sign-in at 1440 px in the dark theme, plus the Overview in the light theme and at 360 px.

**Acceptance.** Every page reviewed in a real browser against the demo data, with no console errors and no CSP violations, and the summary describes what changed on each page; the contrast, i18n parity, hostile-string and keyboard tests still pass; the largest chunk stays under 500 kB; the full check sequence passes in a fresh clone on two CPUs.

---

## S8 — Documentation and local quick start

**Depends on.** S5, S6, S7 and S7b. Runs alone, as the last session; David's instructions let it update the status table above.

**Owns.** `README.md`, `README.es.md`, `docs/**` (except other sessions' sections of PLAN and DECISIONS); `.env.example`, `docker-compose.yml` and `scripts/` where the quick start needs them; `packages/server` and `packages/shared` for the cookie fix and its tests; `packages/web` only where it reads the CSRF cookie.

**Goal.** Centinela is presented through its README and run locally. There is no public demo: no hosting configuration (Render, Fly.io or any other provider), no `docs/DEPLOY.md`, no demo mode. The blog post is David's.

**Build.**

1. The quick start is the acceptance test: from a fresh clone, with Node 22 and Docker on Windows (WSL), macOS or Linux, at most three commands lead to a dashboard full of demo alerts, then a sign-in with the documented development credentials. Nothing may race PostgreSQL's start-up (`docker compose up -d --build --wait`), and the README quotes what `npm run demo` prints (19/19 scenarios).
2. Safari sign-in over plain HTTP: `__Host-` cookies must be `Secure`, which WebKit refuses on `http://localhost` (S7b-18). Keep `__Host-` and `Secure` over HTTPS and always with `NODE_ENV=production`; relax them only for plain-HTTP development on localhost; the dashboard keeps finding the CSRF cookie in both modes. Tests for both modes, and a sign-in check in WebKit and Chromium.
3. `README.md` and `README.es.md` (neutral Latin American Spanish), for a recruiter with 30 seconds and an engineer who checks the claims: what Centinela is, the Overview screenshot and a GIF recorded from the real app (under 8 MB, 30 to 60 seconds), an honest scope, highlights with evidence and links (Sigma engine, detection quality, content pack, security by design, engineering practice), a Mermaid diagram from a log line to an alert on screen, the quick start, sign-in, scripts, ingest tokens, production refusals and running it on your own server (TLS, HSTS, `TRUST_PROXY`, secrets, no provider-specific files), testing, a roadmap with the known gaps from the decision files, and credits (SigmaHQ under DRL 1.1 with the rules the content pack could not cover, MITRE ATT&CK, the Atkinson Hyperlegible fonts under the SIL OFL, the AI-generated label on every playbook). An HTML comment marks where David adds the dataset repository later.
4. `docs/DETECTION.md`: the engine's design, supported and unsupported Sigma features, correlation semantics, the prefilter, benchmark numbers with the machine they came from, and how detection quality is measured.
5. Reuse `docs/screenshots` and retake only what no longer matches the UI.

**Acceptance.** The quick start run from a fresh clone, end to end, with its output quoted; every number in the docs comes from the repository and every link works; screenshots match the current UI; the full check sequence passes in a fresh clone on two CPUs.

---

## Phase 1 — real ingestion (version 0.2)

The path from version 0.1 to 1.0 is in [ROADMAP.md](ROADMAP.md). These sessions are its first phase and build against the contracts in [ARCHITECTURE.md](ARCHITECTURE.md) §16. S9 (the rule lint) has no section in this file; its record is `docs/decisions/S9.md`.

| Session | Title | Depends on | Can run with | Reviewed |
| --- | --- | --- | --- | --- |
| S10 | Roadmap and phase 1 contracts | S9 | alone | — |
| S11 | Ingest v2 | S10, S12 | S13, S15 | yes |
| S12 | Live detection | S10 | S13, S15 (not S11) | yes |
| S13 | Windows event log | S10 | S11 or S12, S15 | — |
| S14 | Add a host with Fluent Bit | S11, S12, S13 | S16, S17 | yes |
| S15 | Sysmon for Linux and journald | S10 | S11 or S12, S13 | — |
| S16 | Syslog receiver | S11, S12 | S14, S17 | yes |
| S17 | Microsoft 365 connector | S11, S12 | S14, S16 | yes |

Rules for every session of this phase, on top of `CLAUDE.md`:

1. **The contract is ARCHITECTURE §16.** Build what it says. When you build a part, move it into the sections it belongs to (§2.3, §3, §4, §6, §8, §9, §12, §15) and delete it from §16 in the same pull request. If building shows a detail is wrong, change it, record why in your decision file and update §16.
2. **Migrations** take the next free number when you branch. If `main` gained a migration while you worked, renumber yours when you merge `main`.
3. **S11 and S12 run one after the other,** in either order: both change `packages/server/src/pipeline/types.ts`, `packages/server/src/ingest/router.ts` and `packages/shared`. The second one merges `main` first. Sessions that add a source type (S13, S15, S16, S17) each add one member to `SourceType` and one entry to the parser registry; the one that merges second resolves that line.
4. **Reviewed sessions** are checked by a second session, with the prompt below, before David merges them. Its findings are fixed on the same branch.
5. **Real captures.** A session that parses what a shipper or a device sends builds its samples from the documented format and says in its summary which captures David should record. David records them on his machines, sanitizes them with `npm run captures:sanitize` (S14 builds it) and adds them in a follow-up pull request. The repository is public: never commit a raw capture. User names, host names, SIDs, addresses and paths under a user's profile become stable placeholders first.
6. **Gates.** Every demo scenario is detected (19 today), the SigmaHQ regression samples keep their match rate, `npm run rules:lint` reports nothing new, and the full check sequence passes in a fresh clone on two CPUs. A session that changes rule or scenario counts updates the numbers in the READMEs and in `docs/DETECTION.md`; that is the only README change it makes.

### Prompt for a review session

```text
Read CLAUDE.md, docs/PLAN.md and docs/ARCHITECTURE.md, then review the branch of session S<N>. You did not write this code: look for flaws, do not add features.
Check it against its acceptance criteria and against the security requirements in CLAUDE.md. For input from the network, tokens, sessions or isolation between organizations, try to break it: write the failing test first.
Fix what you find on the same branch, each fix with its regression test, record it in docs/decisions/S<N>-review.md, run the full check sequence and push. End with the list of findings and what you could not check.
```

---

## S10 — Roadmap and phase 1 contracts

**Depends on.** S9. Runs alone.

**Owns.** `docs/ROADMAP.md`, this part of `docs/PLAN.md`, `docs/ARCHITECTURE.md` §16, `docs/decisions/S10.md`, one bullet in the known gaps of `docs/DETECTION.md` and one in the residual risks of `docs/THREAT_MODEL.md`, `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, and the roadmap and license lines of the two READMEs.

**Build.** The roadmap from 0.1 to 1.0 by phase; the sessions of phase 1 in this file; the contracts they share (organizations, ingest v2, streams, ordering of live events, the detector checkpoint, the new sources, hosts and system alerts, configuration); `LICENSE` reduced to the MIT text so GitHub recognizes it, with the note about the vendored rules moved to `NOTICE`; a contribution guide.

**Acceptance.** The full check sequence passes; every number comes from the repository; every relative link resolves; `LICENSE` is the MIT text and nothing else.

---

## S11 — Ingest v2

**Depends on.** S10 and S12, which is merged. Reviewed.

**Owns.** `packages/server/src/ingest/**`, `packages/server/src/auth/ingest-tokens.ts` and the token routes, `packages/server/src/security/rate-limit.ts`, the `input` kind of each parser in `packages/server/src/parsers/`, `packages/server/src/detection/event-view.ts`, `packages/web/src/features/auth/IngestTokensCard.tsx`, the token schemas in `packages/shared`, one migration, the token and ingest parts of `docs/SECURITY.md`, and in `packages/server/src/pipeline/orchestrator.ts` only what a failed alert write does (item 7).

**Goal.** A shipper can send compressed batches all day, is told to wait when the server is behind, and can only write for the sources and hosts its token names.

**Build.** ARCHITECTURE §9, §8.2 and §5.3 (§16.2 until this session built it):

1. `Parser.input` and NDJSON decoding by input kind. Remove gap S5-09.
2. `Content-Encoding: gzip` with the limit on the decoded size, and `413` without buffering past it.
3. Scoped tokens: the two columns, the check on the request and on each line's own host, the API, the form in the dashboard (English and Spanish), the audit entry.
4. Rate limits per token, per client address for requests without a valid token, and `503` with `Retry-After` when more than `INGEST_MAX_PENDING` requests wait.
5. Field names without regard to ASCII case in the matcher, with the bench before and after in the decision file. `npm run rules:lint` treats `Image` and `image` as one field.
6. Remove the two closed gaps from `docs/DETECTION.md` and the READMEs, and narrow "token holders write anything" in `docs/THREAT_MODEL.md`.
7. Close S12-R08 (`docs/decisions/S12-review.md`): when writing an alert fails, the events evaluated in that step no longer lose their alerts, and a request sent with `ack=stored` whose events were stored is not told to send them again. Choose among the repairs listed there, record why, and remove the gap from `docs/DETECTION.md`.
8. Give the stream registry the id of the token that authenticated the request, so `ingest_streams.token_id` is set and the bound of 1,000 streams counts per token (`docs/decisions/S12.md`, S12-04).

**Acceptance.**

- A table of tests for NDJSON decoding: each JSON value against a `line` and an `object` source; a Sysmon object with a `message` key is parsed.
- gzip: a valid body, a truncated one, one that inflates past the limit (refused without reading it whole), and an unsupported encoding (`415`).
- Tokens: a request or a line outside the scope is refused and counted; an unscoped token and `INGEST_TOKEN` behave as before; the prefix pattern is tested with hostile input and never reaches a regex.
- Limits: two tokens behind one address do not share a budget; the `503` carries `Retry-After` and is sent before the body is read.
- A failed alert write: with a sink that fails once, and with one that fails for several requests, every alert of the run without failures exists afterwards and none is doubled; the request of another sender, already answered with `ack=stored`, loses nothing.
- Streams: two tokens each reach 1,000 streams on their own; `INGEST_TOKEN` keeps a null `token_id`.
- Field names: a Windows rule matches an event whose keys are lower-cased; with two keys that differ only by case the exact one wins; the SigmaHQ regression samples and the demo are unchanged; the Windows bench loses less than 5%.

**Not in S11.** Shipper configuration and the hosts page (S14), streams and `ack` (S12), the shapes shippers give to Windows events (S13).

---

## S12 — Live detection

**Depends on.** S10. Runs before or after S11, not with it. Reviewed.

**Owns.** `packages/server/src/pipeline/**`, `packages/server/src/detection/engine.ts`, `packages/server/src/detection/correlation/**`, new modules in `packages/server/src/db/` for streams and the checkpoint, the stream and `ack` wiring in `packages/server/src/ingest/router.ts` and the CLI, start-up and shutdown in `packages/server/src/index.ts` and `shutdown.ts`, the new variables in `packages/server/src/config.ts`, `IngestSummary` and `DEFAULT_TENANT_ID` in `packages/shared`, one migration, the correlation and known-gap parts of `docs/DETECTION.md`, the future-timestamp bullet of `docs/THREAT_MODEL.md`.

**Goal.** The same events produce the same alerts whatever order several machines deliver them in, a timestamp from the future cannot blind a correlation, and a restart loses no window.

**Build.** ARCHITECTURE §6.2, §6.3 and §8.1 (§16.1 and §16.3 to §16.5 until this session built them):

1. The migration: `tenants` with its default row, `ingest_streams`, `events.stream_id`, `detector_checkpoints`.
2. Streams: the registry, the counters updated once per ingest call, the bound per token.
3. Detection time, the future bound and the reorder buffer with its horizon, idle release and size bound. The clock is injected; the engine itself still never reads it.
4. Late events: evaluated on arrival and counted.
5. `ack=evaluated` and `ack=stored`, `IngestSummary.pending` and `late`, `Pipeline.drain()` for the CLI and the demo.
6. The checkpoint: a versioned snapshot of correlation state and the buffer, written on clean shutdown and on a timer, restored at start, followed by the events after its position.
7. `docs/DETECTION.md` explains ordering, late events and restarts with the measured numbers; `docs/decisions/S12.md` records what D-003 means from now on.

**Acceptance.**

- **Order.** For the demo data, small and full, the reference run (ARCHITECTURE §6.2) gives a set of alerts. Each stream is then cut into batches of one to five seconds of event time and delivered in a seeded shuffle that keeps every stream's own order and delays no batch by more than the window. For at least 20 seeds the alerts are identical to the reference run: rule, dedup key, first and last seen, count and linked events.
- **Late events.** A batch delayed past the window is evaluated, counted in its stream and in the summary, and the run reports that it was not exact.
- **Future timestamps.** The two cases S10 reproduced become regression tests: an event dated years ahead is rejected, and one dated minutes ahead neither silences its group nor evicts open windows.
- **Idle release and the bound,** with fake timers: a quiet system evaluates within `REORDER_IDLE_MS`; a full buffer releases its oldest events and counts them.
- **Clean restart.** The demo stopped after a seeded number of batches, restored and continued gives the alerts of the uninterrupted run.
- **Crash.** Without the final checkpoint, every alert of the uninterrupted run exists and no alert is duplicated; only counts may be higher, by no more than the matches of one checkpoint interval.
- **A rule changed between runs** loses its own state and nothing else.
- `npm run demo` still detects every scenario, and its time is reported before and after.

**Not in S12.** Token scopes (S11), the hosts page (S14), several evaluating processes, absence conditions (S24).

---

## S13 — Windows event log

**Depends on.** S10. Can run with S11 or S12 and with S15.

**Owns.** `packages/server/src/parsers/windows/**` (the Sysmon parser moves here), its registry entry, `packages/server/src/db/logsources.ts`, `SourceType` in `packages/shared`, new folders under `rules/sigma/` with their regression samples and `rules/sigma/README.md` (never the rule files), `rules/centinela/windows/**`, new files in `rules/correlation/`, `rules/lint-baseline.json`, the Windows part of `packages/loggen`, `docs/rules-report.md`.

**Goal.** The Windows Security log and the rest of Sysmon's events reach the engine with the field names Sigma rules expect, so a much larger part of SigmaHQ applies.

**Build.** ARCHITECTURE §4.4 (was §16.6):

1. `windows_event`: one parser that reads the provider and the event id and accepts the nested and flat shapes of §4.4 and Winlogbeat's. `sysmon` stays as a source type with today's behaviour.
2. Sysmon: every event id that has a category in the Sigma taxonomy, with its logsources. Check the table against the taxonomy in the Sigma specification and record any difference.
3. Security: sign-ins and their failures, explicit credentials, special privileges, process creation (4688, with the field names of pySigma's Windows audit pipeline), services and scheduled tasks, account and group changes, lockouts, audit policy changes and log clearing. Each gets an `action`, a `category` and an `outcome`.
4. Vendor the SigmaHQ folders for the categories now supported, from the commit already pinned in `rules/sigma/README.md`, with their regression samples. Run `npm run rules:lint` on them and add what it finds to the baseline with its upstream status; list the findings in the summary so David can decide what to send upstream.
5. Centinela's own rules for the Security log, mirroring the SSH family: failed sign-in (building block), brute force, brute force then success. Two more that alert on their own: the audit log was cleared, and an account was added to a local administrators group.
6. Demo scenarios with ground truth for each of them, and background Security events that fire none.

**Acceptance.**

- 95% or more of the regression samples match in every newly vendored folder that has them, reported by folder in `docs/rules-report.md`.
- Every SigmaHQ rule in the new folders loads; the ones the engine cannot compile are listed with their reason.
- The new scenarios are detected and the background fires nothing; the 19 earlier scenarios are unchanged.
- A Winlogbeat sample is parsed into the same event as its nested form.
- `npm run bench` for the Windows mix is reported before and after.

**Not in S13.** Fluent Bit's shape (S14), playbooks for the new rules (the content pack is David's to run), PowerShell beyond script block events.

---

## S14 — Add a host with Fluent Bit

**Depends on.** S11, S12 and S13. Can run with S16 and S17. Reviewed.

**Owns.** `packages/server/src/shippers/**`, `packages/server/src/monitors/**`, the hosts routes, `packages/web/src/features/hosts/**` and its page and navigation entry, the Fluent Bit shapes in the parsers, `scripts/captures/**`, the `Host` schemas and `Alert.ruleType` in `packages/shared`, one migration.

**Goal.** Connecting a machine takes one screen, and Centinela says when a machine stops sending.

**Build.** ARCHITECTURE §16.7:

1. The hosts page: each host with its sources, last signal, lag, events in the last 24 hours and status, in English and Spanish.
2. Add a host: choose the operating system and the sources, get a token scoped to that host and those sources, and a Fluent Bit configuration that sends NDJSON with gzip, `ack=stored` and TLS verification on. The screen links to Fluent Bit's official installation page and says how to verify the download. Centinela never downloads or runs an installer.
3. The configuration comes from one pure function with snapshot tests. Linux: the auth log and web access logs, with the raw line under `message`. Windows: the Security and Sysmon channels.
4. The shapes Fluent Bit gives to Windows events, from real captures.
5. The first monitor, `centinela-host-silent`, and the `system` rule type through the sink, the API and the alert pages.
6. `npm run captures:sanitize` and a short guide for recording a capture.

**Acceptance.**

- Sanitized captures from a real Fluent Bit on Linux and on Windows go from the ingest endpoint to stored events and, for the ones that should, to alerts.
- Snapshot tests of the configuration for each combination of system and sources; a hostile host name or URL is refused and never written into the file.
- The monitor, with an injected clock: a host past its limit raises one alert, a host with no limit never does, a host that returns stops being silent.
- The sanitizer replaces every user name, host name, SID and address in the samples with the same placeholder each time, and a test fails if a raw value survives.
- The new pages pass the i18n parity, hostile-string and keyboard tests.

**Not in S14.** journald (S15), syslog (S16), installing or updating the shipper for the user.

---

## S15 — Sysmon for Linux and journald

**Depends on.** S10. Can run with S11 or S12 and with S13.

**Owns.** `packages/server/src/parsers/sysmon-linux/**`, `packages/server/src/parsers/journald.ts`, their registry entries, `SourceType`, `rules/sigma/linux/process_creation`, `network_connection` and `file_event` with `rules/sigma/README.md`, `rules/lint-baseline.json`, the Linux part of `packages/loggen`, `docs/rules-report.md`.

**Goal.** Linux process, network and file events reach the engine, which opens SigmaHQ's Linux rules beyond the auth log.

**Build.** ARCHITECTURE §16.6:

1. `sysmon_linux`: the syslog line Sysmon for Linux writes, its XML read by a small parser for that one schema (no entities, no DOCTYPE, bounded depth and size), `EventData` names as Sigma fields.
2. `journald`: the JSON that `journalctl -o json` and Fluent Bit's systemd input produce, routed by `SYSLOG_IDENTIFIER` to the existing auth classification and to `sysmon_linux`.
3. Vendor SigmaHQ's Linux `process_creation`, `network_connection` and `file_event` folders from the pinned commit; lint them and extend the baseline.
4. The upstream bug in Sysmon for Linux (microsoft/Sysmon-Linux#253): a child of a thread other than the main one is logged with the thread id as its parent and no parent image or command line. `docs/DETECTION.md` explains it and `npm run rules:report` lists the vendored Linux rules that test `ParentImage` or `ParentCommandLine`, which that bug can keep from matching.
5. One demo scenario on a Linux server with ground truth.

**Acceptance.**

- Events from a real Sysmon for Linux, including a process started by a Java thread, are parsed; the parent fields of that one are empty, as logged.
- Hostile XML (entities, a DOCTYPE, deep nesting, a megabyte of attributes) is rejected in bounded time and memory.
- Every vendored Linux rule loads; the regression samples that exist match at 95% or more.
- journald lines for `sshd` and `sudo` give the same events as their auth.log form.

**Not in S15.** auditd, eBPF sources other than Sysmon, fixing the upstream bug.

---

## S16 — Syslog receiver

**Depends on.** S11 and S12. Can run with S14 and S17. Reviewed.

**Owns.** `packages/collector/**` (a new workspace: the root `package.json` gains one line), the `syslog` parser and one device parser in `packages/server/src/parsers/`, their registry entries, `SourceType`, a `collector` service in `docker-compose.yml`, `docs/SECURITY.md` and `docs/THREAT_MODEL.md` for the new boundary.

**Goal.** Firewalls, switches and anything else that only speaks syslog can send to Centinela, without that door becoming the weak point.

**Build.**

1. A collector that runs as its own process, possibly on another machine. It listens for syslog over TCP with TLS, plain TCP and UDP (the last two off by default), reads both framings of RFC 6587 and both header formats (RFC 3164 and RFC 5424), and forwards batches to `POST /api/ingest` with its own token and `ack=stored`.
2. Its configuration is one YAML file validated with zod: listeners with their allowed sender networks, and for each sender the source type, the time zone for timestamps without one, and the host name to use.
3. A bounded spool on disk: with the server down, lines wait and are sent in order when it returns; past the limit the oldest are dropped and counted.
4. Limits everywhere a sender chooses a size: line length, lines per second per sender, connections, idle time.
5. The `syslog` parser for any sender, and the parser of the firewall the first pilot uses. David names the device before the session; without a pilot, FortiGate.
6. The threat model for this boundary: UDP sources can be forged, so a UDP listener only accepts its configured networks and its events are marked as unauthenticated transport.

**Acceptance.**

- Framing: octet counting, line feeds, both in one connection, a frame cut in two packets, a length that lies, binary noise.
- TLS with certificates generated in the test: a valid client connects, a plain-text client is refused, a slow client is dropped.
- The spool: the server goes down and comes back, nothing is lost below the limit and nothing is sent twice; above it the loss is counted.
- End to end: an SSH brute force delivered through the collector raises the same alerts as the same lines from a file.
- A sender outside the allowed networks is ignored and counted.

**Not in S16.** Managing the collector from the dashboard, relays of relays, RELP.

---

## S17 — Microsoft 365 connector

**Depends on.** S11 and S12. Can run with S14 and S16. Reviewed.

**Owns.** `packages/server/src/connectors/**`, the `m365_audit` parser, the connector routes, `packages/web/src/features/connectors/**`, `rules/centinela/m365/**`, the connector schemas in `packages/shared`, one migration, `CONNECTOR_SECRET_KEY` in the configuration.

**Goal.** Sign-ins and administrative changes in Microsoft 365 reach Centinela without anyone exporting a file.

**Build.**

1. A connector framework: a `connectors` table (kind, name, settings, credentials encrypted with `CONNECTOR_SECRET_KEY`, position, last run, last error), a scheduler that polls on the wall clock with backoff, and a position saved in the same transaction as the events it covers.
2. The Microsoft 365 connector. Before building, read Microsoft's current documentation for the audit API, the permissions it needs and the licences that include it, and record what was chosen and why.
3. `m365_audit`: record types mapped to the logsources SigmaHQ's cloud rules use (ARCHITECTURE §16.6).
4. Centinela's rules for what small organizations are actually hit by: many failed sign-ins for one account, a sign-in after them, a mailbox rule that forwards mail outside, an administrator role granted, a second factor removed.
5. The dashboard: add a connector, test it, see its state and last error. Credentials are write-only.

**Acceptance.**

- Recorded pages of the API replayed through the connector: every record is stored once, across a restart in the middle and across a page that fails and is retried.
- Credentials never appear in an API response, a log line or the audit log; without `CONNECTOR_SECRET_KEY` connectors do not start, and production says why.
- Each rule has events that fire it and events that must not.
- A throttled or failing API backs off and shows its error; it never stops the rest of the pipeline.

**Not in S17.** Google Workspace, which follows as S17b on the same framework when a pilot uses it; AWS; writing anything back to Microsoft 365. This session needs a tenant where David is an administrator to record real pages. Without one it builds against the documented format and the connector stays marked experimental.

---

## Between phases 1 and 2 — the dashboard's design

Two sessions replace the look of 0.1 before phase 2 builds its first new screen ([roadmap](ROADMAP.md#between-phases-1-and-2--the-dashboards-design)). A screen changes how it looks and how it is ordered, not what it does.

## S49 — The design contract and the brand

**Depends on.** S17. Ran during the seven days that close phase 1.

**Owns.** `docs/DESIGN.md`, `docs/design/`, `docs/decisions/S49.md`, this section; the brand in `packages/web` (`src/components/brand/**`, `public/brand/`, the icons in `public/`, `scripts/brand-assets.ts`, the brand variables of `src/index.css`, the product's name in the i18n files, `link-preview/`); at David's request, the READMEs' header and license lines, `docs/screenshots/`, `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `CLA.md` and `TRADEMARKS.md`.

**Goal.** The contract S50 builds from: who looks at each screen and to decide what, the principles with their sources, the brand, both themes measured, and a direction David chose from mock-ups.

**Build.**

1. The contract, `docs/DESIGN.md`, with the mock-ups of the chosen direction in `docs/design/`.
2. The brand: whether the name can be told apart from other security products, the mark, the wordmark, the colours, the type and the voice.
3. At David's request: the brand in the dashboard and on GitHub, and the code's license (decisions S49-07 to S49-15).

**Acceptance.**

- David chose a direction from mock-ups in at least two directions (D, on 12 December 2026).
- Every colour pair in use is measured against WCAG 2.2 AA in both themes.
- The contract names each decision of S7b it replaces.
- The brand files are generated from the components' geometry, and the tests compare them.

## S50 — The design system in code

**Depends on.** S49.

**Owns.** `packages/web/src/**` and `packages/web/test/**`, `docs/screenshots/`, `docs/decisions/S50.md`.

**Goal.** Every existing screen on the design of `docs/DESIGN.md`, in both themes, both languages and at phone width.

**Build.** The tokens of DESIGN.md §4 in `src/index.css` and the contrast test; the components; every screen moved to them, with the menu in three groups, the side panel of Alerts and the phone layout if David confirms them (DESIGN.md §8).

**Acceptance.** Each screen photographed before and after, at desktop and phone widths; automated accessibility checks on every page; someone who has not seen the new design triages an alert, investigates it and adds a host, and what slowed them down is recorded; no gate drops.

**Not in S50.** New features.

---

## Phase 2 — storage and search at scale (version 0.3)

What the phase is for and its sessions are in the [roadmap](ROADMAP.md#phase-2--storage-and-search-at-scale-03). S18 runs first and alone, because its numbers decide what the contract of the other sessions has to say. S19 writes that contract into the architecture before its own code.

## S18 — Capacity measurements

**Depends on.** S17. It touches nothing of the dashboard, so it can run while S50 is reviewed.

**Owns.** `packages/loggen/src/scale.ts`, `packages/server/src/capacity/`, `scripts/capacity.ts`, `docs/CAPACITY.md`, `docs/decisions/S18.md`, this part of the plan.

**Goal.** Know what a month of events costs and how long each thing the dashboard asks for takes, before anything about storage changes, and set the target of the phase from that.

**Build.**

1. A generator at scale: any number of days for one to ten sites, every line new, handed over in the order shippers would deliver them.
2. `npm run capacity`: loads it through the real pipeline into a database of its own, and measures ingest as the table grows, the disk of each part of `events`, and the time of each search, with how PostgreSQL finds its rows.
3. `docs/CAPACITY.md`: the numbers and the machine they came from, what they say about each session of the phase, and the target.

**Acceptance.**

- From an empty database, `npm run capacity` prints the tables of `docs/CAPACITY.md`. It refuses the database in `DATABASE_URL` and any that already holds events.
- The same options load the same events.
- Every number in `docs/CAPACITY.md` says which data and which machine it comes from.
- No gate drops.

**Not in S18.** Changing how events are stored. What the measurements show to be wrong is written down for S19, except an index that no query could use, which is replaced here.

---

## S19 — Events by day

**Depends on.** S18, whose numbers it answers to. It touches nothing of the dashboard but the name of one audit action, so it can run while S50 is reviewed.

**Owns.** `packages/server/migrations/010_events-by-day.sql`, `packages/server/src/db/event-days.ts`, `packages/server/src/retention.ts`, `packages/server/src/pipeline/event-ids.ts`, and what reads or writes events in `packages/server/src/db/`; `docs/decisions/S19.md`; §8.5 of the architecture, which is written before the code.

**Goal.** An installation keeps the days its owner chose and its disk stops growing, without anyone doing it by hand, and removing a day costs nothing to who is working.

**Build.**

1. `events` divided by the UTC day of `ts`, and a migration that divides what is already stored.
2. The tables of the days: the next ones made ahead, those of old events when they arrive, and a place for what has none.
3. Retention by days and by disk, off by default, that keeps the events of every alert and leaves each removal in the audit log.
4. The organization on the tables that lack it (§8.1), and ids that go on after the stored ones when the clock is set back (S12-R09).

**Acceptance.**

- Going up and down over a database with data leaves every column of every event as it was, and the migration itself fails if one is missing.
- A day is removed in under a second while events keep arriving, and none of those is lost.
- The events of an alert are there after their day is removed.
- With 90 days stored every search of S18 stays far from the second the phase allows, ingest is no slower, and the numbers are in `docs/CAPACITY.md`.
- A test repeats the case of S12-R09 and the alert fires.
- No gate drops.

**Not in S19.** What is stored of each event, the index review and loading with `COPY` (S19b); showing the retention in the dashboard, which waits for the new screens; a limit on what one sender can store in a day (S41).

---

## S19b — Each value once

**Depends on.** S19.

**Owns.** `packages/server/migrations/011_fields-once.sql`, `packages/server/src/db/event-fields.ts`, `packages/server/src/db/rows.ts` and `events-write.ts`; `docs/decisions/S19b.md`; §8.6 of the architecture.

**Goal.** An event takes the disk of what it says, not of how many names it has for it, and nobody outside the database can tell.

**Build.** A table of which name comes from which, applied when an event is stored and undone when it is read, that checks every event and stores whole what does not fit; a version for each event; a migration that adds the columns at once and, going down, writes the names back.

**Acceptance.**

- Every kind of log in the repository, and events made to confuse the rules, read back exactly as they were parsed, through PostgreSQL and after going down.
- A million events take at least a quarter less disk than in S18, and ingest is no slower. The numbers are in `docs/CAPACITY.md`.
- Parsers, rules, the API and the dashboard do not change.
- No gate drops.

**Not in S19b.** The indexes and `COPY` (S19b-04).

---

## S20 — Searching events

**Depends on.** S19b, and S50 for the screen.

**Owns.** `packages/shared/src/search.ts`; `packages/server/migrations/012_search-indexes.sql` and `013_saved-searches.sql`; `search-sql.ts`, `search-reader.ts`, `event-field-sql.ts`, `event-export.ts`, `saved-searches.ts`, `time-series.ts` and `events-read.ts` in `packages/server/src/db/`; `events.ts` and `searches.ts` in `packages/server/src/routes/`; `packages/web/src/features/events/` and the Events page; `docs/decisions/S20.md`; §8.7 of the architecture.

**Goal.** An analyst finds any event by anything it says, without learning a language first, narrows what was found by clicking on it, and takes it away.

**Build.**

1. The language: text, fields, lists, wildcards, numbers and networks, joined by and, or and not. One reader for the server and the dashboard, whose mistakes say what is wrong and where.
2. The index that answers it, for events stored before and after, and a limit on what a search takes of the database.
3. How many events a search finds and when, the most frequent values of their fields, a file in CSV or NDJSON, and searches kept by name.
4. The Events page of the approved design: the box with its colours, the events over time, the fields with a way to keep or leave out each value, and the same from the detail of an event.

**Acceptance.**

- A search in SQL finds the same events as the same search made in memory, for every kind of log in the repository and thousands of searches made at random. No index can hide an event.
- What is typed only travels in parameters, and nothing typed gives a `500`.
- A search stops when it takes too long or nobody waits for it, and events keep being stored while others search.
- A value that a log chose cannot run in a spreadsheet, and each file taken is in the audit log.
- The searches of S18 stay far from the second the phase allows, and the numbers are in `docs/CAPACITY.md`.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S20.** The indexes that this one leaves without work, and with them the target on disk (S20b); running a rule over the history (S21); searching alerts with the same language.

---

## S20b — Smaller events

**Depends on.** S20, which decides what the indexes have to answer.

**Owns.** `packages/server/migrations/014_smaller-events.sql`; `events-write.ts`, `event-fields.ts`, `event-field-sql.ts` and the part of `event-days.ts` about the days that ended, in `packages/server/src/db/`; `docs/decisions/S20b.md`; §8.5 to §8.7 of the architecture.

**Goal.** A million events take less than 1 GB with their indexes, and what S20 took from the speed of storing them is given back as far as it can be.

**Build.**

1. The names of the fields as codes: a new version of what is stored, with the events there are left as they are, and a way to read the names for whoever writes SQL by hand.
2. Nothing indexed twice: the source, the host and the action of an event are words already.
3. Events stored with `COPY`, which refuses the same ones as before and for the same reasons.
4. The indexes of a day rebuilt once it has ended, while it is read and written.

**Acceptance.**

- Every kind of log reads back as it was parsed, with events of every version in the same database, and after going down and up.
- A search finds the same events as in memory, whatever version they are stored with.
- Under 1 GB per million events once their day has ended, indexes included. No search is slower than in S20 by more than it can afford, and events go in faster than in S20. Not as fast as before it, which was the target: S20b-05 says why that stays.
- Stopping the server stops a rebuild at once, and what that leaves halfway is removed the next time.
- No gate drops.

**Not in S20b.** The values of a web log stored as places in its line, which would take a quarter more off and has to be paid in each search (S20b-06).

---

## S21 — A rule over the stored events

**Depends on.** S20 and S20b, for the index that finds the events; S50 for the page.

**Owns.** `packages/shared/src/hunts.ts`; `packages/server/migrations/015_hunts.sql`; `hunts.ts`, `detection/hunt.ts`, `db/hunts.ts`, `db/hunt-events.ts` and `routes/hunts.ts` in `packages/server/src/`; `HistoryPanel.tsx`, `hunt.ts` and `hunt-mocks.ts` in `packages/web/src/features/rules/`; `docs/decisions/S21.md`; §5.7 of the architecture.

**Goal.** Whoever adds a rule, or turns one on, sees what it would have found in the events that are stored, and nothing else changes because of it.

**Build.**

1. An engine for one rule, with the ones it refers to, that knows nothing of the live one.
2. What a rule needs an event to say, read from the rule, so that PostgreSQL leaves out what cannot match.
3. The events of a period in order, a day at a time, without stopping the server's other work.
4. A hunt that is followed, stopped and found later: its progress and its answer in the database, one at a time, in the audit log.
5. A panel in the page of the rule: the period, how far it is, how many matches and alerts, when, and the newest events.

**Acceptance.**

- A rule gives the same matches live and over history, with the same events: every rule the engine can run, over days of the demo and an event of every kind of log.
- Nine of every ten rules look at a month in less than half a second, and events keep being stored and evaluated meanwhile. The numbers are in `docs/CAPACITY.md`.
- Stopping it, or closing the server, ends its query in the database too.
- No alert, live window or count of a rule changes.
- Every text in English and Spanish; the panel works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S21.** Alerts made from what it finds, a rule written in the dashboard, and running by itself when a rule is added (S21-03 and S21-06).

---

## S21b — Why an alert was triggered

**Depends on.** S50 for the page of an alert.

**Owns.** `packages/shared/src/why.ts`; `detection/why.ts` and `detection/sigma/parts.ts` in `packages/server/src/`; `features/alerts/WhyPanel.tsx` and `mocks/fixtures/why.ts` in `packages/web/src/`; `docs/decisions/S21b.md`; §5.8 of the architecture.

**Goal.** Whoever opens an alert sees at once what made the rule match, without reading the rule or looking for it in the event.

**Build.**

1. The parts of a rule that made it match, evaluated with the engine, and where each one is in the event.
2. What a correlation counts or waits for, and what its events have in common.
3. Both in the answer of an alert, and a panel for them in its page, after what happened. The reasons are also in the panel beside the list, where most alerts are decided.

**Acceptance.**

- Every event of the content packs that a rule matches has a reason, or its rule has only exceptions; and what is marked is what the rule looks for.
- The same function that decides whether a pattern matches and the one that says where agree on random patterns and texts.
- Opening an alert of any rule takes less than a fifth of a second more, the lists of thousands of hashes included.
- Every text in English and Spanish; what the event says is written as text, never as HTML.
- No gate drops.

**Not in S21b.** Which exception came closest, and the reasons of each event of an alert (S21b-04).

---

## S22 — The archive

**Depends on.** S19 for the days and the retention, S20b for how an event is stored, and S50 for the page.

**Owns.** `packages/shared/src/archive.ts`; `packages/server/migrations/016_event-archive.sql`; `archive/`, `db/event-archives.ts`, `db/archived-events.ts`, `monitors/archive-stuck.ts` and `routes/archive.ts` in `packages/server/src/`; `packages/web/src/features/archive/`; `docs/decisions/S22.md`; §8.8 of the architecture.

**Goal.** An organization keeps the days that no longer fit in the database, for a tenth of their disk, and searches them again when it needs to.

**Build.**

1. A file for each day that the retention removes: compressed, readable with any tool, with a manifest that says what it is.
2. The way out: the file first, checked and on the disk, and then the day, in one transaction that counts its events again.
3. The way back: the days that somebody asks for, one after another, loaded apart and put in their place at once, for a while.
4. Both in the API, in the audit log and in the Events page, which says what part of a period is archived, what bringing it back takes and how it goes. The page of a rule says which days it does not look at.
5. An alert when the archive has not worked for an hour.
6. The folder in Docker Compose, off until somebody gives one.

**Acceptance.**

- A day that leaves and comes back has the same rows, byte by byte, for an event of every kind of log; its searches use the same indexes.
- No event is lost, whatever the order in which events arrive, days leave and come back, and the server stops: tests that do it at random, and one for each moment in which it can stop.
- A file that is missing or changed, a folder that is not there and a full disk keep the events where they are, and the page says why. An alert does too when it lasts.
- Events keep being stored and searched meanwhile. The numbers are in `docs/CAPACITY.md`.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S22.** Searching inside the files, encrypting them, a store of objects in place of a folder, and a limit for the archive itself (S22-11).

---

## S24 — The whole correlation specification

**Depends on.** S12 for the order of the events and the checkpoint, S21 for a rule over the stored events, and S21b for what an alert says of its correlation.

**Owns.** `detection/correlation/` in `packages/server/src/`, with what `detection/engine.ts`, `snapshot.ts`, `hunt.ts`, `why.ts` and `rules/ruleset.ts` need for it; `packages/shared/src/why.ts`; the texts of `features/alerts/WhyPanel.tsx` and `features/rules/HistoryPanel.tsx`; `docs/decisions/S24.md`; §6 of the architecture; and, in the two READMEs, the sentences that say what the engine lacks.

**Goal.** Any correlation that the Sigma specification 2.1.0 allows can be loaded, and "this stopped happening" is one of them.

**Build.**

1. The operators `lt`, `lte`, `eq` and `neq`, with ranges; the types `value_sum`, `value_avg`, `value_median` and `value_percentile`; `temporal` with a condition; several fields in `value_count`; and aliases.
2. Windows that time decides, with the detector's clock and never the server's: the end of a window, and a silence.
3. The same over the stored events, in the saved state of the detector and in the reason of an alert.

**Acceptance.**

- Tests at the boundary values of every operator and type.
- Rules and events drawn at random give what a reference gives that goes over every match again each time, also when the server restarts in between; and windows are the same when events arrive some seconds late.
- Absence is evaluated on event time: the same events give the same alerts whenever they are read.
- The rules that there are fire as before, at the same speed, and their saved windows are still good after the update.
- What is kept of a group has a limit, whatever an attacker sends.
- Every text in English and Spanish.
- No gate drops.

**Not in S24.** Rules that use it, how much a sum or an average was in the alert, and a list of who should be there (S24-08 and S24-09).

---

## S25 — What the rules call a field

**Depends on.** S16 for the FortiGate, S13 for Windows, S21 for a rule over the stored events, S21b for the page of an alert, and S31 for which rules are taken ([decisions/S25.md](decisions/S25.md)).

**Owns.** `detection/mapping.ts`, `detection/generic-rules.ts` and what they need in `detection/`; the logsources of the FortiGate and Windows parsers, `parsers/given.ts` and `db/logsources.ts` in `packages/server/src/`; the folders that S31 left out in `rules/sigma/`, and their guides in `content/sigma/`; the names on the page of an alert and in the assistant of exceptions; `docs/decisions/S25.md`; and, in the two READMEs, the sentences that say how many rules there are.

**Goal.** SigmaHQ's rules for any proxy, DNS log, antivirus and firewall work on the logs that Ámbar reads, without anybody writing them again and without changing what is stored.

**Build.**

1. A table for each log: what the rules call a field, and which field of the log it is.
2. Fields with several values, for an address that some rules want whole and some without the host, and for a threat that is in several places.
3. The rules, with the guides that the public dataset of this project has for them.
4. In the report, how many rules there are of each category, for which logs, and what they ask for that none of them has.
5. Both names of a field where the page of an alert says why it was triggered.

**Acceptance.**

- The test events of the guides, written as the logs of a FortiGate, of Microsoft Defender and of Sysmon, give what the guides say. What a log lacks for a rule is written down.
- A rule over the stored events finds what it finds as they arrive.
- The events of every other source raise the same alerts as before.
- What an event has stored, and what its page shows, does not change.
- What it costs the engine is measured.
- No gate drops.

**Not in S25.** A FortiGate in the demo, parsers for other proxies and firewalls, and tables that whoever runs Ámbar writes.

## S26 — Exceptions, levels and noise

**Depends on.** S20 for the fields of an event, S21 for a rule over the stored events, S21b for the page of an alert, and S24 for what a correlation counts. It runs before S25 ([decisions/S26.md](decisions/S26.md)).

**Owns.** `packages/shared/src/exceptions.ts`; `packages/server/migrations/017_rule-exceptions.sql`; `detection/exceptions.ts`, `db/exceptions.ts`, `db/exception-reach.ts`, `db/noise.ts` and `routes/exceptions.ts` in `packages/server/src/`, with what `detection/engine.ts`, `pipeline/`, `hunts.ts` and `db/rule-state.ts` need for them; `packages/web/src/features/exceptions/` and `features/rules/RuleLevel.tsx`; `docs/decisions/S26.md`; §5.9 and §8.9 of the architecture.

**Goal.** Whoever looks after a network says once what is normal in it, and the rules stop telling it, without anything else going unnoticed.

**Build.**

1. Exceptions for a rule, for a correlation or for every rule: what the event has to say, who decided it, why and until when.
2. The engine applies them to the alerts and to nothing else, and counts what they leave out.
3. How many alerts of the last thirty days one would have left out, before it is saved, with a way to close the open ones.
4. Another level for the alerts of a rule.
5. The rules that raise the most alerts, how many were nothing, and what most of them have in common.
6. All of it in the API and in the audit log; and in the dashboard, from an alert, from the page of a rule and in a page of its own.
7. The exceptions in a rule over the stored events.

**Acceptance.**

- With exceptions drawn at random over the demo's data, the alerts are the ones that there were without them but for those that a reference says, and the correlations are the same.
- One that ended, or whose time is over, leaves out nothing that happened later, and an event that arrives late is treated by when it happened.
- What is left out is counted once, also when a write fails.
- What was in force is in force after a restart.
- Nothing that is written in an exception is run as a pattern, as SQL or as HTML.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S26.** Exceptions as Sigma filters, to share them between installations; somebody else who has to agree with one (S32); and saying on an alert which exception was near.

---

## S27 — Threat indicators

**Depends on.** S12 for the order in which events are evaluated, S15b for completing an event before it is stored, S20 for looking for its fields, S26 for exceptions and levels, S28 for the page of an address, and S30 for the rules that somebody writes with them ([decisions/S27.md](decisions/S27.md)). It runs after S28.

**Owns.** `indicators.ts` in `packages/shared/src/`; `indicators/`, `db/indicators.ts`, `db/indicator-events.ts`, `routes/indicators.ts` and migration 021 in `packages/server/`; `rules/centinela/threat/`; `features/threats/` in the dashboard, and what it adds to the pages of an alert and of an address; `docs/decisions/S27.md`; §5.13 and §8.12 of the architecture.

**Goal.** Whoever looks after a network brings lists of what others found in attacks, and knows when one of those things appears in what arrives or was already there.

**Build.**

1. Lists of addresses, networks, names and hashes, with where they come from, their terms and until when they are good.
2. Bringing one as it is published, and what of it cannot be used and why.
3. Comparing each event with them before it is stored, and writing in it what it has.
4. Rules for what matters: a machine that goes to one, a file that runs, somebody who gets in from one.
5. Looking for what is new in a list among what is stored.
6. In an alert and in the page of an address, which lists have it and what they say.

**Acceptance.**

- A million indicators do not slow the events that arrive, and what they take in memory is measured.
- What a list finds is the same if it was there before the event or came after it, and after a restart.
- Nothing in a list made on purpose breaks the server or reaches the browser as anything but text.
- A list with what everybody uses does not fill the alerts.
- The terms of each list that is named are read, and written with the day.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S27.** MISP and TAXII, whole web addresses, bringing a list on its own each day, and blocking anything.

---

## S28 — Who the alerts are about

**Depends on.** S14 for the hosts, S21b for the page of an alert, S26 for the audit of what an analyst decides, and S50 for the design ([decisions/S28.md](decisions/S28.md)). It runs after S30 and before S27.

**Owns.** `entities.ts` in `packages/shared/src/`; `context/`, `db/entities.ts`, `db/entity-directory.ts`, `routes/entities.ts` and migration 020 in `packages/server/`, with what `pipeline/` and `routes/alerts.ts` need for them; `features/entities/` in the dashboard, and what it adds to the page of an alert; `docs/decisions/S28.md`; §7.2 and §8.11 of the architecture.

**Goal.** Whoever opens the dashboard knows which host, user or address to look at first, and why.

**Build.**

1. The inventory: what each delivery brings, and what the organization says of it: how important it is, who answers for it and a note.
2. The points of each one, as a sum that anybody can do by hand from its open alerts.
3. A page with those that add up to most, and one for each, with the sum open and its alerts.
4. In an alert, who it is about, with its importance and its points.
5. The country and the network of an address, without asking anybody.
6. The inventory in and out as a file, in English or in Spanish.

**Acceptance.**

- The sum of the page is the one of the server, and closing an alert takes its points away.
- Who tries passwords with a thousand names adds none to the list of users.
- A host that makes names up takes the place of no other.
- A file goes in whole or not at all, and says before what it would change.
- No address leaves the machine to know its country, and whose data it is is said where it is shown.
- What it costs to ingest is measured, and so is the list with many alerts.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S28.** Reading Active Directory or Entra ID (S41), the level of an alert by the importance of its host, telling somebody when the points go over so many (S36), and how they were each day.

---

## S29 — What the connected sources can see

**Depends on.** S12 for the delivery streams, S14 for the hosts, S25 and S31 for what a rule can be for, and S50 for the page of ATT&CK ([decisions/S29.md](decisions/S29.md)). It runs before S27 and S28.

**Owns.** `detection/arrivals.ts` and `detection/coverage.ts`, `db/arrivals.ts`, the feeds in `parsers/given.ts` and migration 018 in `packages/server/`; `coverage.ts` in `packages/shared/src/`; `features/attack/` in the dashboard, and what it adds to the list of rules and to the page of one; `docs/decisions/S29.md`.

**Goal.** The page of ATT&CK says what can be detected today with what is connected, and what to connect for the rest.

**Build.**

1. What each host sends, in the words of the rules, with the last day of each thing.
2. For every rule, whether anything that it looks at arrives.
3. The view of coverage counts the rules that have logs, and draws apart the techniques whose rules have none.
4. What to connect: how many rules and techniques each log would open, first what is missing in the hosts that already send.
5. On the page of a rule and in the list, that it has nothing to look at, and a filter to find them.

**Acceptance.**

- The matrix changes when a source is connected and when it stops sending.
- What somebody writes in a log does not make what is stored grow.
- Every rule of the repository has something to connect, and with all of it connected none waits.
- What it costs to ingest is measured.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S29.** What each host lacks, on the page of hosts; an alert when a log stops arriving from a host that goes on sending others; and how complete each log is.

---

## S30 — Rules written in the dashboard

**Depends on.** S21 for running a rule over what is stored, S21b for the parts of a rule, S24 for correlations, S26 for the exceptions of a rule, S29 for what arrives, and S9 for the lint ([decisions/S30.md](decisions/S30.md)). It runs before S27 and S28.

**Owns.** `detection/check.ts`, `check-text.ts`, `draft.ts`, `suggest.ts`, `tried.ts`, `sigma/re2.ts` (gone since S30c), `rule-check.ts`, `trials.ts`, `db/own-rules.ts`, `db/newest-events.ts`, `routes/own-rules.ts` and migration 019 in `packages/server/`; `own-rules.ts` in `packages/shared/src/`; `features/rules/` in the dashboard, and what it adds to the pages of a rule, of an event and of the audit log; `docs/decisions/S30.md`; and, in `CLAUDE.md`, the sentence that says where rules come from.

**Goal.** An analyst writes a rule for what happens in their organization, sees what it would have found, and turns it on, without touching the installation.

**Build.**

1. The rules of the dashboard next to those of the repository: the engine takes them while it runs, and a correlation goes on with what it had counted.
2. What is wrong with a text, all of it at once, each thing with its line and in the words of a person.
3. Beginning from nothing, from an event or from another rule.
4. Trying a rule before anybody keeps it: with the last days, with an event or with a line, and what is missing for it to match.
5. Changing it, with all the texts that it has had and who wrote each one, and deleting it.
6. Limits for what a rule can cost, since its expressions run against what an attacker writes.

**Acceptance.**

- A rule with an error cannot be kept, and so cannot be enabled.
- The check and the engine agree on every rule of the repository.
- What is tried changes nothing of what is running, and is not written down.
- Two people who change a rule at once do not lose what either wrote.
- An alert of a copy of a SigmaHQ rule says who its author is and links to it.
- The threat model says what changes now that rules do not come only from the repository.
- Texts made to break the server are answered in a second or two, and it goes on.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S30.** Bringing many rules at once from files, taking them out as files, tests that stay with a rule, and somebody else having to approve one.

---

## S31 — Updating SigmaHQ as a routine

**Depends on.** S9 for the lint, S7 for the guides and their test events, and every parser for what a rule can be for. It runs before S25 and S27 to S30 ([decisions/S31.md](decisions/S31.md)).

**Owns.** `rules/sigma/` and `rules/lint-baseline.json`; `content/sigma/`; `detection/vendor/`, `detection/cli/update.ts` and `parsers/given.ts` in `packages/server/src/`; the note about a newer rule in `features/alerts/playbook/`; `docs/decisions/S31.md`; and, in the two READMEs, the sentences that say how many rules there are.

**Goal.** Bringing the rules up to date is a matter of minutes, says what it changes, and is reviewed like code. The first update brings the rules about recent threats.

**Build.**

1. A command that downloads SigmaHQ, copies what Ámbar takes with its regression samples, and writes which version it is.
2. What changed, in words: new, gone, moved, of another level, looking for something else.
3. The report, the lint and the test events of the guides, run after it.
4. The rules of `rules-emerging-threats/` for a log that Ámbar reads, and those of Microsoft 365's audit log.
5. Guides for the rules that have none, from the public dataset of this project, and a note on the page when a rule is newer than its guide.

**Acceptance.**

- The rules are the files of SigmaHQ, byte by byte, and running the command again changes nothing.
- It stops before writing anything when the license, a folder or a file is not what it was.
- Every vendored rule is for a log that some parser gives.
- The lint's baseline has nothing that SigmaHQ fixed.
- The regression samples that passed still pass, the 24 scenarios of the demo are detected, and its ordinary traffic raises no alert that is high or critical.
- What it costs the engine is measured.
- No gate drops.

**Not in S31.** The rules for hunting, writing again the test events of the rules that changed, and telling an installation which rules an update changed.

---

## S32 — Accounts, roles and a second factor

**Depends on.** S6 for sessions, tokens and the audit log, S17 for sealing a secret, and S50 for the design ([decisions/S32.md](decisions/S32.md)). It is the first session of phase 4.

**Owns.** `auth.ts` in `packages/shared/src/`; `auth/`, `security/seal.ts` and migration 022 in `packages/server/`; the line of each route that says its role; `features/auth/` in the dashboard, and what each page leaves out for whoever cannot use it; `docs/decisions/S32.md`; §8.13 and §12.1 of the architecture; and, in the two READMEs, the sentences about accounts.

**Goal.** Each person who works with Ámbar has their own account, can do their part and no more, and the audit log says who did each thing.

**Build.**

1. Accounts in the database, with the one of the configuration always there and always an administrator.
2. Three roles, each one with all of the one before, and the role of each endpoint next to its route.
3. A second factor with any app of codes, recovery codes, and a variable that asks it of administrators or of everybody.
4. One's own page, for the password and the second factor, and a page with the accounts of everybody for administrators.
5. Each page without what the role does not allow, and a page that says so for whoever comes to an address that is not for them.
6. A command for the day that nobody can enter.

**Acceptance.**

- The table of the contract says the role of each endpoint, it is the same as in the routes, and each one is tried as each role.
- The server does not start with a route that does not say its role.
- What is done with an account is in the audit log with who did it.
- A code signs in once; wrong ones make the account wait, and its owner can still enter with a recovery code.
- A copy of the database has no password, no secret of a second factor and no session that can be used.
- An installation that is updated goes on with the account that it had, and cannot be left without an administrator.
- The picture of the second factor is read by the tests, and says what it has to.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S32.** Assigning alerts and asking a second person to agree with an exception (S33), signing in with Google or Microsoft, passkeys, and closing one's sessions one by one (S40).

---

## S33 — Cases

**Depends on.** S32 for the people who can have one, S28 for who the alerts are about, and S50 for the design ([decisions/S33.md](decisions/S33.md)).

**Owns.** `cases.ts` and `case-link.ts` in `packages/shared/src/`; `routes/cases.ts`, `db/cases.ts` and migration 023 in `packages/server/`; `features/cases/` in the dashboard; `docs/decisions/S33.md`; and §7.3 and §8.14 of the architecture.

**Goal.** What somebody does about an attack has a place: who has it, what was found and done, and how it ended.

**Build.**

1. Cases with a number, a title, an owner and their alerts, each alert in one case at most.
2. What could go with an alert or with a case, offered and never chosen by itself.
3. Comments and everything else that is done, written once and never changed.
4. Closing with a resolution and a summary, which also closes the alerts that are open.
5. A page with one timeline of what happened and what was done, and a list with how many wait and how long they take.
6. The way in from an alert, from several that were ticked in the list, and from nothing.

**Acceptance.**

- A scenario of the demo ends as a case with its whole timeline: every rule that it raises is there, in the order in which it happened.
- Two people who change the same case at once do not lose what the other did, and two cases opened at once have two numbers.
- An alert that is in a case cannot be put in another, and whoever tries is told in which one it is.
- Whoever only looks sees everything and changes nothing.
- What is done in a case is in the audit log with who did it, and whoever has the case open sees it without loading the page again.
- What somebody writes is only ever shown as text.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S33.** Telling somebody about a case, and a second person who agrees with an exception (S34); files in a case and its report (S35); the steps of a playbook as tasks (S36).

---

## S34 — Notifications

**Depends on.** S33 for the cases, S32 for who can change them, S28 for the hosts of the summary, and S50 for the design ([decisions/S34.md](decisions/S34.md)).

**Owns.** `destinations.ts` in `packages/shared/src/`; `notify/`, `routes/destinations.ts`, `monitors/notices-stuck.ts` and migration 024 in `packages/server/`; `features/notifications/` in the dashboard; `docs/decisions/S34.md`; and §7.4 and §8.15 of the architecture.

**Goal.** Nobody has to keep the dashboard open to know that something happened.

**Build.**

1. Destinations of five kinds: email, Slack, Microsoft Teams, Telegram and a signed webhook, each in English or in Spanish.
2. What each one is told: new alerts from a level up, what happens to the cases, and a summary of the day; at any hour or in working hours.
3. A queue that is written with the alert, messages that are made once, and tries that do not end.
4. A page that says of each destination what it is told, when, and whether it arrives, with a test and the last messages.
5. An alert when one has failed for an hour.

**Acceptance.**

- With the destination down, a notification is tried again and is neither lost nor repeated, also when the server stops in the middle.
- An attack that raises several alerts is one message, and a critical alert goes out in seconds whatever else is waiting.
- What cannot be told outside of the working hours is told when they begin, without what somebody has looked at.
- Nothing with which somebody could send is in an answer, in the log or in the audit log.
- What others wrote, such as the name of a host, is text in every kind: no link, no mention, no format, no other header.
- The server does not connect to the addresses where the providers of clouds answer, and follows no redirect.
- Only administrators change a destination, and each change is in the audit log.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S34.** A second person who agrees with an exception (S35); telling a person that they have a case, and passkeys (S40); taking an alert from the chat.

---

## S35 — Reports

**Depends on.** S33 for the cases, S34 for who gets the summary of a week, S26 for the exceptions, S22 for the format of the evidence, S7 for what each rule means, and S50 for the design ([decisions/S35.md](decisions/S35.md)).

**Owns.** `reports.ts` in `packages/shared/src/`; `reports/`, `db/evidence.ts`, `db/week.ts` and `routes/reports.ts` in `packages/server/`; `features/reports/` in the dashboard; `docs/decisions/S35.md`; and §7.5 of the architecture.

**Goal.** Somebody who never opened the dashboard understands what happened, and can check it.

**Build.**

1. The report of a case: how it ended, its timeline, who it was about, what each rule found and what it means.
2. Its evidence, as a file whose SHA-256 is in the report and in the audit log.
3. The summary of a week in sentences and numbers, with what is left to do and the exceptions that somebody added.
4. Both of them for paper: one style for printing, whatever the theme.
5. The summary of the week as a notification, on Mondays.

**Acceptance.**

- A scenario of the demo that ended as a case has its report, with its whole timeline and its evidence, and the file that is downloaded has the SHA-256 that the report says.
- A file that would not be the one that was said does not arrive whole.
- The numbers of a week that ended are the same whenever its report is made, and its days begin where the reader is, also when the clocks change.
- When events of the week have left the server there is no number of them.
- What a log or a person wrote is only ever shown as text.
- What AI wrote says so, and each rule says who wrote it and its license.
- Whoever only looks reads the reports and cannot take the evidence.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone, and are printed without the menu.
- No gate drops.

**Not in S35.** Files in a case; the name of the company on the paper (S38); a second person who has to agree with an exception, which the summary of the week takes the place of; an AI summary of a case (S37).

## S36 — Tasks and actions

**Depends on.** S33 for the cases, S7 for the steps of the guides, S34 for the signed webhook and for who is told, S28 for what is known of a target, S32 for who can, and S50 for the design ([decisions/S36.md](decisions/S36.md)).

**Owns.** `actions.ts` and `case-tasks.ts` in `packages/shared/src/`; `response/`, `db/case-tasks.ts`, `routes/response.ts` and `routes/actions.ts` in `packages/server/`; migration 025; `features/response/` in the dashboard; `examples/actions/`; `docs/decisions/S36.md`; and §7.6 of the architecture.

**Goal.** A case says what there is left to do, and an address can be blocked from it without anybody blocking one by mistake.

**Build.**

1. Tasks of a case, written by hand or brought from the guides of its rules, each one open, done or not needed.
2. Actions that an administrator adds: what they change, what they are done to, who approves them and the address of the program that does them.
3. Asking for one, approving it or saying no, with what is known of the target in front of whoever decides.
4. A responder that sends what somebody approved, tries again for two minutes, and writes in the case what came of it.
5. An example of the other side, which blocks an address in nftables.

**Acceptance.**

- No action runs without approval: nothing is sent before it, whatever is asked of the API, and the database does not take a row that says otherwise.
- Each one is in the audit log and in its case with who asked for it, who approved it, what for, and how it ended.
- When an action needs somebody else, whoever asks for it cannot approve it.
- What is sent is what was approved, also when the action changes meanwhile, when the other side fails and when the server stops in the middle; the same approval always has the same id.
- What a log says is a value on both sides. The example runs in the tests, and does each approval once.
- A step that is a task says what its guide says, and that AI wrote it.
- A scenario of the demo goes from its first event to a closed case, with a step of its guide done and its address blocked.
- Every text in English and Spanish; the pages work with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S36.** Undoing an action from Ámbar, actions that run by themselves, tasks for each person, and an AI summary of a case (S37).

## S37 — A summary that an AI writes

**Depends on.** S33 for the cases, S35 for what is told of one, S28 for what is known of who is in it, S7 for what each rule means, and S50 for the design ([decisions/S37.md](decisions/S37.md)).

**Owns.** `case-summary.ts` in `packages/shared/src/`; `summary/` and `routes/case-summary.ts` in `packages/server/`; `features/cases/AskSummary.tsx` in the dashboard; `docs/decisions/S37.md`; and §7.8 of the architecture.

**Goal.** Whoever has to be told of a case understands it in one minute, and no name of the organization is given to anybody for it.

**Build.**

1. What is told of a case, in sentences and without a line of a log.
2. Labels in the place of the names, and the names back in what is written.
3. All that is going to be sent, in front of whoever asks for it, and nothing else sent.
4. Any AI that answers the chat completions of OpenAI, in the own network or not, with the key of the organization.
5. What it wrote as an entry of the case, which says what it is.

**Acceptance.**

- Without a service in the configuration no AI is told anything, and no page speaks of it.
- What is sent is what was shown, letter by letter: a case that changed meanwhile sends nothing.
- No host, account, address or person of the alerts is in what is sent, also when somebody wrote them in another way or with their domain.
- What people wrote is sent only when whoever asks chose it.
- The key is in no answer, no log and no error.
- Everything that can go wrong with the service is provoked, and the case stays as it was.
- What an AI wrote says so on the page and in the report, and is only ever shown as text.
- Every text in English and Spanish; it works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S37.** Asking the AI anything else, a summary that is made by itself, and one of a week.

## S40 — Passkeys, sessions and the provider of the organization

**Depends on.** S32 for the accounts and S41 for the keys, whose rules it shares ([decisions/S40.md](decisions/S40.md)).

**Owns.** `auth/webauthn.ts`, `challenges.ts`, `passkeys.ts`, `passkeys-router.ts`, `sessions-router.ts`, `confirm.ts`, `id-token.ts`, `identities.ts`, `provider.ts`, `provider-settings.ts`, `provider-router.ts` and `ways-in.ts` in `packages/server/src/`; migrations 030 and 031; `passkeys.ts` and `provider.ts` in `packages/shared/src/`; `Passkeys.tsx`, `OwnSessions.tsx`, `OwnProvider.tsx` and `lib/passkeys.ts` in the dashboard; their tests; and `docs/decisions/S40.md`.

**Goal.** Whoever signs in writes nothing that somebody else could ask for, and knows where their account is open.

**Build.**

1. Passkeys: made in one's own account, with the password and the code again, and removed there.
2. Signing in with one, without a user name, a password or a code.
3. The sessions of one's own account, with the browser, the address and how they began, to end one or all the others.
4. Signing in with Google, Microsoft or another provider of OpenID Connect, for the accounts that their owners connected.

**Acceptance.**

- What Chrome gives a page is read as it is, with each algorithm, and with any bit changed it opens nothing.
- What a passkey signed opens the account once, in the page where it was made and in five minutes.
- A passkey ends with everything that ends a key, and does not take the place of the second factor where it is asked for.
- Nobody sees nor ends the sessions of somebody else.
- With a provider the second factor of an account cannot be skipped, an address opens nothing, and what began in one browser does not end in another.
- No gate drops.

**Not in S40.** Making accounts by themselves for whoever comes from the provider, or taking their roles from its groups. Seeing it work with the real Google and Microsoft, which needs an application registered in each one.

## S41 — Hardening

**Depends on.** S6, S17, S32, S33 and S34, for what is sealed and written ([decisions/S41.md](decisions/S41.md)).

**Owns.** `packages/server/src/records/`; `security/change-secrets.ts` and `client-ip.ts`; `auth/api-keys.ts`, `key-check.ts` and `keys-router.ts`; `health/room.ts`; migrations 028 and 029; `records.ts` and `keys.ts` in `packages/shared/src/`; `RecordCheck.tsx` and `Keys.tsx` in `features/auth/`; their tests; and `docs/decisions/S41.md`.

**Goal.** Each residual risk of the threat model that can be closed is closed, and the rest says what is left.

**Build.**

1. The audit log and the history of the cases sealed in a chain, with a key that the database does not have, and each row in the transaction of its change.
2. A look at all of it each day and at its end each minute, with the page, the problem of Health and a critical alert.
3. Another `SESSION_SECRET` or `CONNECTOR_SECRET_KEY` without losing what the one before sealed.
4. Every limit per client counts a network of IPv6 as one.
5. Keys for programs, of an account and never more than it, with a page to make and end them.
6. Room in the disk that is never used for events, and a limit for what each token brings in a day.

**Acceptance.**

- A row that is changed, taken away or put in by hand, in any of its columns, is found, and one that nobody touched never is.
- Forty that write at once leave one chain without a gap.
- After changing both secrets everything that was sealed opens, without the old ones.
- What was wrong before a change of secret is wrong afterwards.
- A key is taken where the reference says and nowhere else, and stops working with everything that ends the sessions of its account.
- Without room no event is taken and all the rest works, and one token cannot use the room of the others.
- No gate drops.

**Not in S41.** Limits for each organization, which wait for there to be more than one (S38).

## S43 — An installation in one command

**Depends on.** S32 for the accounts, S14 for the hosts, S46 for what is said of the server, S22 for the archive and S50 for the design ([decisions/S43.md](decisions/S43.md)). It is of phase 6, and comes before it because the pilot of phase 3 needs an installation that somebody else can do.

**Owns.** `deploy/`; `docs/INSTALL.md` and `docs/INSTALL.es.md`; `auth/setup-router.ts` and `security/authority.ts` in `packages/server/`; `features/auth/SetupPage.tsx` and `features/overview/FirstSteps.tsx` in the dashboard; and `docs/decisions/S43.md`.

**Goal.** From a machine with Docker to a dashboard over HTTPS with an administrator of its own, by somebody who only read the guide.

**Build.**

1. A script that asks three things, makes the secrets, builds, starts and says where to go on. In English and Spanish.
2. Containers behind a proxy with HTTPS: signed by the installation, by the organization or by Let's Encrypt.
3. The first administrator, created in the dashboard with a code that only whoever installs it has.
4. The certificate of the server in the configuration of each host, when no machine knows who signed it.
5. The first steps, in the place of an Overview where nothing has arrived.
6. A check of what is installed, and what is needed to change it, to put a new version, to take a copy and to bring it back.

**Acceptance.**

- From nothing to an alert of a host over HTTPS with real containers, following the guide: the link, the first account, the host with its certificate, its lines.
- Nobody creates the first administrator without the code, nor a second one with it, also at the same moment.
- An installation always has an administrator who can enter.
- No password or secret is one that somebody else could know, and none is on the screen but the code.
- Only the proxy listens, the database has no way out, and the server writes nowhere but in its own folders.
- What is asked for and is not right is refused before anything is written, and says what to write.
- A copy that is brought back in another machine has the same events, alerts, accounts and authority.
- No gate drops.

**Not in S43.** Images that are built beforehand and signed (S44), copies by themselves (S45), several servers, and an installer for Windows.

## S44 — From one version to the next

**Depends on.** S43 for how a version is put, S45 for the copy before it, and every session with something that is kept ([decisions/S44.md](decisions/S44.md)).

**Owns.** `docs/RELEASING.md`; `scripts/upgrade-data.ts` and `scripts/upgrade-steps.ts`; `packages/server/test/upgrade/`; and `docs/decisions/S44.md`.

**Goal.** Whoever runs a version that was published upgrades it without fear of losing anything, however long ago it was.

**Build.**

1. A database of each version that was published, written by its own server and filled through its own API, with what that API said of it.
2. A test that takes each one to the version that is being written and asks the same questions.
3. What is done for each version, in one page, with the checks that a test can make.
4. The list of what is not ours in the images.

**Acceptance.**

- From 0.1, 0.2 and 0.3, every table keeps its rows and every answer is the same.
- An attack that had begun is detected once, with what arrived before the upgrade and what arrives after it.
- The token of the machines, the secrets that are encrypted and the files of the archive of each version still work.
- The tests fail when a version is published without its database, its notes, or with two numbers.
- No gate drops.

**Not in S44.** Images that are built beforehand and signed, which need a workflow, and going back to a version without its copy.

## S45 — Copies that somebody tried to bring back

**Depends on.** S43 for the installation, S19 for the days of the events, S46 for the page that says what is wrong, and S22 for what a folder that is not mounted looks like ([decisions/S45.md](decisions/S45.md)).

**Owns.** `deploy/backup.sh`; the commands `backup` and `restore` of `deploy/ambar`; migration 027; `docs/decisions/S45.md`; and §8.18 of the architecture.

**Goal.** The machine breaks and on the same day everything is in another one, and nobody finds out on that day that the copies were not good.

**Build.**

1. A copy of everything each night, of one moment, in which a day of events is written once.
2. Each one brought back in a database that goes away, with the same steps that bring it back when it is needed.
3. How it went, on the page of Health, in the metrics and in an alert.
4. One command that takes a copy and one that brings it back, in the same machine or in a new one.
5. A copy before each version that changes the database.

**Acceptance.**

- A copy that is brought back in an empty database has the same rows, one by one, in every table, and the same indexes and constraints.
- A day of events that changed in any way is written again, and one that did not is not.
- Each failure is provoked and the page says which one it is: a folder that cannot be written, a disk that is not mounted, a file that changed by itself, and a copy that comes back with less than it had.
- No copy loses a file that it needs when the old ones leave, and the last good one never leaves.
- With real containers, a copy goes to a machine where there was nothing, and the hosts go on trusting it.
- Without a good copy no version that changes the database is started, unless somebody says so.
- No gate drops.

**Not in S45.** Encrypting the copies, sending them somewhere by itself, and copies of each minute (WAL).

## S46 — How Ámbar itself is

**Depends on.** S12 for the pipeline, S14 for the monitors, S19 for the retention, S22, S34 and S17 for what else can fail, S11 for the answers to whoever sends, and S50 for the design ([decisions/S46.md](decisions/S46.md)). It is of phase 6, and comes before it because the pilot of phase 3 runs without anybody looking.

**Owns.** `status.ts` in `packages/shared/src/`; `health/`, `monitors/own-signs.ts`, `routes/status.ts`, `db/away.ts` and `failure-log.ts` in `packages/server/`; migration 026; `features/health/` in the dashboard; `docs/decisions/S46.md`; and §7.7 and §8.17 of the architecture.

**Goal.** Somebody who sees no alerts knows whether it is because nothing happens or because Ámbar is not looking.

**Build.**

1. A sample each minute of what comes in, how long it waits, how busy the pipeline is, the size of the database and the room of its disk.
2. A page that answers first whether it works, and says what to do when it does not.
3. The same in the menu, on the Overview while something is lost, and on a phone.
4. Four monitors: the disk, more than it can take, lines that nobody can read, and events that say another hour.
5. Metrics for Prometheus, behind a token of their own.

**Acceptance.**

- Each failure is provoked and Ámbar says it: a database that takes no alerts, a disk without room, senders that are told to wait, a log that changed, a body that is not what it says, a host with another time zone, hosts that went silent, and a connector, a destination and an archive that fail.
- When the disk will fill counts what the retention will take away.
- With the disk of a real database full, whoever sends is told to come back, no event is lost, and everything goes on by itself when there is room.
- There is one alert for each time that something goes wrong, also when the server starts again in the middle.
- The metrics have no name of a host nor of a person, and are there without the database.
- Every text in English and Spanish; the page works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S46.** The temperature or the load of the machine, which other programs measure; metrics of each host; backups (S45); and saying that the server is off, which only something outside of it can.

## S47 — How it is used, by people and by programs

**Depends on.** S43 for the installation, and every session with a page or an endpoint ([decisions/S47.md](decisions/S47.md)).

**Owns.** `docs/GUIDE.md` and `docs/GUIDE.es.md`; `docs/api/` and `docs/openapi.json`; `scripts/api-reference/`; `endpoints.ts` in `packages/shared/src/`; `packages/server/test/reference.test.ts` and `test/helpers/reference.ts`; and `docs/decisions/S47.md`.

**Goal.** Somebody who has just installed Ámbar knows what to do with it on the next morning, and somebody who writes a program knows what to ask without reading the code.

**Build.**

1. A guide by what has to be done, in English and Spanish, from the first alert made on purpose to what to do when something is not as expected.
2. A list of every endpoint: who can use it, what it takes and what it answers.
3. The reference made from that list and from the schemas, as OpenAPI 3.1 and as pages.
4. Every answer of every test held against it.

**Acceptance.**

- The reference has every route of the server, with its role, and a test fails when it is not the one of this version.
- No test gets an answer with something that the reference does not say, or without something that it says.
- No link of its pages leads nowhere.
- What the guide says that can be typed, works.
- No gate drops.

**Not in S47.** That a person who does not know Ámbar follows the guide alone, which needs that person, and keys for programs that are not accounts (S41).

## S48 — How many hosts, for how long

**Depends on.** S18 for the measurements of the store, S46 for what the server says of itself, and S14 for the token that each host has ([decisions/S48.md](decisions/S48.md)).

**Owns.** `scripts/soak.ts` and `scripts/soak/`; the sections of S48 in `docs/CAPACITY.md`; `FindInList.tsx` and `find-rows.ts` in `packages/web/src/`; and `docs/decisions/S48.md`.

**Goal.** Whoever is going to install Ámbar knows what machine to ask for, and it has been seen to hold twice what it was made for.

**Build.**

1. A program that sends a server what many hosts write, at the time that each line says, as their shipper does, and counts in the end that nothing is missing.
2. A table of hosts against processor, memory and disk, with what was measured and what was worked out from it.
3. What an organization of that size finds in its way in the dashboard: the tokens it can have, and one host among many.
4. Whether the server has to be several processes.

**Acceptance.**

- With twice the hosts of the target, every line that was sent is stored, and every attack has all of its alerts, although the server stops in the middle.
- The memory at the end is the one of the beginning, but for what the rules have to remember.
- An organization of a thousand hosts has a token for each one, and can see and revoke any of them.
- No gate drops.

**Not in S48.** The twenty-four hours of the roadmap in twenty-four hours, which need a machine that is only for that: a day of logs goes by in two hours here.

## S53 — The numbers of a month

**Depends on.** S19 for the days, S20b for the work that is done when one ends, and S48 for the size at which it matters ([decisions/S53.md](decisions/S53.md)).

**Owns.** `packages/server/src/db/day-counts.ts` and `event-totals.ts`; migration 032; `packages/server/test/db/day-counts.test.ts`; and `docs/decisions/S53.md`.

**Goal.** The Overview of thirty days answers in less than a second with many hosts, and says the same.

**Build.**

1. How many events each day that ended has, in each five minutes, from each address and of each user, counted once.
2. The numbers of the Overview and of the report of a week from them, and from the events of the days that are not whole.
3. The count of a day taken away by whatever changes its events, and made again.

**Acceptance.**

- For any range, step and clock the numbers are those that reading every event gives.
- Events that come while a day is counted, before or after, are never left out.
- The Overview of thirty days takes less than a second where it took four.
- Storing events is no slower.
- No gate drops.

## S54 — What the first use found

**Depends on.** Everything that has a page, S33 for the cases and S34 for the notifications ([decisions/S54.md](decisions/S54.md)).

**Owns.** Migration 033; `packages/shared/src/own-titles.ts` and `in-short.ts`; `packages/server/src/db/demo.ts`; `BringAlertsDrawer.tsx` and `ToCaseDrawer.tsx` in the dashboard; and `docs/decisions/S54.md`. It changes something in nearly every page.

**Goal.** Somebody who never saw a SIEM knows what to look at first, what happened and what to do, and the dashboard says nothing that is not so.

**Build.**

1. What somebody decides about an alert is kept when they decide it, and an attack is offered a case.
2. The address of whoever attacks, in the alert, in its filter, in the risk, in the case and in the reports, also when it is our machine that connects.
3. What happened in a sentence with the names of the events, titles in Spanish for the rules of Ámbar, and what each rule alerts of under its title.
4. Nothing is said to be on, ready or done until it is seen to work: a destination, a host, a step.
5. Cases that can be filled from both sides, and one that was opened by mistake.
6. The report of the week that says something, and what an exception does not know.
7. What the review of the documents left in the code: the demo that begins again, a burst of Windows, the helps of the command line and the Compose file.

**Acceptance.**

- Each stumble of the first use has a test that fails with the version of before, or a decision that says why it stays.
- In the worst attack of the demo, the filter of Alerts finds the address of whoever is behind it, and the case and its report name it.
- The same events give the same alerts as before, with more names.
- A host that was added before goes on working.
- No gate drops.

**Not in S54.** The test with people who have not seen it, which is better done after this.

## S55 — When an alert counts, and what a page shows

**Depends on.** S27, S28 and S33, whose review left this for later ([decisions/cases-review.md](decisions/cases-review.md#left-open), [decisions/S55.md](decisions/S55.md)).

**Owns.** Migration 035; `packages/server/src/db/alert-time.ts` and `alert-names.ts`; `packages/web/src/lib/hidden-characters.ts` and `features/alerts/AlertWhen.tsx`; and `docs/decisions/S55.md`.

**Goal.** Nothing that Ámbar found is missing from where somebody looks for it, and nothing that a page shows is something else than what it looks like.

**Build.**

1. When the rule of an alert matched for the last time, by the clock of the server, and the lists and the risk by it.
2. A case that stays open while something in it was not read.
3. The mark of an event is the one that says most of all that the lists have, also when a list came later.
4. The characters that are not seen, written out in every page.
5. The accounts that exist before the invented ones in an alert of many names.

**Acceptance.**

- An alert whose events say last month is at the top of the last day, says both times and gives its points.
- An upgrade moves no alert, and the same events give the same alerts.
- What is written out in a page is sent as it was.
- With more than a hundred names in an alert, a known one is among them, whatever its place.
- No gate drops.

**Not in S55.** The three things of that review about lines that do not arrive.

## S56 — Who is still signed in, and what leaves

**Depends on.** S32, S34, S36, S37, S40 and S41, whose two reviews left this for later ([decisions/sign-in-review.md](decisions/sign-in-review.md#for-david-to-decide), [decisions/outgoing-review.md](decisions/outgoing-review.md#for-david-to-decide), [decisions/S56.md](decisions/S56.md)).

**Owns.** `packages/server/src/auth/streams.ts` and the second factor in `auth/accounts.ts`; `notify/text.ts`, `notify/content.ts` and `notify/deliver.ts`; `summary/labels.ts` and `facts.ts`; and `docs/decisions/S56.md`.

**Goal.** What THREAT_MODEL.md promises of whoever knows a password is so, and nothing that somebody else named keeps a message from arriving or does something where it is read.

**Build.**

1. A right code takes one wrong code off the count, and another password all of them.
2. A live stream that ends with its session, whatever the process that ended it.
3. A secret of before that somebody left in the configuration, in the log and in Health.
4. The facts without names for a webhook that refused them, and names that Telegram takes for names.
5. How much of what people wrote is hidden from the AI, and everybody with an account by their whole name.
6. A warning when the address that somebody asks to block is one that the team signs in from.

**Acceptance.**

- A year of trying codes has less than one chance in a hundred, also when the owner signs in every few hours.
- A session that `npm run accounts` ended sees no alert after a minute.
- A name written to be refused, or to be pressed, is neither.
- No gate drops.

**Not in S56.** Another signing key for an action or a destination, and checking the address when the connection is made.

## S57 — What a rule says, as its author wrote it

**Depends on.** S24, S25 and S30, whose reviews left this for later ([decisions/second-engine-review.md](decisions/second-engine-review.md#left-open), [decisions/S25-S30-review.md](decisions/S25-S30-review.md), [decisions/S57.md](decisions/S57.md)).

**Owns.** `packages/server/src/detection/rules/yaml.ts`, `correlation/state.ts`, `sigma/compile.ts` and `sigma/modifiers.ts`; and `docs/decisions/S57.md`.

**Goal.** A rule finds what whoever wrote it meant, also where the specification, pySigma and Ámbar did not say the same, and nobody can write so many rules that the server stops.

**Build.**

1. `generate` beside `correlation`, where the specification has it.
2. A number with zeros in front as the text that was written.
3. `null` apart from the empty text in a rule that asks for both.
4. A step of a sequence is another event than the one before, and the event that raised an alert is not the beginning of the next one.
5. An address alone in `cidr`, and a network of IPv4 that is written as IPv6.
6. A limit for the texts of all the rules of the dashboard, and for what is kept of them in a day.
7. The names of the taxonomy that a FortiGate and Microsoft Defender have something for.

**Acceptance.**

- The rules that come with Ámbar give the same alerts for the same events, but for the one that tells `null` and the empty text apart.
- What a correlation finds does not depend on the names of the files of its rules.
- No gate drops.

**Not in S57.** A chain whose outer correlation groups by a field that the inner one does not have, and compiling only the rule that changed.

## S58 — What stops without a word

**Depends on.** S43, S45 and S46, whose review left this for later ([decisions/operations-review.md](decisions/operations-review.md#left-open), [decisions/S58.md](decisions/S58.md)).

**Owns.** `packages/server/src/health/rounds.ts` and `certificate.ts`, `monitors/own-signs.ts`, `db/migrate.ts`; `deploy/backup.sh` and `deploy/ambar`; and `docs/decisions/S58.md`.

**Goal.** What an installation needs to go on, its copies, its certificate and the work that it does by itself, does not stop without somebody being told.

**Build.**

1. The trial of a copy in the room that there is, and the days that did not fit, the nights after.
2. The certificate that is about to end, in Health, in the metrics and as an alert.
3. The work of the server that has not ended a round for five minutes.
4. An alert for a connector that cannot read.
5. A version that does not start on the database of a newer one, in production.
6. How to begin the copies in another disk, the settings of before the first `restore`, and `check` when the last copy is not good.

**Acceptance.**

- With little room in the disk, no copy is said to be bad for that alone, and every day of events comes back in the nights after.
- Of a certificate that nobody renewed there is an alert before it ends.
- With a lock that nobody lets go of, the page says which work stopped.
- No gate drops.

**Not in S58.** Fewer capabilities for the image of PostgreSQL, the images named by their sum, and the memory in the long run.

## S59 — The lines that nobody could read

**Depends on.** S11, S14 and S46. The review of the cases left it for later ([decisions/cases-review.md](decisions/cases-review.md#left-open), [decisions/S59.md](decisions/S59.md)).

**Owns.** `packages/server/src/pipeline/unread.ts` and `db/unread-lines.ts`, migration 036; `packages/shared/src/refusals.ts`; `features/hosts/` and `lib/refusal.ts` in `packages/web/src/`; and `docs/decisions/S59.md`.

**Goal.** Somebody can see what a machine sent that no rule looked at, and why.

**Build.**

1. Of the lines that a machine sends and that are no event, for each log and each reason, how many there were and some of them as they came.
2. They are on the page of the host, and the alert of a host whose lines cannot be read and the page of Health lead there.
3. Each reason in the language of whoever reads, there and wherever a page says one.

**Acceptance.**

- A line that is refused is on the page of its host as it was written, and as text.
- What is kept does not grow with how many lines somebody sends.
- To take in a call takes as long as before.
- No gate drops.

**Not in S59.** An alert for one line alone, and the lines that never reach the server.

## S60 — The rule that a guide was read with

**Depends on.** S31 and the review of the guides ([decisions/guides-review.md](decisions/guides-review.md#left-open), [decisions/S60.md](decisions/S60.md)).

**Owns.** `packages/server/src/content/read-with.ts` and `cli/read.ts`, `detection/rules/facts.ts`; `content/read-with.json` and `content/centinela/`; and `docs/decisions/S60.md`.

**Goal.** The dashboard says that a guide may no longer be right when that is so, and only then.

**Build.**

1. A mark for each guide, of what its rule looked for when somebody read them together.
2. The notice of the guide by that mark, and a command that says which ones there are to read and writes down the ones that were.
3. The guides of Ámbar's own rules read next to their rule, which the review had left out.

**Acceptance.**

- A rule that changes only its date, its title or its references gives no notice, and one that looks for something else does, whatever date it says.
- Each guide has a mark, and no mark is of a guide that is not there.
- No gate drops.

**Not in S60.** Writing the guides again, and a guide for the three rules that have none.

## S61 — What the reviews said that could be better

**Depends on.** S27, S33 and S40, and the reviews of the cases and of the sign-in ([decisions/cases-review.md](decisions/cases-review.md#what-could-be-better), [decisions/S61.md](decisions/S61.md)).

**Owns.** `features/threats/MostFound.tsx` and `found.ts` in `packages/web/src/`, and `docs/decisions/S61.md`. The rest are small changes in what other sessions own.

**Goal.** What was not an error, and got in the way of who works with Ámbar all day.

**Build.**

1. Which entries of a list of threats are in most events, on the page of the list.
2. The dates and the links of a list that are not what they seem.
3. The focus of the keyboard, which was lost after nearly everything that somebody does.
4. The log of nginx, without the code with which a provider sends the browser back.

**Acceptance.**

- The page of a list that finds too much says which of its entries does it, with its events a click away.
- A case is commented, taken, closed and opened again with the keyboard alone, and each thing goes on from where the one before ended.
- No gate drops.

**Not in S61.** What the page of the risk takes with 20,000 open alerts.

## S62 — Whoever tries one user after another

**Depends on.** S2 and S13, whose correlations it extends, and S60, by which the guides of the rules are marked ([decisions/S62.md](decisions/S62.md)).

**Owns.** `rules/centinela/linux/ssh_unknown_user.yml`, `rules/correlation/ssh_password_spraying*.yml` and `win_password_spraying.yml` with their guides in `content/centinela/`, and `docs/decisions/S62.md`.

**Goal.** Somebody who tries one user after another is seen: over SSH, whatever the server asks for, and in Windows.

**Build.**

1. What a server that only takes keys writes of a name that it does not have, counted with the failed passwords.
2. The entry over SSH that follows a slow spraying, which raised nothing.
3. The spraying in Windows, which only had the brute force, and the entries that are not of anybody.
4. The check of the user's guide, which raised nothing with such a server.
5. A correlation that takes one rule more goes on with what it had counted, so that an upgrade in the middle of an attack loses nothing.

**Acceptance.**

- The lines of a real OpenSSH that only takes keys raise the alert from the tenth name, from inside of the network and not from the Internet.
- A server that takes passwords raises the same alerts as before, though it writes both lines.
- Ten Windows accounts, one a minute, raise an alert.
- The three rules have their guide in both languages, read next to them.
- No gate drops.

**Not in S62.** Many tries with one name that exists, against a server that only takes keys, and a spraying by Kerberos.

## S63 — The accounts of the whole organization

**Depends on.** S13, whose table of Windows events it extends, S17, S24, S54 and S62 ([decisions/S63.md](decisions/S63.md)).

**Owns.** `packages/server/src/parsers/windows/security.ts`, `rules/centinela/windows/win_kerberos_*.yml`, `win_ntlm_failure.yml` and `win_logon_failure_*.yml`, `rules/correlation/win_kerberos_*.yml`, `win_password_spraying*.yml` and `m365_password_spraying.yml`, and `rules/centinela/m365/m365_password_failure.yml`, with their guides in `content/centinela/`, and `docs/decisions/S63.md`.

**Goal.** Somebody who tries the accounts of an organization is seen where the passwords are checked: on the domain controller and in Microsoft 365.

**Build.**

1. The events 4768, 4769, 4771 and 4776 of a domain controller, with who, from where and how it ended.
2. The spraying by Kerberos, by NTLM and from a program of the machine itself, from the fifth account.
3. The brute force against one account by Kerberos, and the entry after it.
4. The spraying of Microsoft 365.
5. What to ask Windows to write down, as the last step of adding one.
6. Correlations in which the capitals of a value do not make another one.

**Acceptance.**

- The seven accounts and the nine of two public captures of a spraying each raise an alert.
- Thirty people who mistype at their own machines when the day begins raise none.
- Whoever works on the machine that a password is guessed from does not raise the entry after it.
- Twenty people of an office who begin their day in Microsoft 365, with a second factor to give each, raise none.
- A brute force is one, however whoever does it writes the name of the account.
- The ten rules have their guide in both languages, read next to them.
- No gate drops.

**Not in S63.** A spraying of Microsoft 365 from many addresses, and trying any of it on a domain controller of our own.

## S64 — Who comes in by the firewall

**Depends on.** S16, whose parser of the FortiGate it extends, S24, S27 for the lists of threats, S54 and S63 ([decisions/S64.md](decisions/S64.md)).

**Owns.** `packages/server/src/parsers/fortigate/`, `rules/centinela/fortigate/`, `rules/correlation/vpn_*.yml` and `firewall_*.yml` with their guides in `content/centinela/`, and `docs/decisions/S64.md`.

**Goal.** Somebody who tries passwords on the VPN or on the administration of a firewall is seen, and so is whoever gets in.

**Build.**

1. The person of an IPsec tunnel, the sign-ins that a FortiGate stops taking, the ones that go through it and the configuration that goes out of it.
2. The VPN: many accounts from one address, many accounts from many, one account from anywhere, and who gets in after each.
3. The administration: the brute force, the entry after it, and an administrator who comes from the Internet.
4. The configuration of the firewall that somebody takes.
5. What the page of an alert says of each.

**Acceptance.**

- Tries at the pace that a FortiGate lets by default raise their alert, in the VPN and in the administration, also with a block of ten minutes.
- What the attacks of 2025 and 2026 left, as it was published, raises three alerts.
- The morning of an office that works from home, two offices whose tunnel goes up and down, and a FortiAnalyzer with an old password raise none.
- An address of a list of threats that gets into the VPN is an entry like any other.
- The thirteen rules have their guide in both languages, read next to them.
- No gate drops.

**Not in S64.** Any other firewall, a VPN that is not of the firewall, and trying it with a real one.

## S65 — The firewall, connected from the dashboard

**Depends on.** S16, whose collector it runs, S14 and S54 for the page of the hosts, S43 for the installation, S46 and S58 for what stops, and S64, whose rules need it ([decisions/S65.md](decisions/S65.md)).

**Owns.** `packages/shared/src/devices.ts`; `packages/collector/src/managed.ts`; `db/devices.ts`, `routes/devices.ts`, `health/collector.ts` and migration 037 in the server; `AddDevice.tsx`, `DeviceFields.tsx`, `DeviceSection.tsx`, `InstallSteps.tsx`, `device-commands.ts` and `device-draft.ts` in `packages/web/src/features/hosts/`; the service `syslog` of `deploy/`; and `docs/decisions/S65.md`.

**Goal.** Whoever looks after a small organization connects its firewall in five minutes, without writing a configuration, and knows when it stops.

**Build.**

1. The devices that send syslog, with their address and what they are, and the collector that asks for them.
2. One host for each address, whatever name the messages give.
3. `./deploy/ambar syslog on` and `off`.
4. Adding one from the dashboard, what to write in it, and whether its first messages are here.
5. Who else sends, for whoever wrote the address that was not.
6. The collector that does not work, in the page of Health and as an alert.

**Acceptance.**

- A firewall that is added in the dashboard, with no other file, raises the alert of a VPN whose accounts somebody tries; one that is taken out is not listened to.
- What the devices send while the server is stopped arrives when it is back.
- With the token of the collector nothing can be written but events of the devices that there are.
- One device that writes without end does not use the limits of another.
- The dashboard answers after the server gets another address.
- The form and its steps have no accessibility violations, and are in both languages and on a phone.
- No gate drops.

**Not in S65.** TLS in this collector, rules for any other firewall, and trying it with a real FortiGate.

## S66 — Whoever takes a MikroTik

**Depends on.** S16 and S65, whose collector brings it, and S64, whose correlations it extends ([decisions/S66.md](decisions/S66.md)).

**Owns.** `packages/server/src/parsers/mikrotik/`, `rules/centinela/mikrotik/` and `rules/correlation/mikrotik_*.yml` with their guides in `content/centinela/`, migration 038, and `docs/decisions/S66.md`.

**Goal.** Somebody who tries passwords on a MikroTik is seen, and so is whoever gets in without one, and what they leave to come back.

**Build.**

1. The log of RouterOS, as it comes and as BSD syslog: who signs in, who opens the VPN, what is changed and by whom, and what its firewall writes down.
2. A message without a priority, from an address that is one device.
3. The brute force and the entry after it, and the administrator who comes from the Internet.
4. The attack of September 2026 against its SSH, the try and what it gets.
5. The account, the task, the proxy or VPN, the DNS and the change of the logging that somebody leaves in it, and what RouterOS finds in itself.
6. A MikroTik among the devices that are added from the dashboard, with the commands of its terminal.

**Acceptance.**

- What the attacks of 2018 and 2026 left, as it was published, raises three and four alerts.
- The day of whoever manages the router, connecting it to Ámbar as the panel says, and three hundred customers of a provider who mistype raise none.
- An address that somebody writes in a name is not taken for theirs.
- One that is added in the dashboard is seen as it comes, with no other setting.
- The fifteen rules have their guide in both languages, read next to them.
- The numbers of the documents are the ones of the rules that load.
- No gate drops.

**Not in S66.** Its CEF, a copy of the traffic that is sent elsewhere, and trying it with a real one.

## S67 — Whoever leaves

**Depends on.** S14 and S54, whose hosts it takes out, and S65, whose devices leave in the same way ([decisions/S67.md](decisions/S67.md)).

**Owns.** `packages/shared/src/hosts.ts`, `packages/server/src/db/hosts.ts` and `routes/hosts.ts`, `packages/web/src/features/hosts/`, migration 039, `docs/PILOT.md` and its Spanish, and `docs/decisions/S67.md`.

**Goal.** A machine that is not there any more is out of the list with one button, and whoever tried Ámbar can remove all of it.

**Build.**

1. A host is retired: its keys are revoked, nobody is told that it is silent, and what it sent stays.
2. What else could still send in its name, told to whoever retires it.
3. What to delete in a Linux and in a Windows, and what to write in a FortiGate, a MikroTik or an rsyslog.
4. One that comes back by itself, and one that is added again.
5. How to remove the whole installation, in the order that helps.
6. A page for whoever wants to try Ámbar for two weeks in a real network, and a form to tell how it went.

**Acceptance.**

- The key of a retired host is not valid a moment later, and no alert says that it went silent.
- Its events and its alerts are the same before and after.
- What the steps to install leave in a machine is what the commands take out, on a real service.
- One that is added again is waited for, whatever it had sent before.
- Installing, upgrading and removing with real containers leaves no container, network nor volume.
- Every link of the documents to another part of the repository goes somewhere.
- Every text in English and Spanish; the panel works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S67.** Deleting what a machine sent, and removing it from a distance.

## S68 — The web log that each one has

**Depends on.** S1 and S14, whose logs of nginx and Apache these are, and S67, whose panel of a host it adds to ([decisions/S68.md](decisions/S68.md)).

**Owns.** `packages/server/src/parsers/web/`, `packages/server/src/shippers/fluent-bit.ts`, `packages/web/src/features/hosts/`, and `docs/decisions/S68.md`.

**Goal.** Whoever has a web server sees what it writes, whichever it is and wherever its log is. If nothing of it comes, they are told.

**Build.**

1. Where each web log is, asked when a host is added, and every site of the usual folders without being asked.
2. The two other formats of Apache, and the two of Nginx Proxy Manager.
3. Caddy and Traefik, with what makes them write their log.
4. A line that whoever attacks makes too long, or writes to look like another one, read and not refused.
5. The logs that were chosen for a host and of which nothing has ever come, on the page of the hosts.
6. What the web servers write when another one stands in front, in the guide.

**Acceptance.**

- What nginx, Apache, Caddy and Traefik wrote for the same thirty requests, some of them hostile, is read whole.
- The same attack raises the same alerts through any of them.
- A request with a header of 600,000 quotes is there, with its address and who asked.
- No quote, backslash or bracket that a client writes moves the parts of a line, in any format.
- A path that would be something else in the configuration of Fluent Bit is refused.
- A host that sends its journal and not its web log says so.
- Every text in English and Spanish; the panel works with a keyboard, with a screen reader and on a phone.
- No gate drops.

**Not in S68.** IIS, HAProxy and the logs that a container writes to its console.

## S69 — Nothing hides beside something long

**Depends on.** S11, whose limits of a request these are, S14b and S54, whose configuration of Fluent Bit it changes, and S68, which found how long a line can be ([decisions/S69.md](decisions/S69.md)).

**Owns.** `packages/server/src/ingest/`, `packages/server/src/parsers/json-line.ts`, `packages/server/src/parsers/windows/index.ts`, `packages/server/src/shippers/fluent-bit.ts`, `packages/server/migrations/040_long-words.sql`, `packages/web/nginx/`, and `docs/decisions/S69.md`.

**Goal.** Whoever is watched does not decide what is read, neither of what they do nor of what others do in the same second.

**Build.**

1. The body of a delivery read line by line as it comes, and nothing of it refused for being long. What does not fit is counted and told.
2. A bound for what all the deliveries in progress hold together, and the ones of each token.
3. The nginx of the dashboard's image, which refused them before anybody read them.
4. An entry of the journal cut before it is sent, with who wrote it.
5. An event of Windows or of Microsoft 365 that somebody made longer than a line, read as any other.
6. A bound for all the fields of an event together, now that its line does not give one.
7. An alert that is stored however long the name of what it is about is, and the words of a long text in the time of the others.

**Acceptance.**

- With a real Fluent Bit, a real Caddy and a real journald: what happened beside three requests with a megabyte of a header, or beside an entry of 32 MB of any user, arrives.
- A command of Windows with 5,500 letters that are not of English, 17,000 quotes, or as many letters as Windows takes, raises the alerts that it raises without them.
- Ten gigabytes of zeros in ten megabytes are read up to where somebody decided, and the line before them is stored.
- Sixteen deliveries at once cannot take more memory than before, but for a fifth.
- An event with a megabyte of different words is stored and evaluated, and keeps no more text than one could before.
- An event with 8,192 letters together takes about what one with 8,192 letters in words does.
- No gate drops.

**Not in S69.** What a rule looks for after the first 8,192 characters of a field (S13-08).

## S70 — A long text is read whole

**Depends on.** S13 and S30, whose limit of a field it changes, and S69, whose limit of an event it keeps ([decisions/S70.md](decisions/S70.md)).

**Owns.** `packages/server/src/parsers/common.ts`, `packages/server/src/detection/event-view.ts`, `packages/web/src/features/events/EventDrawer.tsx`, `rules/centinela/web/`, and `docs/decisions/S70.md`.

**Goal.** Nobody hides what they do behind letters, and who tries is seen for that.

**Build.**

1. A field stored and looked at up to 32,767 characters, which is what Windows takes in a command.
2. The words that a rule looks for in the whole line, looked for in the fields too when only the beginning of the line is kept.
3. The mark of an event that is not whole, in any event where something was cut, and the page of the event saying so.
4. A rule for a web request that was not read whole, with its playbook in both languages.

**Acceptance.**

- A command with 20,000 letters, spaces, quotes or `é` before what a rule looks for raises the alert that it raises without them, through both parsers of Windows and in what asks for something by a web log.
- An SQL injection at the end of an address of 8,130 letters, which is what nginx takes, raises the alert that it raises alone.
- Every sample file of SigmaHQ in the repository passes.
- An event keeps no more text than before S70 in all its fields together, and an ordinary event costs the same.
- A request to Caddy with 40,000 characters before the attack raises the alert of what was not read.
- The page of an event with a script of 20,000 characters is read with a keyboard, with a screen reader and on a phone.
- No gate drops.

## S71 — The other browsers

**Depends on.** S50, whose design it looks at, S54, whose reports it prints, and S67, whose drawer of a host it changes ([decisions/S71.md](decisions/S71.md)).

**Owns.** `packages/web/src/lib/keep-focus.ts`, `packages/web/src/components/ui/`, `packages/web/src/pages/IngestPage.tsx`, `packages/web/src/features/reports/Sheet.tsx`, and `docs/decisions/S71.md`.

**Goal.** Whoever opens the dashboard does so in the browser that they have, with a mouse, with a keyboard or with their voice.

**Build.**

1. Every page, and the work of a person from the beginning to the end, in Firefox and in the engine of Safari.
2. The name of each button with what is written on it, and its size.
3. The focus in the place where one was, when what had it is gone.
4. The upload of a file, without a machine and an hour that nobody wrote.
5. The two reports on paper, from any browser.

**Acceptance.**

- No page and no drawer has a violation of WCAG 2.2 A or AA in either browser, contrast and sizes included.
- No button that is pressed with the keyboard leaves the focus nowhere.
- The log of a web server is not sent without the machine that it is of.
- No heading of a report is the last thing of a page in Firefox, nor in Chromium.
- Every text in English and Spanish.
- No gate drops.

**Not in S71.** Safari itself, and Firefox on a phone.

## S72 — The logs that one already has

**Depends on.** S1, whose upload it uses, S50, whose page it changes, and S71 ([decisions/S72.md](decisions/S72.md)).

**Owns.** `packages/server/src/ingest/recognize.ts`, `packages/web/src/features/ingest/`, `packages/web/src/pages/IngestPage.tsx`, and `docs/decisions/S72.md`.

**Goal.** Whoever has the logs of a machine sees what Ámbar finds in them, without installing anything on it and without knowing what they are called here.

**Build.**

1. As many files as somebody chooses or drops, of any size, compressed or not, sent in pieces of whole lines.
2. Which log each one is, said by the parsers from its first lines.
3. The oldest first, because the rules look at what happened in order.
4. How far it is, a way to stop it, and to go on from there.
5. From when to when it was, and the way to its alerts and its events.

**Acceptance.**

- The samples that real servers wrote, and every file of the demonstration, are recognized; a letter, a table and other JSON are not.
- A file of 57 MB that is stopped halfway and goes on leaves in the database as many events as it has lines.
- Nothing is sent twice when a piece fails, and the number of a refused line is the one that it has in the file.
- The page works in Firefox and in the engine of Safari, without a violation of WCAG 2.2 A or AA.
- Every text in English and Spanish.
- No gate drops.

**Not in S72.** The `.evtx` files of Windows, and the export of Microsoft 365.

## S73 — The files that are not lines

**Depends on.** S13, whose parser takes the events of Windows, S17, which takes the ones of Microsoft 365, and S72, whose page it completes ([decisions/S73.md](decisions/S73.md)).

**Owns.** `packages/web/src/features/ingest/evtx/`, `packages/web/src/features/ingest/table.ts`, `packages/web/test/evtx/`, and `docs/decisions/S73.md`.

**Goal.** Whoever has the event log of a Windows, or what Microsoft 365 exports, drops it on the page as it is.

**Build.**

1. A reader of `.evtx` in the browser, with no library, which sends each event as the JSON that the parser of Windows takes.
2. The records of the table that Purview or PowerShell exports.
3. Where to find them, for each system.
4. What came out of trying it with the logs of 278 attacks.

**Acceptance.**

- The logs with which SigmaHQ tests its rules give the same events as the JSON that it keeps beside them, and each one raises the alert of its rule.
- The events of the 278 logs are the ones that another reader finds, and the matches of the rules are the ones that another engine finds, or somebody can say why not.
- A file that is broken or made to do harm costs at most its own events, and the result says how many.
- A hundred files fit in the page.
- Every text in English and Spanish.
- No gate drops.

**Not in S73.** The network connections of the Security log, and PowerShell's older log.

## S74 — Nothing stops it for good

**Depends on.** S59, where the lines that are no event are kept, and S68, where one of them stopped the server ([decisions/S74.md](decisions/S74.md)).

**Owns.** `packages/server/src/watch/`, `packages/server/src/db/set-aside.ts`, `packages/server/migrations/041_set-aside.sql`, `packages/server/test/watch/`, `packages/server/test/parsers/deformed.ts`, `scripts/fuzz.ts`, and `docs/decisions/S74.md`.

**Goal.** One line, or one event, does not stop Ámbar for more than a minute, and never twice.

**Build.**

1. A thread that looks at whether the server goes on, and ends it when it does not.
2. What it had in its hands is written down, and the server that starts does not take it again.
3. An alert, and what the Health page says of it.
4. Lines changed at random for every parser, in the tests and for as long as somebody wants.

**Acceptance.**

- A server that is stuck in a line ends, and the one that starts stores the rest of the same delivery.
- One that is stuck in an event ends, and the one that starts looks at the others and not at that one.
- Three of one log in an hour close that log, and no other.
- It costs less than one part in fifty of what the server does.
- The fault of S68-R01 is found by the lines changed at random.
- Every text in English and Spanish.
- No gate drops.

**Not in S74.** A server that falls because it has no memory left, and the collector of syslog.

## S75 — The rules of the web, on what a web server writes

**Depends on.** S1, which reads the logs of the web servers, and S25, where a rule and a log can have two names for one thing ([decisions/S75.md](decisions/S75.md)).

**Owns.** `packages/server/src/parsers/web/address.ts`, what is of web servers in `packages/server/src/detection/mapping.ts`, `packages/server/test/samples/web-lines.ts`, `packages/server/test/detection/web-rules.test.ts`, and `docs/decisions/S75.md`.

**Goal.** Every rule for a web server sees what it looks for in the log of a real one, however it is written.

**Build.**

1. `cs-uri-query` is for the rules what comes after the `?` and also the whole address.
2. An address is looked at as it came and as a server reads it, also the one of a FortiGate.
3. The test events of every guide of these rules, written as each server writes them.
4. A line that rsyslog folded counts for what it says.

**Acceptance.**

- Each rule for a web server matches the lines of what it looks for, in the four logs, or the test says what those logs do not have.
- None matches the examples that its guide leaves out.
- Each attack is seen in eight other ways of asking for the same.
- 24 wrong passwords that rsyslog folded in eight lines raise the alert of a brute force.
- No gate drops.

**Not in S75.** The error logs, and an injection with a method that is not GET.

## S76 — The rules of Windows and Linux, on what comes from one

**Depends on.** S13 and S15, which read Windows and the journal, and S75, which tried the rules of the web in this way ([decisions/S76.md](decisions/S76.md)).

**Owns.** `packages/server/test/samples/guide-events.ts`, `windows-lines.ts` and `linux-lines.ts` beside it, `packages/server/test/detection/system-rules.test.ts`, what it needs in `packages/server/src/parsers/windows` and `packages/server/src/detection`, and `docs/decisions/S76.md`.

**Goal.** Every rule for Windows and for Linux sees what it looks for in an event as it comes.

**Build.**

1. The test events of every guide of these rules, written as Fluent Bit, a file of events, auth.log, the journal, the collector and Sysmon for Linux have them.
2. The logs of Windows by the names that Windows gives them.
3. What a rule asks for and no field had: the level, the keywords, the text, and what sudo calls its own parts.

**Acceptance.**

- Each rule with a guide matches the lines of what it looks for, however they come, or the test says what they do not have.
- None matches what its guide leaves out.
- No gate drops.

**Not in S76.** Ámbar's own rules, and logs that the panel does not offer.

## S77 — The same attack, with another method or behind a long line

**Depends on.** S70, which made the fields long enough, and S75, where a rule looks at an address in every way that a server reads it ([decisions/S77.md](decisions/S77.md)).

**Owns.** What is of the method in `packages/server/src/detection/mapping.ts` and `why.ts`, the whole line in `packages/server/src/parsers/common.ts`, `packages/server/test/parsers/long-text.test.ts`, and `docs/decisions/S77.md`.

**Goal.** Two ways to pass unseen that cost nothing to whoever uses them are closed.

**Build.**

1. A request that asks for something in its address counts as a `GET` for a rule, whatever its method.
2. The reason of an alert says the method that there was.
3. A line of text longer than its message is a field.

**Acceptance.**

- Each rule that asks for a `GET` sees its attack with six other methods.
- A command behind 9,000 characters raises its alert from auth.log, the journal and the collector.
- What a site asks for each day raises nothing with `POST` nor `HEAD`.
- No gate drops.

**Not in S77.** What is in the body of a request.

## S78 — What gets in the way on the first day

**Depends on.** S54 and S67, which give the steps of each machine, S65, which has the collector, and the review of both ([decisions/S78.md](decisions/S78.md)).

**Owns.** `deploy/`, what is of the steps in `packages/shared/src/hosts.ts`, `packages/server/src/shippers/fluent-bit.ts`, `packages/collector/src/managed.ts`, `packages/web/src/features/hosts/`, and `docs/decisions/S78.md`.

**Goal.** Whoever installs Ámbar with the guide and nothing else is not stopped by it, and it does not change what they had.

**Build.**

1. The images are built again only when the code of the folder is another one.
2. A service, a file and a folder that are only of Ámbar in each machine.
3. The panel says which device cannot be heard and which address is Docker's.
4. A log or a folder that is not there does not stop the others nor fill the log with errors.
5. What stays in a Windows, and how to turn it off.

**Acceptance.**

- A setting is changed and syslog is turned on without a way out to the Internet.
- Another Fluent Bit goes on through the steps and through the ones that take Ámbar out, and its files are the same.
- A machine that was connected with 0.4.3 sends each thing once after it is added again.

**Not in S78.** Anything new.

## S79 — What the two reviews left to decide

**Depends on.** S74, S75 and S77, and the two reviews that came before the next version ([decisions/before-next-review.md](decisions/before-next-review.md), [decisions/promises-review.md](decisions/promises-review.md), [decisions/S79.md](decisions/S79.md)).

**Owns.** `packages/server/src/detection/why.ts`, `packages/server/src/parsers/web/address.ts`, the turn of `packages/server/src/pipeline/orchestrator.ts`, `rules/centinela/web/web_sql_injection_probe.yml`, `rules/centinela/linux/user_added_to_adm_group.yml` with their guides, and `docs/decisions/S79.md`.

**Goal.** Nothing that the reviews left open waits for the version, and what stays as it is says so.

**Build.**

1. The page of an alert says when it shows how the server reads an address, and not what is in the log.
2. A rule for what is asked before an SQL injection.
3. The group that reads the logs is not one of the privileged ones.
4. A quote that nginx or Apache wrote in their own way is read as it was sent.
5. The rest of the server has its turn while the rules go over many events.
6. Whoever writes an exception says whether what it closes was a false alarm or something normal.

**Acceptance.**

- In every attack of the guides, written in thirty ways, what the page shows without saying that it is a reading is in the log.
- Of a public log of three scanners, every address that asks something to a database is seen, and none of two public sites is.
- Installing a package raises no high alert.

**Not in S79.** Many accounts of a VPN tried one by one in a MikroTik.

## S80 — The logs that one already has, beside the live ones

**Depends on.** S12, which puts what arrives in order, S72 and S73, which let anybody upload the logs of a machine, and the review of both ([decisions/before-next-review.md](decisions/before-next-review.md), [decisions/S80.md](decisions/S80.md)).

**Owns.** `packages/server/src/detection/correlation/beside.ts`, `packages/server/src/pipeline/{same-run,same-event}.ts`, `packages/server/src/db/events-stored.ts`, what is of an upload in `packages/server/src/pipeline/orchestrator.ts` and in `packages/web/src/features/ingest/`, and `docs/decisions/S80.md`.

**Goal.** Whoever uploads old logs gets what they say, also when a newer one was there or they are uploaded again, and whoever watches what is live notices nothing of it.

**Build.**

1. An old log counts for the rules as it would have when it was new, although something newer came before.
2. What it says is an alert of its own days.
3. What arrives while somebody uploads a long file is looked at as always.
4. What is stored already is not stored nor counted again.
5. Nobody is sent notices of what is old.
6. What the review found in the event log of Windows: a file that is made to be slow, what is not reached of one, the log of Exchange, and the year of an old alert in a message.

**Acceptance.**

- Three files, each of its own days, give the same alerts in any order, also when the server starts again between them.
- The same file twice leaves the events, the alerts and their counts as they were.
- An attack that happens while a long file is uploaded is told in the time that it always takes.

**Not in S80.** Joining what is split between two files when the newer one goes first, or between two machines whose files cover the same hours.

## S81 — What takes the square of its length

**Depends on.** S27, which reads lists that somebody else publishes, S73, S74, and the second part of the review of what is new ([decisions/before-next-review.md](decisions/before-next-review.md), [decisions/S81.md](decisions/S81.md)).

**Owns.** The rules for expressions in `eslint.config.js`, `packages/server/src/indicators/read-list.ts`, `packages/server/test/parsers/growth.ts`, `scripts/fuzz.ts`, and `docs/decisions/S81.md`.

**Goal.** Nobody can write a text that keeps the server or a tab busy for being long.

**Build.**

1. The linter refuses an expression that can take more than the length of its text, in all that is shipped.
2. A search, for a night, of the texts whose time grows more than they do, with the parsers and the rules.
3. Three small things of the page that uploads: what a file that changed is told, two more ways of writing the table of Microsoft 365, and skipping a long list with the keyboard.

**Acceptance.**

- A list whose lines are made to be slow is read as any other.
- The search finds the reading of an address as it was before it was repaired, and nothing in what there is.

**Not in S81.** Anything new.

## S82 — An account for each connection

**Depends on.** S28 and S55, which go by the name of the user ([decisions/S82.md](decisions/S82.md)).

**Owns.** `sessionAccount` in `packages/shared/src/entities.ts`, `packages/server/src/context/seen.ts`, migration 042, `scripts/captures/fluent-bit/windows-openssh.ndjson`, and `docs/decisions/S82.md`.

**Goal.** An account that Windows makes for one session is not somebody else each time.

**Build.**

1. The alerts of a rule about such an account add to the one that is open, whatever the number in its name.
2. The inventory does not note them, and the ones that it had leave it. One that somebody made with such a name is noted.
3. An exception for one asks for the part of the name that stays.
4. Two connections to the OpenSSH of a Windows, recorded.

**Acceptance.**

- The recorded connections raise the alerts of one account and bring one user to the inventory, whoever came in.
- After as many connections as a delivery can bring, a new account is still noted.

**Not in S82.** The rule of SigmaHQ that most of that noise comes from.

## S83 — Who comes in by SSH on a Windows

**Depends on.** S13, which reads the logs of Windows, and S63, which looks at who fails without an address ([decisions/S83.md](decisions/S83.md)).

**Owns.** `packages/server/src/parsers/windows/openssh.ts`, `rules/centinela/windows/win_logon_failure_ssh.yml`, `rules/correlation/win_ssh_bruteforce_no_address.yml`, `packages/server/test/parsers/recorded/windows-openssh-tried*.ndjson`, and `docs/decisions/S83.md`.

**Goal.** Whoever guesses a password by SSH on a Windows is seen as on a Linux.

**Build.**

1. The log of the OpenSSH of a Windows is read as an auth.log is, and the rules for SSH are for it too.
2. Hosts → Add a host asks a Windows for it.
3. A rule for whoever only sends the Security log, which does not say from which address.

**Acceptance.**

- Ten wrong passwords for one account raise an alert with either log, and nine do not. With the log of OpenSSH it has the address, and a critical one says when whoever tried got in.
- Two connections with wrong passwords that a Windows wrote are read, in its two logs.

**Not in S83.** A program of the machine itself that guesses the password of one account.

## S84 — The log where a Windows gathers the events of others

**Depends on.** S73, which reads the event logs of Windows ([decisions/S84.md](decisions/S84.md)).

**Owns.** `packages/web/src/features/ingest/evtx/`, `packages/web/test/evtx/`, and `docs/decisions/S84.md`.

**Goal.** Whoever drops the log of their event collector in Ingest has its events read.

**Build.**

1. An event that is in the file whole, and not as a template with its values, is read.

**Acceptance.**

- The eleven events of eleven machines that a Windows gathered are read, and say what another program reads there.

**Not in S84.** Reading that log live.

## S85 — What a Windows wrote, for the rules about Windows

**Depends on.** S63, which has the rules for a domain, and S83 ([decisions/S85.md](decisions/S85.md)).

**Owns.** `packages/server/test/parsers/recorded/windows-{kerberos,local,remote}*.ndjson`, and `docs/decisions/S85.md`.

**Goal.** The rules about a domain have been given what a domain controller writes, and not only what we wrote.

**Build.**

1. Four recordings of a laboratory with a domain, that somebody published, go through every rule in a test.

**Acceptance.**

- A brute force and a spraying by Kerberos, as a domain controller wrote them, raise one alert each.

**Not in S85.** New rules for what else is in that collection.

## S86 — The answer to a delivery that is not read to its end

**Depends on.** S69, which reads a long delivery as far as it can ([decisions/S86.md](decisions/S86.md)).

**Owns.** `allSent` in `packages/server/src/ingest/read-text.ts`, and `docs/decisions/S86.md`.

**Goal.** Whoever sends a delivery that is too long has their answer, and does not send it again.

**Build.**

1. The answer goes once all of the request has come.

**Acceptance.**

- With the line of a delivery stored and the rest of it still to come, there is no answer yet, and when it has come there is one.

**Not in S86.** The answers that refuse a request before it is read.

## S87 — Where a Windows keeps the key with which it sends

**Depends on.** S54, which gives the steps to add a machine, and S78, which gave them a service of their own ([decisions/S87.md](decisions/S87.md)).

**Owns.** The folder of Windows and its commands in `packages/shared/src/hosts.ts`, with their tests, and `docs/decisions/S87.md`.

**Goal.** Nobody but an administrator of a Windows can have made the folder where Ámbar leaves the key of the machine and what its service does.

**Build.**

1. The folder is in `C:\Program Files`, where no normal account can make one.
2. A machine that is added again takes its place in each log there, and leaves nothing in the one of before.

**Acceptance.**

- No step for Windows writes in a folder that any account can have made.
- Over an installation of 0.4.3 the steps keep the place in each log and what waited to be sent, and delete the rest. What another program had there stays.

**Not in S87.** Running the steps on a Windows, which comes before a version has them.

## S88 — What others recorded of a tenant, a firewall and a router

**Depends on.** S17, S64 and S66, which have the rules, and S85 ([decisions/S88.md](decisions/S88.md)).

**Owns.** `packages/server/test/connectors/m365-attacks*`, `packages/server/test/parsers/recorded/{fortigate,mikrotik}*.log`, and `docs/decisions/S88.md`.

**Goal.** The rules about Microsoft 365, FortiGate and MikroTik have been given what those write, and not only what we wrote.

**Build.**

1. Records and lines that other projects published, with a licence that allows it, go through every rule in a test.
2. A test that fails if one of them has the name, the address or the id of somebody.

**Acceptance.**

- Each of the nine rules about Microsoft 365 has fired with a record that Microsoft sent.
- Whoever tries nine names in the VPN of a FortiGate raises one alert.

**Not in S88.** New rules for what else is in those records.

## S89 — What others recorded and Ámbar read otherwise

**Depends on.** S88, which gave Ámbar what other projects publish ([decisions/S89.md](decisions/S89.md)).

**Owns.** The lines that it changes in `packages/server/src/parsers/{linux-auth-messages,fortigate/index}.ts` and `packages/server/src/parsers/m365/`, `rules/centinela/linux/ssh_auth_failure.yml`, and `docs/decisions/S89.md`.

**Goal.** Each of those lines says what happened, who did it and from where.

**Build.**

1. A key that an SSH server refuses is read, and is not counted as a password that somebody guesses.
2. Whoever signs out of Microsoft 365 is not a sign-in that failed.
3. Every message about a VPN of a FortiGate has the address of the other end, and no office is a person.

**Acceptance.**

- An administrator with five keys who comes in three times in a minute raises no alert, and each key that was refused says whose account it was for and from where.
- No name and no `ID` of a certificate that a client makes up puts another address in the event.

**Not in S89.** A rule for one key that is tried with many accounts.

## S90 — What the review of 0.4.4 left to decide

**Depends on.** S74, S75 and S79, and the review of the version ([decisions/version-0.4.4-review.md](decisions/version-0.4.4-review.md), [decisions/S90.md](decisions/S90.md)).

**Owns.** The lines that it changes in `packages/server/src/{watch,pipeline,ingest,connectors}/`, `packages/server/src/db/alert-sink.ts`, `packages/server/src/parsers/web/address.ts`, `packages/shared/src/hosts.ts` and `packages/web/src/features/ingest/`, migration 043, and `docs/decisions/S90.md`.

**Goal.** What the review would do with what it left open is done.

**Build.**

1. While a log is closed, whoever sends it is told to wait and keeps it.
2. Two readings more of an address, where each comment of a line is one whatever it has in it.
3. An alert of what is old that goes on now is told once.
4. The steps that add a Windows again do not delete its service and make it again.

**Acceptance.**

- A delivery with something that was done and three lines that never end is stored an hour later, without those three.
- `UNION-- '` and a new line raises the alert of an injection of SQL, and what a text of SQL has after a `-- ` is still read.
- Passwords that somebody has guessed for an hour and a half, uploaded in two files, are one message, and they are none when all of it is old.

**Not in S90.** A reading that knows where a text of SQL begins and ends.

## S91 — What the review of S82 to S90 found and left to decide

**Depends on.** S82 to S90, and the review of them ([decisions/after-0.4.4-review.md](decisions/after-0.4.4-review.md), [decisions/S91.md](decisions/S91.md)).

**Owns.** The lines that it changes in `packages/server/src/{context,detection,ingest,parsers}/`, `packages/web/src/features/{ingest,hosts}/` and `rules/correlation/win_ssh_bruteforce_no_address.yml`, migration 042, the tests that go by the day or by how busy the machine is, and `docs/decisions/S91.md`.

**Goal.** What the review found is repaired, and what it would do with the small things that it left open is done.

**Build.**

1. A delivery of a closed log is answered before it is read, without the places or the requests of the other logs of its machine.
2. An `.evtx` that says more than its chunk may is not written.
3. Whose an account is goes by who wrote the event, and not by its name alone.
4. The tests pass on any day, with the clock of Node and with the one of the database.

**Acceptance.**

- While a log is closed, the other logs of its machine are never told to wait because of it.
- An account called `sshd_1` or `support$` on a Linux is in the inventory.
- The whole suite passes with a clock 400 days ahead.

**Not in S91.** Reading the lines of a log that was closed once in a thread that can be ended.
