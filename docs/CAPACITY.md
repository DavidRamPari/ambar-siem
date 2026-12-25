# Capacity

What a month of events costs in disk, how fast Ámbar takes them in and how long the dashboard waits for an answer. Measured on 2026-12-22, first on the code of version 0.2.0 plus migration 009 (S18) and then after each session of the phase:

| | A million events | 35 hosts, 90 days | Overview, 30 days |
| --- | ---: | ---: | ---: |
| As it was (S18) | 1.66 GB | 52 GB | 0.50 s |
| [Events by day](#events-by-day-s19) (S19) | 1.77 GB | 55 GB | 0.69 s |
| [Each value once](#each-value-once-s19b) (S19b) | 1.19 GB | 37 GB | 0.51 s |
| [Searching events](#searching-events-s20) (S20) | 1.23 GB | 38 GB | 0.46 s |
| [Smaller events](#smaller-events-s20b) (S20b) | 0.95 GB | 29 GB | 0.44 s |
| [Days counted once](#days-counted-once-s53) (S53) | 0.95 GB | 29 GB | 0.08 s |

The second column is worked out from the first. The rows are loads of the same thirty days on the same day, so the first differs a little from the tables of S18 below.

`npm run capacity` makes the numbers. It generates days of the demo company's logs, every line new, sends them through the whole pipeline (parse, store, detect, write alerts) into an empty database, and then asks for what the dashboard asks for, through the same functions as the API. Why it works that way is in [decisions/S18.md](decisions/S18.md).

## In short

- **Disk.** A million events take 0.95 GB once their day has ended, three quarters of it rows and one quarter indexes. The day in course takes a tenth more.
- **Ingest.** Between 8,000 and 8,600 events per second with everything included, as fast with two million events stored as with none. Seven tenths of that time go to storing them, and most of it to writing down their words.
- **Searches.** Looking for a word, a value, an address or a program in thirty days takes under 25 ms, the median of five runs, and under a tenth of a second in [ninety days of 35 hosts](#ninety-days-of-35-hosts-s18) that do not fit in memory. A part of a word, which no index helps, takes half a second for each day. The Overview of 30 days of seven hosts takes 0.08 s, because the days that ended are counted once.
- **Archive.** With one, the days that leave the database take a tenth of that in files. A day of 35 hosts comes back in 40 seconds.
- **The disk runs out long before the speed.** An organization of 35 hosts like the demo's writes about 345,000 events a day, four a second, and the server takes that whole day in under a minute.

## How much an organization writes

| Hosts | Events a day | One day | 30 days | 90 days | One year |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 69,000 | 65 MB | 2.0 GB | 5.9 GB | 24 GB |
| 35 | 345,000 | 330 MB | 9.8 GB | 29 GB | 119 GB |

The sizes are worked out from what a million events take now. In the demo's company two of every seven hosts are busy web servers, and nine of every ten events are lines of their access logs, at 0.68 KB a row. A Windows event takes 1.8 KB. An organization with many workstations and few web servers writes fewer events, and larger ones.

## Measurements of S18

Before events were divided by day.

### Thirty days of seven hosts

- Machine: 2 CPU (Intel(R) Xeon(R) Processor @ 2.10GHz), 8 GiB of memory
- Software: PostgreSQL 16.15, Node v22.23.5; shared_buffers 128MB, work_mem 4MB, effective_cache_size 4GB, random_page_cost 4
- Data: 30 days of 1 site (seed 42), 2,072,273 events and 1,980 alerts

#### Ingest

| Events already stored | Events/s, everything | Events/s, storing only | Time storing |
| --- | ---: | ---: | ---: |
| 0 to 415,155 | 6,252 | 9,224 | 68% |
| 415,155 to 898,054 | 6,313 | 8,798 | 72% |
| 898,054 to 1,246,533 | 6,631 | 9,202 | 72% |
| 1,246,533 to 1,724,536 | 6,645 | 9,216 | 72% |
| 1,724,536 to 2,072,273 | 6,811 | 9,421 | 72% |

#### Storage

| Part of `events` | Size | Per million events | Share |
| --- | ---: | ---: | ---: |
| Rows | 2.73 GB | 1.32 GB | 79.2% |
| Long values, compressed outside the rows | 28 MB | 14 MB | 0.8% |
| `events_message_fts` | 148 MB | 71 MB | 4.3% |
| `events_ts_idx` | 112 MB | 54 MB | 3.3% |
| `events_pkey` | 84 MB | 40 MB | 2.4% |
| `events_host_lower_ts_idx` | 79 MB | 38 MB | 2.3% |
| `events_action_ts_idx` | 71 MB | 34 MB | 2.1% |
| `events_source_ts_idx` | 69 MB | 33 MB | 2.0% |
| `events_src_ip_ts_idx` | 66 MB | 32 MB | 1.9% |
| `events_user_ts_idx` | 59 MB | 28 MB | 1.7% |
| **Total** | 3.45 GB | 1.66 GB | 100.0% |

| Source | Events | Row | `message` | `fields` |
| --- | ---: | ---: | ---: | ---: |
| `nginx_access` | 1,866,665 | 1,337 B | 240 B | 963 B |
| `linux_auth` | 145,591 | 478 B | 115 B | 229 B |
| `journald` | 33,260 | 1,682 B | 537 B | 1,007 B |
| `sysmon` | 18,270 | 2,051 B | 924 B | 984 B |
| `windows_event` | 8,487 | 1,869 B | 831 B | 884 B |

#### Searches

| Asked for | First run | Median | Slowest | How its slowest statement finds the rows |
| --- | ---: | ---: | ---: | --- |
| Events, last 24 hours | 9.8 ms | 5.0 ms | 10.0 ms | Index Scan `events_ts_idx`, 45 pages |
| Events, failed, last 7 days | 14 ms | 12 ms | 14 ms | Index Scan `events_ts_idx`, 8,374 rows read and discarded, 5,886 pages |
| Events, a quiet host, last 24 hours | 5.4 ms | 4.7 ms | 5.4 ms | Index Scan `events_host_lower_ts_idx`, 27 pages |
| Events, a host with no events, whole period | 1.0 ms | 0.5 ms | 1.0 ms | Index Scan `events_host_lower_ts_idx`, 3 pages |
| Events, a rare user, whole period | 2.5 ms | 2.3 ms | 2.5 ms | Index Scan `events_user_ts_idx`, 55 pages |
| Events, a rare address, whole period | 3.3 ms | 1.1 ms | 3.3 ms | Index Scan `events_src_ip_ts_idx`, 7 pages |
| Events, a common word (session), whole period | 15 ms | 14 ms | 16 ms | Index Scan `events_ts_idx`, 470 rows read and discarded, 394 pages |
| Events, an uncommon word (deploy), whole period | 36 ms | 8.3 ms | 36 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 2,927 pages |
| Events, a rare word (sekurlsa), whole period | 5.1 ms | 2.4 ms | 5.1 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 34 pages |
| Events, a word that is nowhere, whole period | 0.6 ms | 0.6 ms | 0.6 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 4 pages |
| Overview, last 24 hours | 126 ms | 69 ms | 126 ms | Index Only Scan `events_src_ip_ts_idx`, 9,026 pages |
| Overview, last 7 days | 182 ms | 179 ms | 182 ms | Index Only Scan `events_src_ip_ts_idx`, 20,444 pages |
| Overview, last 30 days | 677 ms | 531 ms | 677 ms | Index Only Scan `events_user_ts_idx`, 31,905 pages |
| ATT&CK matrix, last 30 days | 4.1 ms | 2.1 ms | 4.1 ms | Seq Scan `alerts`, 150 pages |
| Alerts, last 30 days | 2.7 ms | 1.7 ms | 2.7 ms | Index Scan `alerts_last_seen_idx`, 8 pages |
| Events of one alert | 6.7 ms | 4.0 ms | 6.7 ms | Index Only Scan `alert_events_pkey`, Index Scan `events_pkey`, 403 pages |
| Hosts | 100 ms | 85 ms | 100 ms | Bitmap Index Scan `hosts_pkey`, Bitmap Heap Scan `hosts`, Seq Scan `ingest_streams`, Index Scan `events_pkey`, 71,156 pages |

### Six days of 35 hosts

- Machine: 2 CPU (Intel(R) Xeon(R) Processor @ 2.10GHz), 8 GiB of memory
- Software: PostgreSQL 16.15, Node v22.23.5; shared_buffers 128MB, work_mem 4MB, effective_cache_size 4GB, random_page_cost 4
- Data: 6 days of 5 sites (seed 42), 2,071,587 events and 1,908 alerts

#### Ingest

| Events already stored | Events/s, everything | Events/s, storing only | Time storing |
| --- | ---: | ---: | ---: |
| 0 to 691,948 | 6,495 | 9,343 | 70% |
| 691,948 to 1,039,208 | 6,517 | 8,896 | 73% |
| 1,039,208 to 1,383,881 | 6,560 | 8,886 | 74% |
| 1,383,881 to 1,722,376 | 6,447 | 8,709 | 74% |
| 1,722,376 to 2,071,587 | 6,159 | 8,380 | 73% |

#### Storage

| Part of `events` | Size | Per million events | Share |
| --- | ---: | ---: | ---: |
| Rows | 2.73 GB | 1.32 GB | 80.8% |
| Long values, compressed outside the rows | 28 MB | 14 MB | 0.8% |
| `events_message_fts` | 145 MB | 70 MB | 4.3% |
| `events_ts_idx` | 111 MB | 54 MB | 3.3% |
| `events_pkey` | 84 MB | 41 MB | 2.5% |
| `events_host_lower_ts_idx` | 79 MB | 38 MB | 2.3% |
| `events_src_ip_ts_idx` | 63 MB | 30 MB | 1.9% |
| `events_action_ts_idx` | 49 MB | 24 MB | 1.4% |
| `events_source_ts_idx` | 47 MB | 23 MB | 1.4% |
| `events_user_ts_idx` | 41 MB | 20 MB | 1.2% |
| **Total** | 3.38 GB | 1.63 GB | 100.0% |

| Source | Events | Row | `message` | `fields` |
| --- | ---: | ---: | ---: | ---: |
| `nginx_access` | 1,866,665 | 1,333 B | 239 B | 960 B |
| `linux_auth` | 145,591 | 477 B | 115 B | 228 B |
| `journald` | 33,249 | 1,685 B | 539 B | 1,007 B |
| `sysmon` | 17,607 | 2,085 B | 947 B | 995 B |
| `windows_event` | 8,475 | 1,862 B | 821 B | 889 B |

#### Searches

| Asked for | First run | Median | Slowest | How its slowest statement finds the rows |
| --- | ---: | ---: | ---: | --- |
| Events, last 24 hours | 9.8 ms | 9.4 ms | 9.8 ms | Index Scan `events_ts_idx`, 47 pages |
| Events, failed, last 7 days | 42 ms | 23 ms | 42 ms | Index Scan `events_ts_idx`, 27,820 rows read and discarded, 23,834 pages |
| Events, a quiet host, last 24 hours | 7.7 ms | 3.9 ms | 7.7 ms | Index Scan `events_host_lower_ts_idx`, 27 pages |
| Events, a host with no events, whole period | 1.1 ms | 0.6 ms | 1.1 ms | Index Scan `events_host_lower_ts_idx`, 3 pages |
| Events, a rare user, whole period | 3.5 ms | 3.5 ms | 6.2 ms | Index Scan `events_user_ts_idx`, 33 pages |
| Events, a rare address, whole period | 1.5 ms | 1.1 ms | 1.5 ms | Index Scan `events_src_ip_ts_idx`, 7 pages |
| Events, a common word (session), whole period | 20 ms | 16 ms | 20 ms | Index Scan `events_ts_idx`, 764 rows read and discarded, 731 pages |
| Events, an uncommon word (deploy), whole period | 23 ms | 9.8 ms | 23 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 2,696 pages |
| Events, a rare word (sekurlsa), whole period | 6.6 ms | 3.2 ms | 6.6 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 34 pages |
| Events, a word that is nowhere, whole period | 0.8 ms | 0.6 ms | 0.8 ms | Bitmap Index Scan `events_message_fts`, Bitmap Heap Scan `events`, 4 pages |
| Overview, last 24 hours | 268 ms | 184 ms | 268 ms | Index Only Scan `events_src_ip_ts_idx`, 16,514 pages |
| Overview, last 7 days | 690 ms | 641 ms | 690 ms | Index Only Scan `events_user_ts_idx`, 55,442 pages |
| Overview, last 30 days | 701 ms | 680 ms | 701 ms | Index Only Scan `events_user_ts_idx`, 55,446 pages |
| ATT&CK matrix, last 30 days | 4.1 ms | 2.0 ms | 4.1 ms | Seq Scan `alerts`, 143 pages |
| Alerts, last 30 days | 2.9 ms | 2.1 ms | 2.9 ms | Index Scan `alerts_last_seen_idx`, 11 pages |
| Events of one alert | 8.7 ms | 4.3 ms | 8.7 ms | Index Only Scan `alert_events_pkey`, Index Scan `events_pkey`, 403 pages |
| Hosts | 418 ms | 363 ms | 418 ms | Bitmap Index Scan `hosts_pkey`, Bitmap Heap Scan `hosts`, Seq Scan `ingest_streams`, Index Scan `events_pkey`, 356,038 pages |

## What this says about the phase

Each of these was tried in S18, on the thirty days above or on a copy of part of them. They are measurements, not a design: S19 and S20 decide.

### Storage: `fields` says most things twice

A web request is stored as its columns, as the line that arrived (240 bytes) and as `fields` (960 bytes). In there the address appears three times (`source.ip`, `source.address` and `c-ip`) and almost everything else twice, once under its ECS name and once under the name Sigma's web rules use. For the 150,000 most recent events, without indexes:

| How `fields` is stored | Per event | A million events |
| --- | ---: | ---: |
| As it is | 1,408 B | 1.41 GB |
| Each value once, and none that a column already holds | 825 B | 0.83 GB |
| Not at all: read again from the line when it is needed | 392 B | 0.39 GB |

PostgreSQL's own compression does not help here, because it only begins with rows over 2 KB. The second option still lets S20 search by any field. The third makes an event depend on the version of the parser that reads it, which detection over history (S21) would have to accept.

### Retention: one partition a day

| Removing one day, about 69,000 events | Time | Disk given back |
| --- | ---: | --- |
| `DELETE` and then `VACUUM` | 0.3 to 0.7 s, and then 1.7 s | None; the space is kept for new events |
| Dropping the day's partition | 33 ms | All of it |

The partitions tried were ranges of `id`, not of `ts`. Ids are UUIDv7 and follow the time of arrival, so a range of ids is a day of arrivals, the primary key can stay as it is, and looking up one event goes straight to its partition. On a copy of ten days, the first page of the last 24 hours took 0.2 ms, and so did a search for a host with no events. Planning a search took 1 to 5 ms more. That has to be measured again with 90 partitions.

(S19 did, and found that ranges of `ts` serve the searches much better: [below](#events-by-day-s19).)

### Writing: the text index costs the most

60,000 events through the server's own insert, the median of three runs:

| The table | Events/s |
| --- | ---: |
| As it is | 9,284 |
| Without the index over the text (`events_message_fts`) | 14,493 |
| Without the five over source, host, action, user and address | 10,251 |
| With the primary key and the time only | 16,697 |
| With no index | 18,731 |
| As it is, written with `COPY` | 13,670 |
| With no index, written with `COPY` | 74,626 |

`COPY` would store half again as many events per second with the same indexes. At four events a second it is the least urgent change of the phase, and it matters for loading a history or an archive (S22).

### Counting: the Overview and Hosts

The Overview goes four times over every event of its range (the total, the chart, the addresses and the users). Hosts reads each event of the last day one by one through the primary key, because it needs to know which delivery brought it.

Counts kept by hour, host, source, action and outcome are 24,228 rows (2.6 MB) for the thirty days, and they give the total and the chart. Adding the user and the address makes 208,901 rows (19 MB), and the list of addresses goes from 255 ms to 157 ms. The lists gain less than the totals.

### Text: the plan depends on a guess

`session` is in one event of every 23, and a page of them is found going back in time. `sekurlsa` is in 30 events, and the index finds them. In between, PostgreSQL has to guess which way is shorter. For `deploy`, in one event of every 675, the same search on the same data took 0.9 s the first way and 11 ms the other, before and after its statistics were refreshed. S20 should not leave that to chance.

### A second event store (S23)

Nothing measured so far asks for one.

## Events by day (S19)

Since migration 010 `events` is one table for each day, divided by the time of the event ([ARCHITECTURE.md](ARCHITECTURE.md#85-events-by-day-s19-migration-010) §8.5, [decisions/S19.md](decisions/S19.md)). The same thirty days of seven hosts were loaded again, before and after, on the same machine and the same morning. The third column is those 2.07 million events spread over ninety days, a third of them in each.

| Asked for (median) | One table, 30 days | By day, 30 days | By day, 90 days |
| --- | ---: | ---: | ---: |
| Events, last 24 hours | 6.5 ms | 8.8 ms | 6.0 ms |
| Events, failed, last 7 days | 10 ms | 13 ms | 12 ms |
| Events, a quiet host, last 24 hours | 4.0 ms | 5.6 ms | 4.2 ms |
| Events, a host with no events, whole period | 0.5 ms | 3.2 ms | 9.6 ms |
| Events, a rare user, whole period | 2.3 ms | 4.4 ms | 9.8 ms |
| Events, a rare address, whole period | 1.0 ms | 3.7 ms | 11 ms |
| Events, a common word (session), whole period | 15 ms | 22 ms | 23 ms |
| Events, an uncommon word (deploy), whole period | 11 ms | 16 ms | 19 ms |
| Events, a rare word (sekurlsa), whole period | 2.8 ms | 8.5 ms | 14 ms |
| Events, a word that is nowhere, whole period | 0.5 ms | 5.4 ms | 11 ms |
| Overview, last 24 hours | 90 ms | 30 ms | 9.9 ms |
| Overview, last 7 days | 195 ms | 169 ms | 65 ms |
| Overview, last 30 days | 504 ms | 691 ms | 293 ms |
| Events of one alert | 3.8 ms | 7.7 ms | 5.8 ms |
| Hosts | 87 ms | 71 ms | 22 ms |

- **A list reads only the days it needs.** The last 24 hours, or a word that is common, come from one or two tables however many there are.
- **What has to look everywhere pays for each day,** about a tenth of a millisecond: a word that is nowhere, 0.5 ms in one table and 11 ms in ninety days.
- **The Overview** is three times faster for a day and somewhat slower for thirty, because the counts of each day have to be put together. With 90 days its numbers are of a third of the events.
- **A search with no range takes 875 locks** with 90 days, nine a day. PostgreSQL's lock table holds 6,400 by default for everyone.

| | One table | By day |
| --- | ---: | ---: |
| Ingest, everything included | 6,504 events/s | 6,539 events/s |
| Ingest, storing only | 9,145 events/s | 9,317 events/s |
| A million events, thirty days | 1.66 GB | 1.77 GB |
| `events_message_fts`, per million | 71 MB | 158 MB |

The disk grows by the index over the text: each day has its own, with the common words again in each. With a third of the events a day it takes 274 MB per million. S20 decides what that index has to be ([S19b-04](decisions/S19b.md#s19b-04--what-was-measured-and-left-for-s20-2026-12-22-s19b)).

| Removing a day | Time |
| --- | ---: |
| 69,000 events and 115 MB, with 408 events kept for their alerts | 0.14 to 0.18 s |
| The longest wait to store 50 events meanwhile (40 ms before) | 125 ms |
| The longest wait to search 24 hours meanwhile (30 ms before) | 120 ms |
| Making the table of a new day | 29 ms |

Migrating the 2.07 million events took 140 seconds up and 106 down, with a checksum over every column of every event the same at the three points.

## Each value once (S19b)

Since migration 011 an event's `fields` are stored without the names whose value another name gives ([ARCHITECTURE.md](ARCHITECTURE.md#86-each-value-once-s19b-migration-011) §8.6, [decisions/S19b.md](decisions/S19b.md)). The same thirty days of seven hosts, loaded once more on the same machine:

| | Every name | Each value once |
| --- | ---: | ---: |
| A million events | 1.77 GB | 1.19 GB |
| Of that, the rows | 1.34 GB | 0.77 GB |
| Of that, the indexes | 0.42 GB | 0.41 GB |
| Ingest, everything included | 7,163 events/s | 8,048 events/s |
| Ingest, storing only | 10,416 events/s | 12,223 events/s |

The speed of this machine changes by a tenth from one load to the next. So the two rows of ingest are not of those loads: they are the median of three more each way, of ten days, in turns. In every turn the second was faster, by 11 to 15% with everything included.

| Source | `fields` before | `fields` now | A row now |
| --- | ---: | ---: | ---: |
| `nginx_access` | 961 B | 362 B | 754 B |
| `linux_auth` | 230 B | 86 B | 354 B |
| `journald` | 1,007 B | 840 B | 1,542 B |
| `sysmon` | 998 B | 887 B | 1,977 B |
| `windows_event` | 866 B | 694 B | 1,855 B |

Web logs, nine of every ten events here, lose the most. A Windows event is mostly its raw line and what only it says, so an organization with many workstations saves less.

| Asked for (median) | Every name | Each value once |
| --- | ---: | ---: |
| Events, last 24 hours | 8.8 ms | 5.8 ms |
| Events, failed, last 7 days | 13 ms | 6.7 ms |
| Events, a host with no events, whole period | 3.2 ms | 3.8 ms |
| Events, a common word (session), whole period | 22 ms | 13 ms |
| Events, an uncommon word (deploy), whole period | 16 ms | 8.1 ms |
| Overview, last 24 hours | 30 ms | 22 ms |
| Overview, last 7 days | 169 ms | 126 ms |
| Overview, last 30 days | 691 ms | 506 ms |
| Events of one alert | 7.7 ms | 4.4 ms |
| Hosts | 71 ms | 46 ms |

Smaller rows are also fewer pages to read, so what reads rows got faster. A search that ends in the index, like the one for a host with no events, stays as it was.

A third of what is left is indexes, 0.41 GB of 1.19. The target of the phase, under 1 GB, needs them to change, and that goes with the search language of S20, which decides what they have to answer.

## Searching events (S20)

Since migrations 012 and 013 an event is found by anything it says ([ARCHITECTURE.md](ARCHITECTURE.md#87-searching-events-s20-migrations-012-and-013) §8.7, [decisions/S20.md](decisions/S20.md)). The same thirty days of seven hosts, 2.07 million events, were loaded once more on the same machine.

| Asked for (median) | Before | Now |
| --- | ---: | ---: |
| Events, last 24 hours | 5.8 ms | 4.0 ms |
| Events, a rare user, whole period | 4.3 ms | 3.6 ms |
| Events, a common word (session), whole period | 13 ms | 21 ms |
| Events, an uncommon word (deploy), whole period | 8.1 ms | 14 ms |
| Events, a rare word (sekurlsa), whole period | 5.1 ms | 5.8 ms |
| Events, a word that is nowhere, whole period | 3.3 ms | 4.1 ms |
| Events, a field (`LogonType:7`), whole period |  | 22 ms |
| Events, a program (`process.name:certutil.exe`), whole period |  | 8.2 ms |
| Events, `failure not ip:10.0.0.0/8 not user:(root or admin)`, last 7 days |  | 49 ms |
| Events, part of a word (`*katz*`), last 24 hours |  | 484 ms |
| The six fields beside the events, last 24 hours |  | 170 ms |
| The six fields beside the events, last 30 days |  | 223 ms |
| Events over time, last 24 hours |  | 9.9 ms |
| Events over time, last 30 days |  | 149 ms |
| Events over time, `outcome:success`, last 30 days |  | 645 ms |
| Overview, last 30 days | 506 ms | 458 ms |
| Hosts | 47 ms | 33 ms |

- **The words are now of the whole event,** and before they were of its line, so the same word is looked for in more places.
- **A search that no index helps reads its period,** half a second for each day of seven hosts. `*katz*` over the thirty days does not end in the 20 seconds that a search has, and the answer asks for a shorter period or one more word.
- **The fields beside the events count the newest 100,000,** so they take the same over a month as over a day.
- **PostgreSQL no longer compiles the plans of the server** (`jit = off`). It does so for the ones it expects to be long, and one over thirty days has a part for each. Counting the events of `host:web-01`, a million of them, took 4.9 seconds, of which it spent four compiling, and now takes 0.5.

| | Before | Now |
| --- | ---: | ---: |
| Ingest, everything included | 9,181 events/s | 7,658 events/s |
| Ingest, storing only | 14,006 events/s | 10,727 events/s |
| A million events | 1.19 GB | 1.23 GB |
| The index over words, per million | 152 MB | 193 MB |

The two rows of ingest are the median of three loads of ten days each way, in turns, and the machine was faster on that day than on the one of S18. What costs is writing down 45 words for each event instead of 25. Over a database that already has events, building the index took 97 seconds for the 2.07 million.

### Searching while events arrive

A day of events arrived on top of the thirty while twelve searches for `*katz*` over the whole period, the slowest there is, asked again as soon as they were answered. Two rounds:

| | Events/s | The longest wait for a connection |
| --- | ---: | ---: |
| Nobody searches | 3,803 and 4,378 | 0.60 s |
| One search at a time | 5,335 and 4,792 | 0.45 s |
| Twelve, of which four run | 1,787 and 1,608 | 0.46 s |
| Twelve, all at once | 0 | None left for the first batch in five seconds |

The last row is what S20 would do without its limit of four at the same moment ([S20-04](decisions/S20.md#s20-04--what-a-search-may-take-from-the-shippers-2026-12-22-s20)).

## Smaller events (S20b)

Since migration 014 the names of the fields are codes, an event is stored with `COPY` in five indexes and no longer in eight, and those of a day are built again once it has ended ([ARCHITECTURE.md](ARCHITECTURE.md#86-each-value-once-s19b-migration-011) §8.5 to §8.7, [decisions/S20b.md](decisions/S20b.md)). The same thirty days, loaded once more:

| A million events | Before | Their day in course | Their day ended |
| --- | ---: | ---: | ---: |
| Rows | 766 MB | 700 MB | 700 MB |
| Long values, compressed outside the rows | 11 MB | 5 MB | 5 MB |
| `events_words` | 193 MB | 194 MB | 128 MB |
| `events_pkey` | 54 MB | 54 MB | 41 MB |
| `events_id_idx` | 41 MB | 41 MB | 32 MB |
| `events_src_ip_ts_idx` | 32 MB | 32 MB | 22 MB |
| `events_user_ts_idx` | 28 MB | 28 MB | 21 MB |
| By source, by host and by action | 105 MB | | |
| **Total** | 1.23 GB | 1.05 GB | 0.95 GB |

| Source | Row, before | Row, now | `fields`, before | `fields`, now |
| --- | ---: | ---: | ---: | ---: |
| `nginx_access` | 752 B | 679 B | 361 B | 288 B |
| `linux_auth` | 353 B | 323 B | 86 B | 56 B |
| `journald` | 1,549 B | 1,329 B | 843 B | 640 B |
| `sysmon` | 1,966 B | 1,797 B | 886 B | 710 B |
| `windows_event` | 1,849 B | 1,755 B | 696 B | 594 B |

Building the indexes of a day again takes 3.7 seconds for its 69,000 events, while it is read and written: 31 days took 114 seconds and gave back 216 MB.

| Asked for (median) | Before | Now |
| --- | ---: | ---: |
| Events, a quiet host, last 24 hours | 3.7 ms | 6.0 ms |
| Events, a host with no events, whole period | 2.5 ms | 4.0 ms |
| Events, `failed` with outcome `failure`, last 7 days | 12 ms | 15 ms |
| Events, a word, a field or a program, whole period | 4.1 to 22 ms | 3.6 to 24 ms |
| Events, part of a word (`*katz*`), last 24 hours | 484 ms | 427 ms |
| The six fields beside the events, last 30 days | 223 ms | 230 ms |
| Overview, last 30 days | 458 ms | 440 ms |
| Hosts | 33 ms | 28 ms |

The first three had an index of their own and now go by the words.

| Ingest, the median of three loads of ten days each way, in turns | Before the search | S20 | Now |
| --- | ---: | ---: | ---: |
| Everything included | 9,320 events/s | 7,730 events/s | 8,150 events/s |
| Storing only | 14,080 events/s | 10,780 events/s | 11,840 events/s |

It gives back a quarter of what S20 took. The rest is what the words cost, and it stays ([S20b-05](decisions/S20b.md#s20b-05--events-go-in-an-eighth-slower-than-before-the-search-and-it-stays-so-2026-12-22-s20b)).

## A rule over the stored events (S21)

The page of a rule can look for it in what is stored ([ARCHITECTURE.md](ARCHITECTURE.md#57-a-rule-over-the-stored-events-s21) §5.7, [decisions/S21.md](decisions/S21.md)). Each of the 2,579 rules that the engine can run went over the thirty days, 2.07 million events:

| | Events given to the rule | Takes at most |
| --- | ---: | ---: |
| Half of the rules | 0 | 24 ms |
| Nine of every ten | 1,300 | 0.33 s |
| 99 of every 100 | 27,000 | 3.5 s |
| The slowest | 1,830,000 | 64 s |

| Rule | Events given to it | Matches | Takes |
| --- | ---: | ---: | ---: |
| `proc_creation_win_certutil_download`, one program | 90 | 30 | 44 ms |
| `ssh_bruteforce`, a correlation | 11,098 | 1,020 | 0.30 s |
| `web_sql_injection_in_access_logs`, web requests | 1,825,755 | 420 | 61 s |

PostgreSQL leaves out what cannot match by the words that the rule needs. The third is one of the five that take about a minute: one of its texts, `SELECTCHAR(`, can be the end of a longer word, so no index helps and every web request is read.

A day of events arrived on top of the thirty while a rule ran again and again in the same process, twice each:

| | Events/s | The longest that the server made anything wait |
| --- | ---: | ---: |
| No rule | 7,880 and 9,150 | 0.30 s |
| `web_sql_injection_in_access_logs` | 5,560 and 6,100 | 0.29 s |
| `ssh_bruteforce` | 6,330 and 6,930 | 0.24 s |

## The archive (S22)

With `EVENT_ARCHIVE_DIR` a day goes to a file before the retention removes it, and can come back ([ARCHITECTURE.md](ARCHITECTURE.md#88-the-archive-s22-migration-016) §8.8, [decisions/S22.md](decisions/S22.md)). Two days of 35 hosts:

| | One day | Another |
| --- | ---: | ---: |
| Events | 243,964 | 346,567 |
| In the database, with their indexes | 237 MB | 340 MB |
| In their file | 21 MB | 32 MB |
| Writing it | 12 s | 18 s |
| Bringing the day back | 29 s | 41 s |

An event takes about 90 bytes in a file, a tenth of what it takes in the database. So a year of those 35 hosts, which is 119 GB in the database, is about 11 GB of files. Two thirds of the time that a day takes to come back are for its indexes, and giving PostgreSQL more memory to build them does not make it shorter.

None of that makes anybody wait, because the events are read and written some at a time, apart from the ones in use. What does is taking the day out, 0.46 s for the first of the two, and putting it in its place, 14 ms. A day that did not change while it was back leaves in that half a second and is not written again.

A day of 35 hosts arrived, as fast as it could, while the larger of the two was written or loaded again and again in the same process, twice each:

| | Events/s | The longest that the server made anything wait |
| --- | ---: | ---: |
| Nothing else | 5,960 and 6,060 | 0.55 s |
| A day being written to its file | 4,360 and 3,940 | 0.52 s |
| A day coming back | 5,290 and 4,610 | 0.57 s |

Those rows are to be compared with each other: they were measured one after another. The 35 hosts write four events a second.

## Who the alerts are about (S28)

Each delivery leaves in the inventory the hosts and the accounts that it brings ([ARCHITECTURE.md](ARCHITECTURE.md#811-the-inventory-s28-migration-020) §8.11). A day of 35 hosts, 345,451 events in deliveries of an hour, went in with it and without it, one after the other and some times each:

| | Events a second |
| --- | ---: |
| Without it | 7,850, 7,370, 7,790 and 7,190 |
| With it | 7,700, 7,130 and 7,340 |

It is about two in a hundred, less than what there is between one time and the next.

The points of risk are added up each time that somebody asks for them. Every one of these alerts is open, of the last thirty days, and names a host, a user and two addresses:

| Open alerts | The list | The page of a host | The names of an alert |
| ---: | ---: | ---: | ---: |
| 100 | 6 ms | 5 ms | 3 ms |
| 1,000 | 35 ms | 14 ms | 6 ms |
| 10,000 | 0.31 s | 89 ms | 46 ms |
| 50,000 | 1.8 s | 0.45 s | 0.28 s |

Whoever has ten thousand alerts without looking at them has another problem before that one. If somebody needs it, the points can be kept with each alert, as the levels are.

## A million threat indicators (S27)

A list with 995,835 different entries: addresses, networks of nine lengths, names and hashes ([ARCHITECTURE.md](ARCHITECTURE.md#513-threat-indicators-s27) §5.13). None of the events has any of them, which is what nearly every event in the world is like.

| | |
| --- | ---: |
| Memory that they take in the server | 16 MB |
| Disk, with their index | 225 MB |
| Bringing the file, from the first line to the last row | 23 s |
| Reading them when the server starts, or when a list changes | 1 s |

A day of 35 hosts, 345,451 events in deliveries of an hour, went in with the compiled server, two times each, one after the other:

| | Events a second | Processor for each event |
| --- | ---: | ---: |
| Before S27 | 8,000 and 8,890 | 61 and 56 µs |
| With S27 and no list | 8,710 and 9,280 | 58 and 54 µs |
| With the list | 8,420 and 8,610 | 61 and 60 µs |

The difference is less than the one between two runs of the same. A profile of the server says that comparing takes 2 µs of the 60 of each event. How many entries there are hardly changes it: each value is one place of a table.

With the 345,451 events stored, looking for what is new in a list among them:

| List | Time | Events that had something of it |
| --- | ---: | ---: |
| 154,426 addresses, as [IPsum](https://github.com/stamparm/ipsum) published them that day | 0.8 s | 0 |
| A network and two files that the demo has | 1.3 s | 2,834 |
| 995,732 entries | 2.1 s | 0 |

While a list of 600,000 entries went in through nginx, which took 23 s, deliveries of 50 events went on arriving: half of them took less than 26 ms, and the longest 137 ms.

## Ninety days of 35 hosts (S18)

The size that the phase aims at, on a small machine: a laptop with a Core i5-8365U of 2019, in a container with two of its cores, 3 GB of memory and an SSD ([decisions/S18.md](decisions/S18.md#s18-06--ninety-days-of-35-hosts-on-a-laptop-2026-12-24-s18)). Everywhere else in this document the events fit in memory. Here nine of every ten have to come from the disk.

| | |
| --- | ---: |
| Events that went in | 31,051,291 |
| Events a second, with everything and with the pauses that kept the laptop cool | 5,900 |
| Disk they took, with their indexes | 30.4 GB |
| A million events | 0.98 GB |
| Days that the retention took away, each to its file | 10 |
| Each of them | 18 s |
| The ten files | 290 MB |
| Events left to search | 27,706,247 in 27.1 GB |

Everything that the dashboard asks for, over the 80 days that were left:

| Asked for (median of five) | Before S20-13 | Now |
| --- | ---: | ---: |
| Events, last 24 hours | | 9.6 ms |
| Events, failed, last 7 days | 19 ms | 21 ms |
| Events, a quiet host, last 24 hours | 6.8 ms | 11 ms |
| Events, a host with no events, whole period | 32 ms | 51 ms |
| Events, a rare user, whole period | | 14 ms |
| Events, a rare address, whole period | | 11 ms |
| Events, a common word (session), whole period | 454 ms | 39 ms |
| Events, an uncommon word (deploy), whole period | 285 ms | 25 ms |
| Events, a rare word (sekurlsa), whole period | 18 ms | 32 ms |
| Events, a word that is nowhere, whole period | 11 ms | 37 ms |
| Events, a field (`LogonType:7`), whole period | 167 s | 31 ms |
| Events, a program (`process.name:certutil.exe`), whole period | 26 ms | 22 ms |
| Events, `failure not ip:10.0.0.0/8 not user:(root or admin)`, last 7 days | 706 ms | 24 ms |
| Events, part of a word (`*katz*`), last 24 hours | | 2.5 s |
| The six fields beside the events, last 24 hours and last 30 days | | 280 ms |
| Events over time, last 24 hours | | 66 ms |
| Events over time, last 30 days | | 1.3 s |
| Events over time, `outcome:success`, last 30 days | 26 s | 12.5 s |
| Overview, last 24 hours | | 143 ms |
| Overview, last 7 days | | 0.88 s |
| Overview, last 30 days | | 4.0 s |
| ATT&CK matrix, last 30 days | | 15 ms |
| Alerts, last 30 days | | 5.2 ms |
| Events of one alert | | 14 ms |
| Hosts | | 184 ms |

- **A page of events takes less than a tenth of a second,** whatever is looked for, when an index knows it. The slowest took almost three minutes, because PostgreSQL chose to read the events one by one ([S20-13](decisions/S20.md#s20-13--which-way-is-shorter-is-looked-at-and-not-guessed-2026-12-24-s20)). What was already fast pays from 2 to 26 ms for the look at the newest thousand events that says which way to go. The rows without a number before did not change.
- **What has to read many events takes seconds.** A part of a word reads its day, 345,000 events. Counting thirty days of something that nearly every event says reads ten million, which are 10 GB, from the disk. The Overview of thirty days counts them too, by their indexes.
- **PostgreSQL needs more shared memory than Docker gives,** or the Overview of thirty days fails ([S18-06](decisions/S18.md#s18-06--ninety-days-of-35-hosts-on-a-laptop-2026-12-24-s18)).

## Many hosts at once (S48)

Everywhere else in this document one program sends the events as fast as it can. An organization is something else: many machines that send a little each, all day long. `npm run soak` does that ([decisions/S48.md](decisions/S48.md)). Every host has its own token and sends what the demo's generator writes for it when the hour of each line comes, every five seconds, as Fluent Bit does with the configuration that Ámbar writes.

### A thousand hosts for a quarter of an hour

994 of them, twenty-eight times what Ámbar was made for, on the two cores of the other tables, where PostgreSQL and the program that sends were too. In the middle the server was stopped for a minute, as in an upgrade.

| | |
| --- | ---: |
| Time | 18 minutes |
| Events sent, and events stored | 142,372 and 142,372 |
| Requests that brought them | 38,849 |
| A request: median, 95 %, the longest | 6.9 ms, 40 ms, 1.06 s |
| Part of the time that the server was working | 11 to 14 % |
| Told to wait | 40 before the stop, 2,920 after it |
| Memory of the server: at the start, the most | 242 MB, 395 MB |
| The longest that an event waited for the rules | 12 s, ten of them for those of slower machines |

When the server came back everybody sent at once what they had kept. It takes 16 requests at the same time and tells the others to come back in five seconds, so in less than two minutes everything was as before. No attack of the generator begins and ends in those minutes, so the rules had nothing to find.

### What machine to ask for

A request costs 2.9 ms of processor, 1.65 in the server and 1.25 in PostgreSQL, and each line after the first in it 0.09 ms more. In the demo's company each host sends one every 28 seconds, with three lines. In its busiest minute there are five times as many.

| Hosts | Events a day | Requests a second | Of one core, in the busiest minute | Disk for 90 days |
| ---: | ---: | ---: | ---: | ---: |
| 35 | 345,000 | 1.3 | 2 % | 30 GB |
| 100 | 980,000 | 3.6 | 6 % | 85 GB |
| 350 | 3.4 million | 13 | 21 % | 300 GB |
| 1,000 | 9.8 million | 36 | 60 % | 840 GB |

The disk of 35 hosts was [measured](#ninety-days-of-35-hosts-s18), and the rest is worked out from the numbers above. Two of every seven hosts are busy web servers here. With others the number to look at is the one of events a day: the home lab, which is a handful of machines, wrote 38,000 on two days and 323,000 on another ([notes of 0.3](releases/0.3.0.md#checked-with-real-data)).

- **Up to a hundred hosts, 2 cores, 4 GB of memory and an SSD.** Ninety days of 35 hosts were searched with less than that.
- **For more, 4 cores and 8 GB, and 16 GB for a thousand.** It is not for those who send, who fit in one core. It is for whoever searches: what they ask about most is the last day, which with a thousand hosts is 9 GB, and what is in memory answers at once.
- **What takes long is to count what a search finds in a month.** The chart over `outcome:success` for thirty days, which nearly every event says, took 12 seconds with 35 hosts. The Overview adds up [days that are counted already](#days-counted-once-s53). The other pages, and a search for anything that an index knows, take the same with many hosts as with few.
- **One server is enough**, and one process of it.

## Days counted once (S53)

A day that ended does not change, so what the Overview says of it is counted once, two hours after it ends ([ARCHITECTURE.md](ARCHITECTURE.md#823-what-the-events-of-a-day-add-up-to-s53-migration-032) §8.23). It reads only the events of today and of the part of the first day that is in its range. The same thirty days of seven hosts, 2,074,697 events, with the counts and without them, the median of seven times:

| Overview | Reading the events | With the days counted |
| --- | ---: | ---: |
| Last 24 hours | 29 ms | 30 ms |
| Last 7 days | 131 ms | 40 ms |
| Last 30 days | 450 ms | 83 ms |

Counting a day of 69,000 events takes 44 ms. The counts of the thirty take 7 MB, a three-hundredth of the events, and nearly all of it is the list of their 85,000 addresses. With 35 hosts there are five times as many, so the four seconds of the [laptop](#ninety-days-of-35-hosts-s18) should be less than one. That was not measured again there.

## The target of the phase

- **Size.** 35 hosts like the demo's with 90 days to search: 31 million events.
- **Disk.** Under 1 GB per million events, indexes included. It was 1.66 GB when this was written and is 0.95 since S20b.
- **Searches.** Everything in the tables above in under a second with those 90 days stored, except the Overview of 30 days, in under two. On a laptop with 3 GB of memory for them, every page of events and everything about the last 24 hours and the last 7 days is, but for a part of a word (2.5 s). What counts thirty days was not: 1.3 s for the chart of the events, 4 for the Overview, which [adds up counted days](#days-counted-once-s53) since S53, and 12.5 for the chart of what nearly every event says. The figure in the [roadmap](ROADMAP.md#phase-2--storage-and-search-at-scale-03), 24 hours in under two seconds, is met for all that an index knows.
- **Retention.** A day removed in under a second while events keep arriving, and its disk given back. Met by S19.
- **Ingest.** It was to be no slower than in S18, and it is not: side by side, the server takes in an eighth fewer events a second than before the search language. It is two thousand times what 35 hosts write, so an event found by anything it says is worth more (S20b-05).

## What is not measured

- **100 million events.** They ask for 100 GB of disk. The command needs only `--days` and `--sites`.
- **A disk that spins.** Where the events do not fit in memory, they come from an SSD.
- **A whole day of many hosts.** The longest was 107 minutes with 70, twelve times as fast, until the machine was turned off: 619,000 events, with the memory of the server between 211 and 300 MB from the first minute to the last. `npm run soak -- --hours 24` needs a machine that is only for that.
- **Several people at once in the rest of the dashboard.** Searches were measured while events arrive; the Overview and Hosts were not.
- **A real organization.** The lab's own installation can be measured with `--reuse` on a copy of its database.

## Run it

```bash
docker compose exec postgres createdb -U centinela capacity
npm run capacity -- --database-url postgres://centinela:centinela@localhost:5432/capacity --days 30
```

Many hosts at once are sent to a server that is running and is only for this, since its events stay:

```bash
AMBAR_USER=admin AMBAR_PASSWORD=… npm run soak -- --url http://localhost:3000 --hours 1
```

`--sites 142` are 994 hosts, and `--speed 12` twelve hours of logs in one. At the end it says whether every line is stored and whether every attack has its alerts.

Thirty days of one site take about six minutes to load and need 5 GB free. A database from before migration 010 can be measured with `--reuse` after it migrates. `--sites 5` gives the 35 hosts. `--reuse` measures the same events again without loading any, for example after changing an index. The database is only for this: drop it afterwards.
