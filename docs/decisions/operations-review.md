# Operations review: installing, upgrading, the copies and holding up

A session that had written none of it read S43 to S46 on 25 December: the installer, going from one version to another, the copies and the health page, with the containers and the measures of `docs/CAPACITY.md`. It was read as the only person of systems of a company would meet it on a Friday at six, when something goes wrong. It was done on the branch `review/operations`, from `main` at `b54f260`. Each suspicion became a test that failed, or a measurement, before any code changed. Nothing was added that the product did not do.

S48 (how many hosts it holds) came to `main` when the rest was done. It is merged here, and its long run was repeated. Before that, what `docs/CAPACITY.md` measures was measured again, and the server was fed through its own API to see what its memory does. S53 (the days that are counted once) and what the other reviews of these days fixed came last and are merged too: nobody read them here, and every number of this review is from before them.

The copies were tried against a PostgreSQL 16 of their own, on small ext4 disks made for it: one that fills, and one read as it was at the moment that a copy was said to be good, which is what a power cut leaves. The installer was tried with the Docker that the tests put in its place. Docker itself ran on the machine, with images made from nothing: the official ones could not be reached, so nothing here was seen with the real PostgreSQL, Caddy and nginx of an installation.

## OPS-R01 — After a power cut, the copy that was good was not on the disk, and no other one was taken (2026-12-25, review)

Severity: high. A copy got its name after `sync "$FOLDER"`. With the name of a folder, `sync` keeps the names that are in it and nothing of what they have: it is one `fsync` of the folder (seen with `strace`). On an ext4 read as it was when the script said `the copy 20261225T153110Z is good`, that copy was still `copies/.partial`, and `settings.tar`, `certificates.tar`, `counts.tsv`, `events`, `migration` and `files.sha256` had 0 bytes. Only what `pg_dump` writes was whole, because it syncs its own file. The database had the row of a good copy.

What follows is worse than one lost copy. The next night the last copy that the database knows is not in the folder, which is what a disk that is not mounted looks like, so nothing is written (`moved`). No copy is good while none is taken: every night after that one said the same, for ever. The window is about half a minute after a copy ends, which is how long Linux may keep in memory what nobody asked it to write.

Now everything that a copy has is written to the disk (`sync --file-system`) before it gets its name, and its name before the database is told. The name of a copy that was not good is written too, so that a power cut does not give it back the name of a good one. Read at the same moment, the disk has the copy with its name and every file is as its SHA-256 says. Test: `test/deploy/backup.test.ts`, "has all of a copy on the disk before its name, and its name before the database knows".

## OPS-R02 — No copy was taken after one was brought back (2026-12-25, review)

Severity: high. A database does not have the row of the copy that it comes from, which was written after it was read. The last good one that it knows is the one before, and that one may have left the folder: of a day that ended only its last copy stays. That is the case of the copy that `apply` takes before a version changes the database (S45-07). Two days later it is alone in its day, and whoever goes back to it gets a database whose last copy is gone. Seen with two copies and the first one removed as `forget` removes it: after `restore`, every `now` ended with `the last copy is not in the folder: is its disk mounted?`.

Two changes. The copy that comes back is written down as the last good one (`came_from`), so the page also says of when the data is. And the folder is refused only when it has no copy at all, which is what a disk that is not mounted leaves: with other copies of it there, the script goes on and its log says which one is missing. That covers what the first change cannot: a database brought from another machine, which speaks of the copies of that one in a folder that can have the same name, and a copy that somebody deleted by hand. It changes what S45-04 decided, and `ARCHITECTURE.md` §8.18 says it now. An empty folder is still refused. Tests: `test/deploy/backup.test.ts`, "goes on taking them after one was brought back, also when the one before it has left" and "goes on in a folder that has its copies, though not the last one that the database knows".

## OPS-R03 — A version that changes the database started without its copy when Ámbar was stopped (2026-12-25, review)

Severity: high. `apply` asked the database for its last change, and when it did not answer it went on: that was meant for a new installation, which has no database. A database that is stopped does not answer either. "Stop it, bring the new version, start it" is what many people do, and then the new version changed the database with no copy to go back to and without a word, which is what S45 says cannot happen. Now a machine that has the volume of the database starts it to ask, and stops if it does not start. Test: `test/deploy/ambar.test.ts`, "takes one before the change also when Ámbar was stopped to put the new version".

## OPS-R04 — A version of before started on a database that a newer one had changed (2026-12-25, review)

Severity: medium. After `git checkout` of an older version, `apply` built it and started it. The server only looks for changes that it has and the database does not, so it found nothing to do: `npm run db:migrate` on a database with a change that the folder does not have says `Database is up to date` and ends with 0. What an older server does with tables that it does not know is not written anywhere. `apply` now refuses before it builds or stops anything, names the change, and says the two ways out: bring the newer version, or bring back the copy of before with `restore`. Test: `test/deploy/ambar.test.ts`, "does not start a version of before on a database that a newer one changed".

The server itself still starts on such a database, for whoever runs it without the installer (see "Left open").

## OPS-R05 — Whoever starts processes on a host chose how much memory the server holds (2026-12-25, review)

Severity: medium. To complete the command line of a parent (S15b), the pipeline keeps the starts of the last processes of Sysmon for Linux, up to 8,000,000 characters. What a parser reads from a line is a piece of it, and V8 holds the whole line while a piece of 13 characters or more is held. So the limit counted the command lines, and what stayed in memory were the events that they came in.

Found by feeding a server through its API: 5.4 million events of 35 hosts in ten minutes, about 9,000 a second, with no request told to wait. What was left after each full collection of memory went from 155 MB to 202 MB and did not come down when the events stopped. Between two pictures of its memory, at 1.4 and 4.1 million events, 28.5 of the 31.7 MB that it grew were text: 17,741 more texts of 1 to 10 kB, and the ones that were looked at were events of Sysmon of 1.5 kB, held through pieces of them. With the events of the demo that would end near 100 MB, 61,000 starts, where the code says 16. With lines of 64 kB, which a line may be, and a short command line, it would be 90,000 of them, about 6 GB. Anybody who can start processes on a host that sends Sysmon chooses that, and so does whoever has its token.

What is kept is now a text of its own, for the name of the process and for its command line. Test: `test/pipeline/parent-command-lines.test.ts`, "keeps what its limit counts, and not the lines that the values were read from": 2,000 starts with lines of 32 kB held 64.8 MB, and hold under 8. Fed again in the same way, the server had 152 MB left after each collection from the second minute to the last one, and 151 when the events stopped.

## OPS-R06 — The proxy could read every file of the machine (2026-12-25, review)

Severity: medium. It needs somebody inside the proxy first, and the proxy is the container that the network reaches. It had `DAC_READ_SEARCH`, to read the key of a certificate of the organization when somebody who is not root installed it. With that capability Docker's own filter lets a container open a file by its number in the disk (`open_by_handle_at`), from any folder of that disk that the container was given. With Docker 29.10.2 and the options of the proxy in `deploy/compose.yml`, a program that had only a folder like `deploy/certificate`, read-only, read a file with mode 600 outside of it. Without the capability: `Operation not permitted`. On an installation that is whatever shares a disk with that folder: `deploy/.env` with every secret, `/etc/shadow`, and most often the files of the database and the copies.

The proxy now has only the capability for its two ports. It reads the key as its owner, so the installer leaves `deploy/certificate` to root (`own_certificate`), and asks for `sudo` when it is not root and could not. Seen with Docker: a key of root is read without the capability, and one of another user is not. A Docker that runs without root is left as it was. This changes what an installation may do: `--certificate files` without `sudo` is refused, and one that was installed so says to run `sudo ./deploy/ambar apply`. Tests: `test/deploy/ambar.test.ts`, "gives the proxy, which is what the network reaches, no way to read the files of others" and the two of "the key of a certificate of the organization".

## OPS-R07 — `restore` changed the machine before it looked at the copy (2026-12-25, review)

Severity: medium. The container that brings a copy back compares its files with their SHA-256, and it runs last. By then Ámbar was stopped, `deploy/.env` was the one of the copy and the proxy had its certificates. A copy with one file that its disk changed left the machine half way to another one, and the message said that the database was not whole when nothing of it had been touched. The installer now compares the files first, says which one is not as it was written and that nothing was changed. Test: `test/deploy/ambar.test.ts`, "looks at the files of a copy before it changes anything of this machine".

## OPS-R08 — Going back found only the copies of the newer version (2026-12-25, review)

Severity: low. The guide said `restore --replace` after the checkout of the version of before, and since the review of the documents it says to name the copy with `--copy`. With a night in between, the last copy is one that the newer version took, and without a name `restore` answered `That copy is of a newer version of Ámbar. Bring that one first: git pull`, which is the version that somebody is leaving. It did not say which copy could be read. Now `restore` takes the last copy that this version can read, says that there are newer ones, and names it when another is asked for with `--copy`. Test: `test/deploy/ambar.test.ts`, "goes back to the last copy that this version can read, and says that there are newer ones".

## OPS-R09 — A disk of the copies with no room was a database that could not be read (2026-12-25, review)

Severity: low. Only what `pg_dump` could not write asked whether there was room. On an ext4 that fills, what the page said depended on which write found the end:

| Free in the disk of the copies | Before | Now |
| --- | --- | --- |
| nothing | `folder` | `folder` |
| 4 and 8 kB | `dump` | `folder` |
| 12 to 96 kB | `folder` | `folder` |
| 128 kB | `dump` | `folder` |
| 160 kB | `folder` | `folder` |

`dump` is "the database could not be read whole", which sends whoever reads it to the wrong disk. Now any step that ends without saying why asks whether a megabyte still fits. Test: `test/deploy/backup.test.ts`, "says that the folder has no room also when it is a small file that does not fit".

## OPS-R10 — Half of the days never came back a second time (2026-12-25, review)

Severity: low. Each night one of the days that the copy did not write is brought back with the new ones, "so with 90 days each file comes back every three months" (S45-03). It was chosen by the number of the night, which moves by one each night, and so do the days. With an even number of them, half are chosen twice and half never: 155 of 310 days in 400 nights with a history of 90, and none with 89. Every file is still tried the night that it is written, and its SHA-256 is looked at each night, so this is a second look that was not there. Now it is the day in the middle, which each day is once while it is kept. Test: `test/deploy/backup.test.ts`, "brings back each day of before once while it is kept, however many there are".

## OPS-R11 — The copies said that they have every event (2026-12-25, review)

Severity: low. The note in their folder and the guide said so. They have what the database had. With `EVENT_ARCHIVE_DIR`, the days that left the database are in another folder, which no copy has. A database brought to another machine without that folder lets no other day leave (S22-04), so it grows, and `restore` said nothing of it. The note and `INSTALL.md` say it now, and `restore` says it when the settings of the copy have an archive. Test: `test/deploy/ambar.test.ts`, "says that the archive of events is not in the copies, when there was one".

## OPS-R12 — The copies stopped on the night that the clocks go forward (2026-12-26, review)

Severity: low. Where the clocks change, an hour of one night of the year is not there, and `date` ends with an error for it. With the copies at that hour, `BACKUP_TIME=02:30` in New York or in Madrid, the script ended when it asked for the next one, and its container started again and again from the copy of the night before until the day after. A copy was still taken in between, when a day had gone by without one. The moment of a copy whose hour is not there is now counted from noon, which every day has, so that night it is an hour away from its time. Test: `test/deploy/backup.test.ts`, "goes on through the night in which the clocks go forward and its hour is not there".

## What was looked at and is as it says

- **A change of the database that dies in the middle.** A server of the new version was killed in the middle of its changes, while it waited for a table that another session held, on a database of 0.1.0: the database had its 3 changes and its tables were as before. Started again, it ended whole. Two servers started at once: one applied the 28 changes and the other one waited and found nothing to do.
- **Copies of older databases.** A copy of the databases of 0.1.0 and of 0.3.0, taken with this script, comes back with the same in every table.
- **What a power cut leaves of the days of events.** `pg_dump` syncs each file before it has its name, so a day is whole or is not there.
- **The secrets.** `deploy/.env`, what is left of it before a restore and what is written while it changes have mode 600, the key of the certificate 600 in a folder of 700, and the settings of a copy are read from a file of the installer's own.
- **Cutting the installer.** After a cut before the settings are written, `install` begins again. After one, `install` says that it is installed and that `apply` goes on. Deleting `deploy/.env` to begin again is refused while the volume of the database is there.
- **The containers.** `deploy/compose.yml` is taken by Docker Compose 5.8.1. Nothing publishes a port but the proxy, the database is in a network without a way out, and no other container has the capability that opened files by their number.
- **The measures of `docs/CAPACITY.md`.** Thirty days of one site, 2,074,697 events and 2,100 alerts, on two processors: 9,200 to 10,200 events a second, as fast with two million stored as with none (the document says 8,000 to 8,600), and 1.05 GB for each million right after loading them (0.95 once the day has ended).
- **The long run of S48.** 994 hosts for 18 minutes, with the server stopped for a minute in the middle, as in `docs/CAPACITY.md`: 136,354 events sent and 136,354 stored. A request took 3.6 ms, 7.5 ms for 95 % of them and 406 ms the longest; 18,114 were not answered while it was stopped and 720 were told to wait. The memory of the server went from 281 MB to 406 at the most (S48: 242 and 395). What was left after each full collection was 144 to 148 MB from the third minute to the last one, before the stop and after it.
- **The health page.** The problems that it knows are computed when it is asked for, and `test/health/status.test.ts` breaks each of the pieces that S46 lists. Three of them were broken on a server that was running. A disk that filled was `disk_full` at the next sample, 48 seconds later. A copy that failed was `copies_failing` at once, and so was a good one of 40 hours ago. With the database stopped the metrics said `centinela_database_up 0` and `/api/health` answered 503, and the samples went on when it came back. What the page does not know of is in "Left open".
- **The tables of S53 in a copy.** The days that are counted once are in a copy and come back with it: 20, 20,000 and 2,000 rows before and after.

## Left open

For David to decide, in the order in which they would help:

- **Trying a copy can need as much room as the database.** The last change of the database is in the name of each day, so the night after a version that changes it every day is written again and every day is brought back: the trial is then all of the database, in a volume that is in the disk of the database. Measured: the trial of a database of 139 MB took 238 MB at its highest. When it does not fit, the copy is `trial`, "it was taken, and it could not be brought back", and only the log of the container says that there was no room. The same on the first copy of a large installation and after a restore. Either the guide says that the disk needs that room, or the trial looks at the room first and tries the days that fit, keeping which ones were left for the next nights. **Resolved** in [S58-01](S58.md), with the second.
- **A new disk in the place of the one of the copies.** An empty folder is refused, rightly, and nothing says how to begin again in it: a folder with another name in `BACKUP_DIR`. One line in the page and in the guide. **Resolved** in [S58-06](S58.md).
- **The long run does not see a memory that grows slowly.** It reads the memory of the process, which goes up and down with what waits to be collected, and a thousand hosts write 140,000 events in a quarter of an hour: OPS-R05 took millions of them to show. What is left after a full collection (`node --trace-gc`) is the number that says it, and `--speed` is the way to get to the millions.
- **Nothing watches what watches.** The signs that become alerts are read from the samples of each minute, and "nobody is looking" when there is none for five minutes. If the sampler or the monitors stop, the page goes on saying that it works with the numbers of before. A sign for "no sample in five minutes" is small. **Resolved** in [S58-03](S58.md), also for the notices and the actions.
- **A certificate of the organization that is about to end.** When it ends, every host stops sending and the page says nothing until the hosts are silent, a day later by default. **Resolved** in [S58-02](S58.md).
- **The server starts on a newer database** when it is run without the installer. It could refuse as `apply` does. It would also stop whoever goes from one branch to another with one database. **Resolved** in [S58-05](S58.md): it refuses in production, and warns in development.
- **A copy has its good name before it is tried.** One that was killed during its trial is the one that `restore` takes by default. Its files are whole and bringing it back counts its rows again, so it is found then.
- **`.env.before-restore` is written over** by a second `restore` after one that failed, so the settings of before the first one are lost. **Resolved** in [S58-06](S58.md).
- **PostgreSQL keeps the capabilities of its image,** fourteen where it uses five, the web server can write in its own files, and the images of the base are named by their version and not by their sum.
- **`check` says that the copies are well** when the last one failed and there is a good one of less than 36 hours. **Resolved** in [S58-06](S58.md).

## What could not be checked

- **An installation with its real containers,** from `install` to `restore`: Docker Hub cannot be reached from where this was done. The capability of the proxy was seen with Docker and a program in the place of Caddy, which is not Caddy reading its key.
- **Let's Encrypt,** which needs a name that the Internet reaches.
- **A power cut on a disk that is not ext4,** or on a folder of the network.
