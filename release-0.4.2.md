Whoever attacks decides how long a text is, and every version until now looked at the beginning of a long one. This version reads it to its end. It also reads the web log that each one has, wherever it is, and says how to take a machine out, or the whole of Ámbar.

It closes no phase of the roadmap. For that, a pilot still has to run two weeks in a real network, and somebody who did not write Ámbar has to install it from its guide alone.

**Who has an earlier version should upgrade for what is under [Fixed](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.2/docs/releases/0.4.2.md#fixed).** Somebody could keep an attack from being seen by putting something long before it, or beside it.

## What is new since 0.4.1

The web log that each one has:

- **Add a host** asks where each web log is, with the usual folders already written. Until now a site with a log of its own, the HTTPS of an Apache on Red Hat, which goes to another file, and a server in a container were lost without a word.
- The logs of Nginx Proxy Manager, Caddy and Traefik, and two more formats of Apache.
- When a log that was chosen never comes, its host says which one is missing and what to change.
- An event says which site was asked for, or which file it came from when the format does not have the site.

Whoever leaves:

- A host is retired from its panel. The keys that are only its own stop working, nobody is told that it went silent, and the panel has what to delete in that machine. What it sent stays until its day leaves.
- [INSTALL.md](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.2/docs/INSTALL.md#removing-it) says how to remove Ámbar without leaving anything behind.
- [PILOT.md](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.2/docs/PILOT.md) is for whoever wants to try it for two weeks: what it sees, what leaves the network, whom to tell, what to do each day and how to leave.

Long texts:

- An alert when a web request is too long to be read to its end, with the address that it came from.
- The page of an event says when something of it was left out. A long value has a box of its own that scrolls, where a script was a column of hundreds of lines.

## Fixed

What was not seen:

- A rule looked at the first 8,192 characters of a field. `vssadmin.exe` with 20,000 spaces before `delete shadows /all` raised nothing. Neither did an SQL injection at the end of an address of 8,130 letters, which a plain nginx takes and answers. A field has 32,767 characters now, which is what Windows takes in a command, and a rule that looks for its words in the whole line has all that the line says.
- A line of Windows with more than 65,536 characters was refused. A command with 5,500 accented letters behind it made one, so for the rules it had not run. The words of a rule of a mailbox did the same in Microsoft 365.
- A delivery of more than 5 MB was refused whole, and Fluent Bit throws away what is refused. Whoever visits a site behind Caddy, or has an account in a Linux machine, can make one that long, and what others did in the same seconds went with it. It is read line by line now, and what does not fit is counted on the page of the host.
- An alert about a program in a folder with a path of 3,000 letters could be lost, because the database did not take its key.

The rest:

- Storing an event with 8,000 letters together, such as an address that somebody makes long, took the database 27 ms where another event takes 0.15. It takes 1 ms.
- Each time that the containers were made again, an empty volume of Docker without a name was left. The ones that are there already stay.
- On a phone, what a panel asked came up behind its buttons.

## Checked with real programs

nginx 1.24, Apache 2.4.58, Caddy 2.10.2 and Traefik 3.8.3 got the same requests, and Fluent Bit 5.2.2 sent their logs with the configuration that the dashboard gives. The long requests went to a real Caddy and a real nginx, and the long entries of the journal to a real journald. In each case it was tried without the fix first, and the attack was lost.

An installation of 0.4.1 with containers went to this version while a machine sent a line every second. The server did not answer for seven seconds, and every line was there at the end. The two attacks behind a long text raised nothing before, and raised their alerts after. Then the machine was retired and its next line was refused, and what the guide says to remove Ámbar left no container, no network and none of its volumes.

The home lab went from 0.4.0 to 0.4.1 on 27 December with its events inside. A script counted the events of each day and the alerts before and after, and they were the same.

## Numbers

- 7,092 tests in 349 files. Lint, type check, migrations, tests and build pass in a fresh clone on two CPUs.
- The demo data set: 24 of 24 attack scenarios detected, and no high or critical alert from background traffic.
- SigmaHQ's regression samples for Windows: 479 of 493 events match, and all of the 457 files pass. Three of them had never passed, because what their rule looks for is near the end of a long script.
- The test events of the response guides: 11,914 of 11,932 say what they should, and those of Ámbar's own rules all 217.
- Engine throughput on two CPUs (Intel Xeon at 2.10 GHz, Node.js 22.23.5), measured on 27 December, three runs alternating with 0.4.1, is the one of 0.4.1. The Linux and web mix runs at 129,605, 133,880 and 115,295 events per second (0.4.1: 112,528, 131,613 and 123,946). The Windows mix runs at 22,255, 21,867 and 20,110 (0.4.1: 19,620, 22,801 and 21,376).
- A command of Windows with 32,767 characters takes 2.7 ms with all the rules, and 3 ms to store. One of 200 takes 0.1 ms.

## Upgrading from 0.4.1

Copy the database first, with `sudo ./deploy/ambar backup`. Then `sudo git pull` and `sudo ./deploy/ambar apply`.

1. The migrations 039 and 040 run by themselves. Neither touches the stored events, so they take a moment with any number of them.
2. Nobody has to sign in again, and no setting changes.
3. The hosts that are connected go on with the file that they have, and what is fixed is fixed for them too. One that sends its journal or a web log gains something if you add it again with the same name. The new file cuts an entry of the journal that is far too long before sending it, and it reads the web logs where you say that they are.
4. With a reverse proxy of your own in front of Ámbar, let bodies of up to 256 MB through to `/api/ingest`. The one that comes with it does already.
5. The rules see more than before, so a long script or command that is normal there can raise an alert that you did not have. An exception takes it out.

## Known gaps

- The long commands were tried with events written as Fluent Bit writes them, and not in a real Windows.
- There is always a longer text. A web request of which something was not read raises an alert by itself. A command of Linux of more than 32,767 characters does not, because the ones that build a program are often that long. Its event says that something of it was left out.
- An entry of the journal of more than a megabyte is refused by the server, and so is what a collector sends of a message that long. They are counted and kept on the page of the host.
- Nobody has tried it with a real FortiGate, nor with a real MikroTik, nor with a domain controller of our own. What there is are the references of their makers and what others published.
- What a device sends by syslog is not encrypted when it is connected from the dashboard. The collector with a configuration of its own takes TLS.
- One installation is of one organization. Several that cannot see each other are phase 5.
- Passkeys were tried with the ones that Chrome makes for tests and not with a finger, signing in with a provider with one made for the tests, and the summaries of an AI with no real model.
- The installer was tried with stand-ins of the official images, and not with a certificate of Let's Encrypt.
- Nobody outside of the project has tested its security, and nobody outside of it has used the dashboard yet.
- The images are built in the machine of whoever installs. Nobody publishes them signed yet.
- The response guides were written with AI and no person has reviewed them, which the dashboard says beside each one.
