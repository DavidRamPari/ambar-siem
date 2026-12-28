# Connect-and-leave review: connecting a machine, retiring it and taking Ámbar away

A session that had written none of it read S65, S67, S68 and S69 on 27 December: the file that each machine is given, the devices that send by syslog, retiring a host, taking Ámbar away, and the page for whoever tries it for two weeks. It was read as the only person of systems of a company would meet it: twenty machines to connect, one that breaks, another one in its place, and at the end the choice of keeping Ámbar or removing it. It was done on the branch `review/connect-and-leave`, from `main` at `1e872c0`, with `6a03148` merged in at the end. Each suspicion became a test that failed, or a measurement, before any code changed. Nothing was added that the product did not do.

Everything ran on the machine of the review, against its own copy and a database of its own:

- A server of this branch, a Fluent Bit 5.2.2 compiled from its code, with the file and the steps that the dashboard gives, a real systemd-journald, nginx 1.24, Apache 2.4.58 and an sshd, and a network apart with several addresses that played the firewall and the other devices.
- An installation in containers, made with `deploy/ambar install` as the guide says, used and taken away twice. Docker Hub cannot be reached from there, so the four images that Ámbar is built on were made here: PostgreSQL 16.2 and nginx 1.24 of Ubuntu, the Caddy 2.10.2 of its release in GitHub and the same Node 22.24.0, each with the entrypoint, the volumes and the user of the official image. What that leaves unseen is at the end.

## CONNECT-R01 — One device with an IPv6 address left the collector deaf to all of them (2026-12-27, review)

Severity: medium. The collector of the installation listens with one socket for the IPv4 devices and another for the IPv6 ones. On a machine whose kernel has no IPv6, as some hardened servers and the machine of the review, the second one cannot be opened (`listen EAFNOSUPPORT :::5514`). The collector then stopped the ones of before and listened to nobody: adding a switch by its IPv6 address made the firewall that worked a minute before be refused its connection. It went on asking the server for its devices every fifteen seconds, so `GET /api/devices` said `on: true, working: true`, and no alert of the collector could be raised.

Now it listens to the devices that it can, and its log names the ones that it cannot. When a new list cannot be listened to at all (a disk that is full, for one), it goes on with the devices of before that are still in it, and tries the same list again after ten minutes and not every fifteen seconds. The list that it remembers for a start without the server is the last one that it could listen to. Tests: `packages/collector/test/managed.test.ts`, "when one device cannot be listened to". Seen again with the real collector: the firewall is heard, and the log says that `sw-v6` is not.

The dashboard still shows such a device as one that has not sent yet (see "What can be better").

## CONNECT-R02 — A device that writes without end pushed out what the others had waiting (2026-12-27, review)

Severity: medium. While the server does not answer, the collector keeps on its disk what arrives, up to 1 GiB, and past that the oldest went first, whoever had sent it. So the one that sends the most decided what was left of the others. Measured: a firewall with 100 messages waiting had none after another sender wrote three times what fits (`dropped: { firewall: 100, noisy: 2201 }`). That is what somebody who has got into a noisy device wants of the firewall's messages, and it is also what a loop of logs in a switch does without anybody wanting it.

What goes first now is the oldest of whoever has the most waiting. The same measurement leaves the 100 of the firewall (`dropped: { noisy: 2201 }`). Test: `packages/collector/test/spool.test.ts`, "drops of the sender that waits with the most, not what the others wait with". `ARCHITECTURE.md` §2.4, `THREAT_MODEL.md`, `SECURITY.md` and the guide say it.

## CONNECT-R03 — Two kinds of long entry of the journal still left no event (2026-12-27, review)

Severity: medium. S69-04 cuts in the machine an entry that somebody made endless, so that it arrives as an event with who wrote it. Two entries that any user can write went through that filter and did not arrive:

- **A thousand fields whose name begins with `SYSLOG_`.** The filter kept every field with that beginning as "what syslog says of it". journald takes a thousand fields of any name. An entry with a thousand of 70 KB went on with 64 MB: Fluent Bit took 626 MB to send it where the same entry with other names takes 387, and the server, which reads no line of the journal of more than a megabyte, answered `line too long`.
- **Bytes that are six characters once written.** The filter counted bytes and let 256 KB pass. Fluent Bit writes a control character as `\u0001`, so three fields of 65,000 of them, 195 KB that the filter did not touch, were a line of 1.17 MB, rejected in the same way.

In both cases nothing said who had written the entry, which is the reason of S69-04. What others wrote before and after it did arrive.

Now an entry whose names and texts are more than 128 KB goes on with what journald itself wrote, whose names begin with `_`, and the six fields that the parser reads of what a program wrote. If that is still more, those six are cut at 8 KB, which is what the server keeps of a message. Six times 128 KB is under the megabyte of the server. The event of Sysmon for Linux, 64 KB with its line again in `SYSLOG_RAW`, is as before. Tests: `test/shippers/fluent-bit.test.ts`, "the filter that cuts an entry of the journal that somebody made endless": they run the filter itself, in Lua, on the entries above. In the real Fluent Bit both entries arrive now with the user that wrote them, and it takes 407 MB.

## CONNECT-R04 — Taking Ámbar away left the volume of the collector, with the devices and their last messages (2026-12-27, review)

Severity: medium. `compose down --volumes --rmi local` "takes the data away too, for ever". Docker Compose takes the volumes and the images of the services whose profile is on, and the collector is on only while syslog is. After `syslog on` and `syslog off`, the two commands of the guide left `ambar_messages` and the image `ambar-collector` (seen with Docker 29.10 and Compose 5.8). The volume has `devices.json`, with the name and the address of each device, and the last file of what each one sent, which stays there after it is delivered. `docker system prune --all`, which the guide gives next, does not take volumes.

`./deploy/ambar compose down` is asked for with that profile on now, whatever its state, and the same two commands leave nothing. Test: `test/deploy/ambar.test.ts`, "leaves with the rest when Ámbar is taken away, also when it is off".

One volume can still stay: `ambar_archive` when `EVENT_ARCHIVE_DIR` was set after the installation, and `ambar_backups` when `BACKUP_DIR` was taken out and written again. The first one is always empty; the second one has copies. The guide has one more command that shows what Docker still has of Ámbar, by the label that Compose gives it.

## CONNECT-R05 — The page for whoever tries it said that Ámbar sees less than it does (2026-12-27, review)

Severity: medium. `PILOT.md` is what somebody reads before letting Ámbar into their network. "It does not see what is inside files or emails, nor the password that somebody types to sign in" was not so in three cases, each seen with a real event:

- **A password typed where the user name goes.** `ssh 'Clave-de-Ana-2026!'@host` leaves `Invalid user Clave-de-Ana-2026!` in the journal, and it is the user of two events, which a search finds. `SECURITY.md` says so of the evidence of a case; the page said the contrary.
- **The scripts of PowerShell.** A Windows host sends its PowerShell log unless somebody unticks it, and the steps of the dashboard ask Windows to write down whole scripts. The text of a script that ran, with the password that it had inside, is the field `ScriptBlockText` of its event.
- **The subject of a mail.** A record of the audit log of Microsoft 365 is stored as it comes, and the ones recorded in `test/connectors/m365-recorded.ndjson` have `Subject`.

The page says the three now, in both languages.

## CONNECT-R06 — What leaves the network was more than the two pages said (2026-12-27, review)

Severity: medium. "On the day that you install it, its machine downloads what it needs from Docker Hub and npm", and the guide named `install`, `apply` and `restore`. Three things were missing:

- **`syslog on` and `syslog off` build too, and every build asks Docker Hub.** `compose build --pull` asks it for what Ámbar is built on, with nothing of Ámbar changed and everything already in the machine. On the machine of the review, which cannot reach Docker Hub, `./deploy/ambar apply` ended in two seconds: `failed to resolve source metadata for docker.io/nginxinc/nginx-unprivileged:1.29-alpine`, `It could not be built`. So whoever opened the firewall for the day of the installation cannot change a setting nor turn syslog on afterwards (see "For David to decide").
- **With a certificate of the organization, the proxy asks the OCSP server that the certificate names.** With `--certificate files` and a certificate with that address, Caddy 2.10.2 sent it an `application/ocsp-request` when it started. It serves the same when nobody answers.
- **The list of the page** had the notifications and the summary of an AI, and read as all there is. A connector of Microsoft 365, a provider to sign in with and an action leave too.

Both pages say it now. `INSTALL.md` has the two rows in "Where it goes", and where syslog is turned on.

What was heard of an installation in use is in "What was looked at".

## CONNECT-R07 — An IPv4 address written as IPv6 with letters was another address (2026-12-27, review)

Severity: low. `::ffff:10.77.0.11` was taken for `10.77.0.11`, and `::ffff:a4d:b`, which is the same address, was not. So a second device could have the address of the firewall (`201`, where the dotted one gets `409`), and for PostgreSQL the two are different too. The collector takes both for one address and gives what comes from it to one device, so what the firewall sent could have had the name of the other one. Every way of writing an IPv4 address inside an IPv6 one is that IPv4 address now. Tests: `packages/shared/test/devices.test.ts` and `test/routes/devices.test.ts`, "takes the IPv6 way of writing an IPv4 address for that address, in letters too".

## CONNECT-R08 — A host called `..` could not be opened, changed nor retired (2026-12-27, review)

Severity: low. The name of a host has letters, digits, dots, hyphens and underscores, so `.` and `..` were names. A browser takes them out of an address before it asks (`/api/hosts/..` is `/api/`), and writing them as `%2e%2e` is the same, so the dashboard could add such a host and do nothing else with it: its panel did not open, and it could not be retired. A new host, and the `host` of what is sent, cannot be called so now. The ones that exist can still be asked for by whoever does not go through a browser. Tests: `packages/shared/test/hosts.test.ts`, `test/routes/hosts.test.ts` and `test/ingest/router.test.ts`.

## CONNECT-R09 — The guide deleted the file that it then sent its reader to (2026-12-27, review)

Severity: low. "Removing it" deleted `/opt/ambar`, and two paragraphs later said that the copies and the archive that went to another place are where `deploy/.env` says. That file was in the folder. The guide says it before the command now, in both languages. Test: `test/documents.test.ts`, "says where the copies and the archive are before it deletes the file that says so".

## CONNECT-R10 — The rehearsal asked a Red Hat for a group that it does not have (2026-12-27, review)

Severity: low. `sudo usermod -aG sudo prueba9` ends with `group 'sudo' does not exist` on Red Hat and its family, where the group is `wheel`, and the alert that the rehearsal is for does not come. The rule looks at both. The page names `wheel`.

On a Debian the rehearsal does what it says. With a real sshd and the journal, in an installation in containers: the ten users were tried from another address, an account entered and made `prueba9` with `sudo`, and the alerts were there in the same second and ten seconds later: _SSH password spraying from a single source_, _Successful SSH login after password spraying_ (critical), _New account added to a privileged group_, _User added to a privileged group_ and _Local user account created_.

## Decisions of the review

- **A dependency for the tests of the server:** `wasmoon`, Lua 5.4 in WebAssembly (MIT). The filter of CONNECT-R03 is 35 lines of Lua inside a YAML that Fluent Bit runs, and the tests compared its text. They run it now. Fluent Bit uses LuaJIT, which is Lua 5.1: the filter uses nothing that the two do differently, and it ran in the real one.
- **`.` and `..` are refused for what is new, and not in the address of an existing host,** so that one that somebody added before can be retired through the API.
- **What the collector does without IPv6** is to go on with IPv4 and to say it in its log. Refusing an IPv6 address in the dashboard was the other choice: the server does not know what the machine of the collector has.
- **`compose down` has the profile of the collector on.** It is the only command that the wrapper changes; `ps`, `logs` and the rest see what is on.
- **The focus after a panel is closed** was lost when the row that opened it had left the list, which is what retiring a host does. It was fixed here, and `main` brought S71-04 meanwhile, which looks after every such case. The change was taken out, and its test stays (`test/retired-hosts.test.tsx`).

## What was looked at and is as it says

- **The file of a Linux host, run.** Each choice of the form, with the real Fluent Bit and the commands of the dashboard as they are: the journal, `auth.log`, and the logs of nginx, Apache, Caddy and Traefik in their usual places, in `/srv/sitios/año-2026/tienda:8443=a@b+c~d/access.log` and with `*`. Every one delivered its lines, with the path of its file where it is not the usual one. A log that appears later is found within a minute and read from its beginning. Over HTTPS it checks the certificate against the authority that the dashboard gives with the file, which nothing else in the machine is asked to trust.
- **What is written in the form cannot change the file.** Names with quotes, line breaks and `${HOME}`; paths with a comma, `${`, quotes, `..`, brackets and the log of another source; an address with a user, a query, a backslash, or `http` to another machine: all refused with `400`.
- **The file of a Windows host, read.** Every option of `winevtlog` in it exists in Fluent Bit 5.2.2 with that name and that meaning, and `read_limit_per_cycle` is the most that its code takes. The service of the Linux package reads `/etc/fluent-bit/fluent-bit.conf`, so `fluent-bit.yaml` beside it is of Ámbar alone.
- **Who can send in the name of whom, by syslog.** Only the addresses that were added; what comes from another one is dropped and shown. Through the ports that Docker publishes, the collector sees the real IPv4 address of a device, over TCP and over UDP. A device that changes its address is refused, and shown, until somebody gives it the new one; from then on the old one is refused. Two cannot have the same.
- **A device that sends without end, with the server there.** One sent 400,000 messages a second over UDP for twenty seconds. The collector took its thousand a second, and each of the ten messages that the firewall sent meanwhile was in the server less than a second after it left.
- **A retired host cannot send.** Its Fluent Bit got `401` in its next delivery and dropped it. A key that is of others too, and the key of the server, are told when the host sent with them. In its first minute it stays retired; after that, what arrives with one of those keys puts it back in the list, which says that somebody had retired it. Added again, it is waited for until its first event.
- **The collector that stops** is `working: false` within a minute, and _Nobody takes what the firewalls send_ was raised eight and a half minutes after its last sign (see "What could not be shown" for which collector that was).
- **What an installation in use asks for outside.** For twenty minutes, with a machine and a firewall sending, alerts raised and the whole dashboard opened twice, the six containers asked Docker's DNS for each other (`postgres`, `server`, `web`, `proxy`) and for nothing else, and began no connection to anything but each other and the webhook that was added. The 21 pages of the dashboard, in both languages, made 1,476 requests, all to their own server.
- **A notification** has what the page says: how many alerts, and of each its title, its level, its host and its time, with the address of the dashboard. Nothing of the log, and no user of an event.
- **Taking it away, with the fix of CONNECT-R04.** After the commands of the guide Docker has no container, volume, network nor image of Ámbar, and what is left is what it was built on and the cache of the build. Nothing outside of `/opt/ambar` and the folder of the copies was written by the installer. In a machine that sent, the commands of the dashboard leave three empty folders and the program.
- **Both languages.** The dashboard has the same 3,212 texts in each, with the same values in them, and the ones of these screens say the same. `INSTALL` and `PILOT` have the same headings, tables, lists, links and commands in both.
- **A phone and the keyboard.** At 360 px nothing is wider than the screen in any of the 21 pages, nor while a host is added, a device is added and a host is retired; the commands wrap inside their box. With the keyboard alone every control of those three is reached in the order in which it is read, the focus is seen, it goes to what took the place of what was pressed, and it comes back when a panel closes.

## For David to decide

1. **A machine that already uses Fluent Bit.** The steps make the service of the package read Ámbar's file (Linux), or delete the service `fluent-bit` and make it again (Windows). Whatever that Fluent Bit sent somewhere else stops, and nothing says so; taking Ámbar out of the machine leaves the service disabled. The page says that Ámbar "goes beside what you have already", and for a FortiGate the dashboard does warn (`syslogd2`). The choices: one sentence in the step, as for the FortiGate; or a service of its own (`ambar-fluent-bit`), which never touches the other one and is what the commands to take it out would delete. The second one is better and changes S54-08, the commands of both systems and their tests.
2. **Every `apply` needs Docker Hub.** CONNECT-R06 is documented and not changed. Besides the firewall that has to stay open, `syslog off` removes the collector before it builds: when the build fails, the server still waits for a collector that is gone, and eight minutes later there is an alert that it stopped. The choices: leave it; build first and change nothing when that fails; or ask Docker Hub only when the code of the folder is another (`--pull` after a `git pull`), and build the collector on the day of the installation so that `syslog on` needs nothing. The last one is what the page promises.
3. **OCSP.** `ocsp_stapling off` in the Caddyfile would end the request of CONNECT-R06, and then it is the browser of each person that asks the authority. It was left on and written down.
4. **What Windows goes on writing.** The panel says that it "does no harm". Whole scripts of PowerShell, with whatever they have inside, stay in a log of the machine after nobody reads it any more. The commands that undo it could be offered to whoever asked for it only because of Ámbar; they cannot know what the machine had before.

## What can be better, most useful first

1. **A device that is not listened to looks like one that has not sent yet.** After CONNECT-R01 the collector knows which ones it cannot hear, and only its log says so. Its report to the server could name them, and the panel of the device say why.
2. **"Use this address" for Docker's own address.** What the machine of the server sends to itself arrives from the gateway of Docker's network (`172.18.0.1` here), and so does everything that arrives by IPv6, and with a Docker without root everything. The dashboard offers that address like any other, and whoever takes it makes all of those senders one device. It could say what that address is, or not offer it.
3. **A host that is added again.** Nothing repeats which keys of others can still send in its name, and the machine of before, with one of them, is the new host from its first line.
4. **Apache on Debian and Ubuntu.** The folders of Red Hat are not there, and Fluent Bit writes four lines about it each minute, 5,760 a day, in its own log. A `?` in the name of the folder would end them.
5. **A Windows without Microsoft Defender.** `ignore_missing_channels` exists in Fluent Bit 5.2 and would start it where the form asks whoever adds the host to untick a log.
6. **The folder that is deleted whole on Windows** is `C:\ProgramData\fluent-bit`, which has the name of the program and not of Ámbar. Deleting `ambar` and `fluent-bit.yaml` in it, as on Linux, deletes nothing that somebody else left there.
7. **The first question for `proxy`.** When Ámbar starts, the server looks for the certificate of its proxy before that container is up, and Docker passes the question on to the DNS of the machine: one `A? proxy.` was seen leaving. It says nothing of anybody. Waiting for the proxy would end it (see also "What could not be shown").
8. **"What it changes"** in the page could say what the steps change in a machine: the service of Fluent Bit, and in Windows what it writes down.
9. **The comments of the file** are in English also for whoever reads the dashboard in Spanish.
10. **`./deploy/ambar check`** says "There are 1 things to look at".

## What could not be shown

- **The official images of Docker Hub, npm from inside a build, and `build --pull`.** The images were stand-ins (above), the packages came from the cache of the machine, and a wrapper took `--pull` out of the command; the first line of the three Dockerfiles, which asks Docker Hub for its syntax, was taken out of the copy that was installed. nginx was 1.24 and not 1.29.
- **systemd as the first process.** `systemctl` was not there, so the lines of the steps that enable, restart and disable the service were not run; every other line was. S67-05 ran them.
- **A Windows.** Its file was read against the code of Fluent Bit, and neither its steps nor the ones that take it out were run by anybody yet.
- **IPv6, and a Docker without root.** The machine has no IPv6. What the guide says that Docker hides of an IPv6 address was not seen, nor the IPv4 ones of a Docker without root.
- **A FortiGate and a MikroTik.** Their messages were written by hand in their format; their commands were not typed in a device.
- **Microsoft 365, Let's Encrypt and a real OCSP server.** The records are the recorded ones, and the server that Caddy asked was a program that writes down what it gets.
- **A phone and other browsers.** Chrome 159 at the width and with the touch of a phone. S71 looked at Firefox and at the engine of Safari. No screen reader was used.
- **The alert of a collector that stops** was waited for with the collector of the server that ran from its code, not in the installation in containers.
- **Suspected, and not shown:** with a search domain in the machine, the question of point 7 above is also asked for `proxy.` and that domain, and many networks have a machine with that name. The server would read the certificate of that machine as if it were its own, until the next time that it looks.
