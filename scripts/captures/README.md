# Captures

A capture is what a shipper really sent, kept as a test sample, so the parsers are checked against reality and not only against documentation. This repository is public: **never commit a raw capture.** Every capture goes through `npm run captures:sanitize` first, and you read the result before committing it.

| Path | Content |
| --- | --- |
| `captures.json` | One entry per capture: its file, the system and source it comes from, the placeholder name of its host, and what it must give (lines accepted and rejected, the titles of the alerts it raises) |
| `fluent-bit/*.ndjson` | Fluent Bit records, one JSON object per line, exactly as its `http` output sends them |

`packages/server/test/captures/captures.test.ts` adds each capture's host through `POST /api/hosts`, sends the capture the way the host's generated configuration says (the same URI and header, gzip NDJSON, `ack=stored`) and checks the expectations in `captures.json`. It also fails if a capture holds an address, a SID, an e-mail address, an SSH key fingerprint, a journal machine or boot identifier, a machine's part of a Sysmon GUID or a user name that is not a placeholder.

The captures of Linux are recorded (`"recorded": true`): Fluent Bit 5.2.2 on Ubuntu 24.04 with OpenSSH 9.6, sudo 1.9.15, Sysmon for Linux 1.6.0, nginx 1.24 and Apache 2.4, on a virtual machine with nobody's data ([S15b](../../docs/decisions/S15b.md)). The capture of the journal has 68 of the 739 entries that it wrote, chosen so that each kind is there. After the sanitizer the words that were in Spanish were put into English. Lines of the same machine that did not come through Fluent Bit are in `packages/server/test/parsers/recorded/`, and the test checks them the same way.

The lines of 28 December 2026 are recorded too, and did not come through Fluent Bit: what OpenSSH 9.6p1, sudo 1.9.15p5, useradd, usermod and gpasswd 4.13, cron 3.0pl1 and rsyslog 8.2312 wrote on an Ubuntu 24.04 with its settings as they come, and what nginx 1.24.0, Apache 2.4.58, Caddy 2.10.2 and Traefik 3.8.3 wrote in front of a site, on a machine with nobody's data. They are in `packages/server/test/parsers/recorded/`, and `packages/server/test/detection/real-programs.test.ts` reads them:

| File | What was done to the machine |
| --- | --- |
| `ubuntu-24.04-rehearsal-auth.log` | What the rules of Ámbar for Linux look for: the ten names of the guide and the rehearsal of the pilot, wrong passwords one by one and six in a connection, one password for twelve names, sudo by who may not use it and with a wrong password, and five ways of putting somebody in a group |
| `ubuntu-24.04-office-auth.log` | An ordinary day: passwords and a user name with a typo, an administrator who works with sudo, su and passwd, the copy of each night with cron and rsync, and nmap run by the organization itself |
| `ubuntu-24.04-packages-auth.log` | `apt-get install` of OpenSSH, Caddy and logcheck: the accounts that their packages make |
| `<server>-attacks.log` | Sixty pages that are not there, an address of 40,000 characters, and what a scanner of the Internet asks for |
| `<server>-visits.log` | People, a search engine and a monitor that visit the site |
| `<server>-scanner.log` | nmap 7.94 with its default scripts |
| `<server>-forms.log` | Forms and searches that anybody sends, and that a rule of SigmaHQ takes for an injection of SQL |
| `<server>-probes.log` | Ten requests of curl 8.5.0, which sends a quote and a `\` as they are, to nginx and Apache: whether an address can be injected, asked in seven ways |

Three things about them. The accounts of that machine were called `user01` to `user04`, which is what the sanitizer calls the ones that it replaces, so two accounts came out with one name; they were given other names before it. `pam_limits` and `syslogin_perform_logout` wrote 55 lines that only that virtual machine writes, and they are left out. And the file of the packages did not go through the sanitizer, which would have called `caddy`, `sshd`, `postfix` and `logcheck` users of somebody: they are the same in every Ubuntu, and they are what the file is about. In the others a browser is `Chrome/203.0.113.4`, because its version has four parts (below).

One of the captures of Windows is recorded: `windows-openssh.ndjson` has what the Security log and Sysmon 15.22 of a Windows Server 2025 wrote on 29 December 2026 while an administrator came in by SSH twice and ran `wevtutil` each time, as Fluent Bit 5.2.1 sent it (S82). It is a machine of the lab with nobody's data. Of those ten seconds it has the 68 events that name OpenSSH, its accounts or that command. The other one, `windows-security-sysmon.ndjson`, is built from Fluent Bit's source (`"recorded": false`): the record its `winevtlog` input writes (`plugins/in_winevtlog/pack.c`). It has the keys of the recorded one, in the same order, and events that are not recorded yet (below).

Two more files of a Windows are in `packages/server/test/parsers/recorded/`, and somebody else recorded them: `windows-openssh-tried.ndjson` and `windows-openssh-tried-security.ndjson`, what the log of OpenSSH and the Security log of a Windows Server wrote on 20 and 21 May 2021 while it was given ten wrong passwords by SSH, for an account that is not there and for one that is (S83). They are four of the event logs of [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) (`TA0006-Credential Access/T1110.xxx-Brut force/`), which its author gives with CC0 1.0, as the reader of the Ingest page writes them, and after the sanitizer.

Four more are from the same collection (S85): what a domain controller wrote on 2 December 2021 of two attacks by Kerberos, `windows-kerberos-one-account.ndjson` (54 passwords for one account) and `windows-kerberos-many-accounts.ndjson` (one password for 51 names), what a server wrote on 12 July 2020 of an account that was put in three local groups, `windows-local-groups.ndjson`, and what another wrote on 23 October 2021 of a Remote Desktop that let nobody in, `windows-remote-desktop-refused.ndjson`.

Three are not of a Windows (S88). `packages/server/test/connectors/m365-attacks.ndjson` has 64 audit records of four tenants of Microsoft 365 that Splunk's team attacked between 2020 and 2024 for the tests of its own rules ([attack_data](https://github.com/splunk/attack_data), Apache 2.0): 17 wrong passwords of one account and the right one, one password for 28 accounts, a second factor that is turned off, four roles given, and mail sent on, inside and out. `fortigate-vpn-refused.log` and `mikrotik-refused.log`, in `packages/server/test/parsers/recorded/`, are from the tests of [CrowdSec's hub](https://github.com/crowdsecurity/hub) (MIT): nine names tried in the VPN of a FortiGate, and what two routers write of who was refused and of their firewall. [NOTICE](../../NOTICE) says what was changed in them. The sanitizer does not know an audit record, so names, domains, addresses and ids were replaced by a script, each by the same everywhere, and what was left was read value by value.

## Record a capture with Fluent Bit

Use a test machine, never one with real users' data.

1. Install Fluent Bit from its official page, <https://docs.fluentbit.io/manual/installation/getting-started-with-fluent-bit>, and verify the download as that page says: on Linux use its package repository and compare the signing key's fingerprint with the one on the page; on Windows compare `Get-FileHash` of the installer with the SHA256 the page lists.
2. In Centinela, open **Hosts → Add a host**, choose the system and the sources, and save the configuration it gives you as `capture.yaml`.
3. In `capture.yaml`, keep `service`, `inputs` and, where the journal is read, `filters`, and replace the whole `outputs` section with a file output, so nothing is sent anywhere:

   ```yaml
     outputs:
       - name: file
         match: "ambar.*"
         path: /tmp/centinela-capture      # on Windows: C:\centinela-capture
         format: plain
         mkdir: on
   ```

   `format: plain` writes each record as one JSON object per line, the same record the `http` output sends, in a file named after its tag (`ambar.linux_auth`, `ambar.windows_event`). The journal is the exception: a journal entry's time is not one of its fields but the record's, which the `http` output of a host's configuration adds under `date` and `plain` leaves out. For `ambar.journald` use `format: out_file`, which writes `tag: [time, {record}]`, and put the time back into each record afterwards (the parser reads `date` as seconds too):

   ```bash
   sed 's/^[^:]*: //' ambar.journald | jq -c '.[1] + {date: .[0]}' > journald.ndjson
   ```

    The token in the file is not used: revoke it in **Security** when you are done.
4. Create the folder where it keeps its place, as the add-host screen says (`sudo install -d -m 700 /var/lib/fluent-bit/ambar`; on Windows `New-Item -ItemType Directory -Force "C:\ProgramData\fluent-bit\ambar"`), and start Fluent Bit, which its packages do not put on the `PATH`: `sudo /opt/fluent-bit/bin/fluent-bit -c capture.yaml` on Linux, `& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" -c capture.yaml` in PowerShell as an administrator on Windows. Then make the events you want to capture happen, for example:
   - Linux: a few failed SSH logins (`ssh nobody@localhost`), a successful one, `sudo -l` as a user without sudo;
   - Windows: a failed sign-in (`runas /user:nobody cmd`), a test account added to the local Administrators group, `whoami /priv` with Sysmon installed.
5. Stop Fluent Bit and copy the files from the capture folder.

## Sanitize it

Run the sanitizer once for all the files of one capture, so a user or a host keeps the same placeholder in all of them:

```bash
npm run captures:sanitize -- --out-dir scripts/captures/fluent-bit \
  --extra "Your Company" --extra "Your Full Name" \
  /path/to/ambar.linux_auth /path/to/ambar.windows_event
```

It replaces user names, host names, domains, SIDs, IP and MAC addresses, e-mail addresses, SSH key fingerprints (`SHA256:…` and the older sixteen pairs of hex digits), the key ID of an SSH certificate, the journal's identifiers of the machine, the boot, the journal file and a unit's run (`_MACHINE_ID`, `_BOOT_ID` and the like, also inside `__CURSOR`), the first part of the GUIDs of Sysmon, which is the machine's, and the names in profile paths (`C:\Users\<name>`, `/home/<name>`) with placeholders (`user01`, `host01`, `DOMAIN01`, `203.0.113.1`, `SHA256:fingerprint0…01`, ...), keeping names that identify nobody and that rules match (`root`, `SYSTEM`, `Administrators`, well-known SIDs, loopback addresses). A message that the journal gives as a list of bytes is decoded, cleaned and written back. It prints how many values of each kind it replaced, never the values. A version number of four parts, such as Java's `21.0.13.1`, is taken for an address.

Names in free text cannot be found by their shape: pass every word that could identify you, your company or your network with `--extra`. Then rename the files (`linux-auth-ubuntu-24.04.ndjson`) and **read every line**, searching for your name, your company, your domain and your network's addresses:

```bash
grep -i -E 'yourname|yourcompany|yourdomain' scripts/captures/fluent-bit/*.ndjson
```

## Add it

Add an entry to `captures.json` with `"recorded": true`, the `system` and `source`, the `host` exactly as the sanitized records name the machine (`host01`, or `host01.corp01.example` for a Windows computer in a domain, whose events carry its full name), and the expectations. The test adds the host under that name, and a host's token sends for that exact name only, so records that name the machine differently are counted as rejected. Run the test once to see what the capture raises, check that each alert makes sense, write the titles in `expect.alerts`, and run it again:

```bash
npx vitest run packages/server/test/captures
```

## Captures still to record

From S13 and S14:

- Fluent Bit on Linux: `/var/log/secure` on a Red Hat family system. What Ubuntu 24.04 writes is recorded.
- Fluent Bit on Windows, with `event_data_as_map` on: Security events 4625, 4720, 4732 and 1102; Sysmon events 11, 12 and 22. The ones of a sign-in that goes well and of a process are recorded (4624, 4634, 4648, 4672 and 4688, and Sysmon 1, 3, 13 and 17). Event 1102 matters most: its data is in `UserData`, and how Fluent Bit names it is not documented. One capture with `event_data_as_map` off as well, to see the `StringInserts` fallback.
- Winlogbeat 8 for a failed and a successful sign-in, a 4688, a 1102 and Sysmon 1, 3, 12 and 22, and the same events from Windows Event Forwarding or an `evtx` export converted to JSON (S13-07).

What S15 asked for (`docs/decisions/S15.md`, S15-12) is recorded: Sysmon for Linux in `/var/log/syslog`, in the journal and through Fluent Bit. The samples built in `packages/server/test/parsers/sysmon-linux-samples.ts` stay for what a recording cannot hold, such as hostile XML and an event cut at every place.
