One line could stop the server of 0.4.2, and this version ends that. It also sees what several ways of writing the same thing kept from the rules, and leaves nothing behind when it goes.

It has nothing new. It is 0.4.2 with what two reviews and a comparison with another program found, and nothing else, so that whoever has 0.4.2 can take it without wondering what else changes. What was built since then waits for a review of its own.

**Whoever has 0.4.2 should upgrade now**, for the first thing below. No version before it has that problem. Most of the rest is older.

## Fixed

What stopped the server:

- A line of JSON that was cut on its way, with a carriage return or another blank outside its texts, was read for ever, and the server did nothing else until somebody started it again. Whoever had a token of ingest could send that line. So could a visitor of a site, where Traefik writes its log as text behind a proxy that passes on the address that the visitor says. And it needed nobody who wanted it: a log of Caddy with the line endings of Windows was enough, when one of its lines had been cut.

What was not seen:

- A web request with an odd method, one without its version and one with two spaces were taken for the garbage of a scanner. nginx and Apache answer them. The same SQL injection raised its alert when it was asked for as usual, and nothing in those.
- With Caddy, a header after the first 8,192 characters of its line was looked at by no rule. Log4Shell behind a long address raised nothing.
- A rule that looks for its words in the whole line did not find one with a quote or a backslash in a line that is JSON, which is how Windows, Caddy and Traefik arrive. Two critical rules about Exchange could match nothing.
- On a server that asks for the password by keyboard-interactive, as one with a second factor does, the failures of an account that exists did not count. Twelve wrong passwords in 31 seconds raised nothing.
- Windows writes the name of the program that asks for a sign-in with spaces at its end. The two rules that compare it, one for a stolen hash and one for a stolen token, could never match.
- The older programs of Windows give their data no names, and Ámbar kept it with every `\` twice. Of the twenty rules that look at it, the ones that look for a folder did not find it, and one raised an alert for each program that was installed.
- The text of Traefik was read from the side where the visitor writes. A request with a space in its query was refused, and one could be written so that it looked as if it had not been answered.
- Two kinds of long entry of the journal, which any user of a machine can write, left no event.

What one device could do to the others that send syslog:

- Where the machine of Ámbar has no IPv6, a device added by an IPv6 address left the collector listening to nobody, and nothing said so.
- One that sends without end while the server is down pushed out what the others had waiting. Now it pushes out its own.

What was left behind, and what was said:

- When syslog had been turned on and off, removing Ámbar left a volume with the names and the addresses of the devices and their last messages. The two commands of the guide leave nothing now.
- [PILOT.md](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.3/docs/PILOT.md) said less than Ámbar sees. It does see a password that somebody types where the user name goes, the scripts of PowerShell and the subject of a mail. It also asks Docker Hub each time that a setting changes, and not only on the first day.
- A host called `..` could not be opened, changed nor retired.
- After a host was retired from its panel, whoever uses the keyboard began again at the top of the page.

## How it was checked

Two sessions that had written none of it read what makes a line reach a rule, and what connects a machine and takes it away again. They sent the same attacks in many ways to nginx, Apache, Caddy, PHP and OpenSSH as Ubuntu 24.04 has them, and looked at which ones Ámbar did not see. The text of Traefik was then tried with a Traefik 3.8.3.

After the fault of the first line, every reader of logs was given 5,700,000 lines with characters changed, cut and repeated. None of them stops at any.

What it says of Windows was compared, event by event, with what Hayabusa says of 278 logs of attacks that others published. Hayabusa is a program of other people that looks for the same rules. The two faults of Windows above came out of that. What is still different has its reason in [S73](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.3/docs/decisions/S73.md).

No person from outside of the project has reviewed it.

## Numbers

- 7,249 tests in 356 files. Lint, type check, migrations, tests and build pass in a fresh clone on two CPUs.
- The demo data set: 24 of 24 attack scenarios detected, and no high or critical alert from background traffic.
- SigmaHQ's regression samples for Windows and the test events of the response guides give what they gave in 0.4.2.
- Engine throughput on two CPUs (Intel Xeon at 2.10 GHz, Node.js 22.23.5), measured on 27 December, three runs alternating with 0.4.2. The Linux and web mix runs at 124,763, 122,878 and 129,183 events per second (0.4.2: 122,044, 125,523 and 126,197). The Windows mix runs at 21,042, 21,404 and 20,909 (0.4.2: 22,527, 22,625 and 22,368). That is 6% less, and it goes in reading a line of JSON as what it says before looking for words in it.

## Upgrading from 0.4.2

Copy the database first, with `sudo ./deploy/ambar backup`. Then, in the folder of Ámbar:

```bash
cd /opt/ambar
sudo git fetch
sudo git checkout stable
sudo ./deploy/ambar apply
```

1. The branch `stable` is new. It has the versions that are published, one after another, and the guide said until now to take `main`, where they are written. You choose it once: from then on it is `sudo git pull` and `sudo ./deploy/ambar apply`, as always.
2. The database does not change, nobody has to sign in again, and no setting changes.
3. The hosts that are connected go on with the file that they have. One that sends its journal gains something if you add it again with the same name: the new file cuts the two kinds of long entry before sending them.
4. The rules see more than before, so something that is normal there can raise an alert that you did not have. An exception takes it out.

## Known gaps

- rsyslog, as Ubuntu has it, writes a line that repeats once and then says how many times it came. Ámbar counts that as one, so 24 wrong passwords in a row can be eight for whoever counts them. The journal does not do it, and the dashboard says to choose the journal where there is one. [DETECTION.md](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.3/docs/DETECTION.md#known-gaps) has it, with what else goes below the rules that count.
- A device that the collector cannot listen to is shown as one that has not sent yet. Only the log of the collector says why.
- The steps of a Windows, and the ones that take it out, were read against the code of Fluent Bit and not run by anybody yet.
- What was tried with a real Traefik was its text. The FortiGate, the MikroTik and the domain controller that nobody has tried are still so.
- Nobody outside of the project has tested its security, and nobody outside of it has used the dashboard yet.
- The rest of what [0.4.2](https://github.com/DavidRamPari/ambar-siem/blob/v0.4.3/docs/releases/0.4.2.md#known-gaps) did not have is as it was.
