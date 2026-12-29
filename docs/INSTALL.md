# Install Ámbar in an organization

**English** | [Español](INSTALL.es.md)

One command puts Ámbar on a Linux machine, with HTTPS from the first minute and secrets that nobody else has. It asks a few questions and ends with a link to create your account.

To look at it first, [the demo](https://davidrampari.github.io/ambar-siem/) runs in the browser and needs nothing. To try it on a laptop or to change its code, see [Quick start](../README.md#quick-start).

## What it needs

- **A Linux machine that is always on,** physical or virtual, with 2 cores, 4 GB of memory and an SSD. It is enough for a hundred machines that send their logs. For more, see [what machine to ask for](CAPACITY.md#what-machine-to-ask-for).
- **Disk for the events.** Thirty-five machines write about 10 GB each month, so 90 days of them are 30 GB ([CAPACITY.md](CAPACITY.md)).
- **Somewhere else for the copies:** another disk or a folder of the network, with a tenth of that ([Copies](#copies)).
- **Docker Engine with its compose plugin,** from [its official page](https://docs.docker.com/engine/install/), and `git`.
- **A way out to GitHub, Docker Hub and npm** on the day that you install it, and on each day that you bring a new version. On the others it asks them for nothing ([Where it goes](#where-it-goes)).
- **The ports 443 and 80,** which the computers that open the dashboard and the machines that send their logs have to reach. Nothing else is open, but for 514 when you ask it to [take what a firewall sends](#the-firewall-and-what-can-have-nothing-installed).
- **A name for it,** such as `siem.company.lan`, in the DNS of the network. An address works too, but on the day that it changes every machine has to be told the new one.
- **The right time.** What Ámbar says of when something happened is as good as its clock, so the machine has to use NTP, and so do those that send logs.

## Install it

```bash
sudo git clone --branch stable https://github.com/DavidRamPari/ambar-siem.git /opt/ambar
cd /opt/ambar
sudo ./deploy/ambar install
```

The branch `stable` has the versions that are published, one after another. What GitHub shows first is `main`, where the next one is being written.

This installer is new: version 0.4 is the first one that has it. It has been tried from nothing to the first alert, but not with the images of Docker Hub nor with a certificate of Let's Encrypt ([S43-13](decisions/S43.md)). If something is not as this page says, [tell us](https://github.com/DavidRamPari/ambar-siem/issues).

It speaks Spanish when the machine is in Spanish. If you want the other language, `AMBAR_LANGUAGE` says which:

```bash
sudo AMBAR_LANGUAGE=en ./deploy/ambar install
```

The questions:

1. **How is it going to be opened?** The name, or the address of the machine. A name is better: it can go to another machine later, and [passkeys](SECURITY.md#passkeys) only work with one.
2. **Can everybody on the Internet reach it?** It asks this only for a name that could be public, to know who signs its certificate ([Its certificate](#its-certificate)).
3. **How many days of events are kept?** The older ones leave by themselves. Without a limit the disk fills one day.
4. **Where does the copy of each night go?** A folder of this machine, better if it is of another disk or of the network ([Copies](#copies)).

If another program of the machine uses the port 443, it asks for another port too.

The first time takes some minutes, because it builds Ámbar on your machine. Then it shows a link:

```text
Create your account in this link. It is good once, and only you have it:

  https://siem.company.lan/setup#code=…
```

Open it at once and choose a user name and a password. Until somebody does, whoever has that link can own the installation. If you lose it, `sudo ./deploy/ambar check` shows it again.

Everything can also be said in the same line, and then it asks nothing. `./deploy/ambar help` has all the options:

```bash
sudo ./deploy/ambar install --host siem.company.lan --days 180 --copies /mnt/nas/ambar
```

## Its certificate

The dashboard only works with HTTPS, and somebody has to sign its certificate:

| `--certificate` | Who signs it | When |
| --- | --- | --- |
| `own-authority` | the installation itself. It is what you get when nothing is said | a name or an address of your network |
| `files` | your organization, or whoever you bought it from | you have the certificate and its key |
| `public` | Let's Encrypt, without cost, and renewed by itself | everybody on the Internet can reach the name at the ports 80 and 443 of the machine. A SIEM seldom needs to be there |

### Signed by the installation

The browser says that it does not know who signed the certificate, and it is right. Before you go on, compare the SHA-256 that it shows for the authority with the one that the installer said.

So that it stops asking, add `deploy/authority/ca.crt` to the authorities that the computer trusts:

- **Windows,** as an administrator: `certutil -addstore -f Root ca.crt`. For a whole domain, a group policy: Trusted Root Certification Authorities.
- **macOS:** `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt`
- **Firefox on Linux:** Settings, Privacy & Security, View Certificates, Authorities, Import.

Do it only in the computers of those who open the dashboard. Whoever took the private key of that authority from the server could pretend to be any site for them. The machines that send logs do not need it: each one gets the certificate with its configuration, and uses it for that connection and nothing else.

### Signed by your organization

```bash
sudo ./deploy/ambar install --host siem.company.lan \
  --certificate-file siem.crt --key-file siem.key --authority-file company-ca.crt
```

The certificate goes with the intermediate ones after it, in PEM, and the key without a password. `--authority-file` is whoever signed it, and is only needed when your Linux and Windows servers do not know them.

When it is renewed, put the new ones in `deploy/certificate/certificate.pem` and `deploy/certificate/key.pem`, and run `sudo ./deploy/ambar apply`. The page **Health** says it some three weeks before it ends, and an alert too: from that day on no host sends.

## The first day

The dashboard says what is left to do:

1. **Connect a machine.** You choose what it sends, and Ámbar gives you the configuration of [Fluent Bit](https://fluentbit.io/) ready to use. The machine where Ámbar is should be one of them. [The firewall](#the-firewall-and-what-can-have-nothing-installed) is connected in another way.
2. **Choose where to be told** of the alerts: mail, Slack, Teams, Telegram or a program of yours.
3. **Turn on the second factor** of your account, and then add a passkey.
4. **Give each person an account.** Two administrators are better than one, for the day that one of them lost the password.

`sudo ./deploy/ambar check` says whether everything works, its certificate too. It asks from the machine itself, so it does not see the DNS nor a firewall on the way: open Ámbar from another computer as well. The page **Health** says what comes in, what is lost and how much room is left.

What to do with Ámbar from then on, each morning and when something happens, is in [GUIDE.md](GUIDE.md).

## The firewall, and what can have nothing installed

Fluent Bit cannot be installed in a firewall, a switch or a NAS, but nearly all of them can send their logs by syslog. Ámbar takes them with a program apart, which is off until you ask for it:

```bash
sudo ./deploy/ambar syslog on
```

It opens the port 514 of this machine, over TCP and over UDP. When another program uses it, `syslog on --port 1514`. Then, in **Hosts**, with **Add a host** and **Firewall or other**, you say what it is, what to call it and from which address it sends, and the dashboard gives you what has to be written in it. In a FortiGate that is eight lines of its console, and in a MikroTik five. Of those two it reads the messages and has rules for them; what other devices send is kept and can be searched.

- **It takes messages only from the devices that you added.** What arrives from another address is dropped. The dashboard shows it while you wait for the first messages of one, because it is often the same device, which sends from another of its own.
- **An address is one device.** All that arrives from it has the name that you gave it, whatever the message says. A machine that passes on what others send needs the collector with [a configuration of its own](../packages/collector/collector.example.yml).
- **It is not encrypted.** Whoever can listen to the network between the device and this machine reads what it sends. Over UDP, anybody in that network can also send a message with the address of another. Use TCP when the device has it (a MikroTik sends over UDP) and, if you can, a network that only administrators get into. TLS is possible too, with the collector configured by hand ([SECURITY.md](SECURITY.md#syslog-collector)).
- **When the server stops,** the collector keeps in its disk what goes on arriving, up to 1 GB, and hands it over when it is back. Past that, the oldest of the device that has sent the most goes first. When it is the collector that stops, the page **Health** says it, and after eight minutes there is an alert.
- **With its IPv4 address.** Docker hides from which IPv6 address a message comes. When it runs without `root` it can hide the IPv4 ones too, and [its documentation](https://docs.docker.com/engine/security/rootless/troubleshoot/) says how to change that.

`sudo ./deploy/ambar syslog off` turns it off and closes the port. What the devices sent stays.

## Look after it

**Change something.** The settings are in `deploy/.env`. Any variable of [`.env.example`](../.env.example) can be added there, and `sudo ./deploy/ambar apply` puts them to work:

| Variable | What it does |
| --- | --- |
| `EVENT_RETENTION_DAYS` | how many days of events are kept |
| `BACKUP_DIR`, `BACKUP_TIME`, `BACKUP_KEEP_DAYS` | where the copies go, at which hour of this machine, and for how many days they stay |
| `EVENT_ARCHIVE_DIR` | a folder of this machine for the days that leave, as compressed files that can come back. The user 1000 has to be able to write in it |
| `REQUIRE_SECOND_FACTOR` | `administrators` or `everybody`: whose accounts have to have one |
| `METRICS_TOKEN` | lets Prometheus read how Ámbar is ([SECURITY.md](SECURITY.md#whether-it-works)) |
| `AI_URL`, `AI_MODEL`, `AI_KEY` | with which AI the summary of a case is written, when somebody asks for it. Without them there is none ([SECURITY.md](SECURITY.md#summaries-that-an-ai-writes)) |
| `AMBAR_HOST` | another name for it. The machines that send logs keep the old one until you add them again |

**A new version.** It is built first, and what was running stops only for some seconds. Those who send logs keep them meanwhile. When it changes the database it takes a copy before, and without a good one it does not go on:

```bash
cd /opt/ambar
sudo git pull
sudo ./deploy/ambar apply
```

If you installed it before 0.4.3, that folder follows `main`. Once, in place of `sudo git pull`, do `sudo git fetch` and `sudo git checkout stable`.

**Go back to the version of before.** When the new one changed the database, the one of before cannot read it, so the copy that was taken then goes back with it:

```bash
sudo git reflog                     # says which commit it was
sudo git checkout <the commit of before>
ls /var/backups/ambar/copies        # by date and hour, in UTC; or where BACKUP_DIR says
sudo ./deploy/ambar restore --copy <that copy> --replace
```

Say which one with `--copy`: those of the nights after that are of the new version, and the one of before cannot read them. What arrived after the copy is lost. When the new version did not change the database, `sudo ./deploy/ambar apply` after the `git checkout` is enough.

**Nobody can enter.** From the server, a temporary password for an account, or its second factor off:

```bash
sudo ./deploy/ambar accounts list
sudo ./deploy/ambar accounts temporary-password ana.torres
sudo ./deploy/ambar accounts second-factor-off ana.torres
```

**Stop it and start it.** `sudo ./deploy/ambar compose stop` and `sudo ./deploy/ambar compose start`. When the machine restarts, Ámbar starts by itself.

## Copies

Each night, at 03:00, Ámbar takes a copy of all that its database has, of its settings and of its certificates: the events, the alerts, the cases, the accounts, the rules. Then it brings it back in a database of its own, which goes away, and counts every table. A copy that nobody has brought back is only a hope.

- **It takes little.** A day of events is written once, and the copies share it. So a night costs a day of events and a minute or two, whatever the history has, and all of the copies together take a tenth of the database.
- **Each night it brings back** all but the events, the days of events that are new and one of the others, another each night. The rest of the files are compared with their SHA-256. It does that in the disk of the database, and only with what fits: after a version that writes every day again, some of them wait for the nights after.
- **It says how it went.** The page **Health** has the last good one. When one is not good, or there is none for a day and a half, it says why, and an hour later there is an alert, which goes where the others do.
- **They stay for 14 days,** one of each day. The last good one never goes.
- **The archive is apart.** With `EVENT_ARCHIVE_DIR`, the days of events that left the database are in that folder and not in the copies. Copy it as well: a database that comes back without it lets no other day leave until it is there.

**Put them in another place.** The folder that comes by itself, `/var/backups/ambar`, is of the same machine, and with a disk that breaks both go. `BACKUP_DIR` can be another disk or a folder of the network that this machine has mounted. When it is not mounted, the copy says so instead of writing in the empty folder that is left. If that disk broke and you put another one, write a folder with another name in `BACKUP_DIR` and the copies begin again there. To take them further, copy that folder with what you use for the rest: its files do not change once they are written.

**They have every secret.** Whoever can read the folder has the events, the hashes of the passwords and the keys of what is encrypted. Whoever can write in it chooses what is brought back. Leave it to `root`, and encrypt what goes out of your network.

**Take one now:** `sudo ./deploy/ambar backup`.

### Bring one back

In a new machine, with Docker and the folder of the copies at hand:

```bash
sudo git clone --branch stable https://github.com/DavidRamPari/ambar-siem.git /opt/ambar
cd /opt/ambar
sudo ./deploy/ambar restore /mnt/nas/ambar
```

If there was an archive, put its folder in its place before. The list of countries is not in the copies either, and has to be [brought again](SECURITY.md#the-inventory-and-the-countries). All the rest is as it was that night: the same accounts, the same settings and the same authority, so the machines that send logs do not notice, if the name of before leads to the new machine. From then on the copies go to that folder. What somebody revoked or disabled after that night works again, so look at **Accounts** and **Security** when it is back.

In the machine where Ámbar is, `sudo ./deploy/ambar restore` puts the last copy in the place of all that there is now, and asks before. `--copy 20261224T080000Z` brings another one, by the name of its folder in `copies/`. The settings that there were stay in `deploy/.env.before-restore`.

Every ten million events take some minutes. Without Ámbar, the files are of `pg_dump`, and the `pg_restore` of PostgreSQL 16 can read them.

## What is open

Only the proxy listens: 443, and 80 to send whoever writes the address without `https://` to the right one. With `syslog on` the collector listens too, at 514, and only to the addresses that somebody added. The database is in a network of its own, from which nothing goes out and to which nobody outside gets.

Docker opens its ports before the rules of `ufw` are read, so `ufw deny 443` does nothing here. To choose who reaches the dashboard, use the firewall of your network, or the [`DOCKER-USER` chain](https://docs.docker.com/engine/network/packet-filtering-firewalls/) of the machine.

Whoever can run Docker in the machine can read everything, as whoever has the password of `root` can.

## Where it goes

Ámbar asks nobody whether there is a new version, tells nobody how it is used, and the dashboard asks only its own server. This is all that it asks for outside of your network, for a firewall that has to know it:

| Where | When |
| --- | --- |
| `github.com` | you bring the code, the first time and with each new version |
| `registry-1.docker.io` and where Docker Hub sends it from there, and `registry.npmjs.org` | it is built: with `install`, with `restore` in another machine and with the first `apply` of a new version, which do not go on without them. A change in the settings, `syslog on` and `syslog off` ask nobody. `apply --rebuild` builds it again on what Docker Hub has on that day |
| Let's Encrypt | only with `--certificate public` |
| the OCSP server that your certificate names | only with `--certificate files`, when it names one: the proxy asks it whether the certificate is still good, and goes on working when it cannot |
| `login.microsoftonline.com` and `manage.office.com` | only with a connector of Microsoft 365 |
| `hooks.slack.com`, `powerplatform.com` or `logic.azure.com` for Teams, `api.telegram.org`, your mail server or the address of your webhook | only with that kind of destination in **Notifications** |
| the address of a program of yours | only when a person approves an action |
| the service of `AI_URL` | only if you set it, and only when somebody asks for the [summary of a case](SECURITY.md#summaries-that-an-ai-writes) |
| `accounts.google.com` and `googleapis.com`, `login.microsoftonline.com`, or the provider that you have | only when people sign in with it |
| `download.db-ip.com` | only when you run `countries:update` |

## When something does not work

Begin with `sudo ./deploy/ambar check`. It says what is wrong, and where to look.

| What you see | What it is |
| --- | --- |
| It could not be built | The machine has to reach `registry-1.docker.io` and `registry.npmjs.org`. When it does, `sudo ./deploy/ambar apply` |
| The browser does not trust the certificate | [Its certificate](#its-certificate) |
| An empty page, or an error of the certificate, with another name | It answers only to the name that you gave it. Change `AMBAR_HOST` and run `apply` |
| The link says that its code is not the one | Copy the whole link again, from `sudo ./deploy/ambar check` |
| The copy is not good | `sudo ./deploy/ambar compose logs backup` has the reason. The most common ones are a disk that is not mounted and one that is full |
| A machine does not appear | In that machine, `sudo curl --cacert /var/lib/fluent-bit/ambar/ambar-ca.crt https://siem.company.lan/api/health` has to answer `ok`, without `--cacert` when it was not the installation that signed the certificate. If it does, look at the log of Fluent Bit |
| Nothing arrives from a firewall | In **Hosts**, open the device and look at its steps: they say whether syslog is on, and from which other address something comes. When nothing does, there is another firewall on the way, or the device has no way out to this machine |
| Events with another hour | The clock or the time zone of that machine. The page Health says which one |

For anything else, `sudo ./deploy/ambar compose logs server` and [an issue](https://github.com/DavidRamPari/ambar-siem/issues). Read what you paste before you send it: the log can have names and addresses of your network. A security problem goes [in private](SECURITY.md#reporting-a-vulnerability).

## Removing it

Begin with the machines, while the dashboard is still there to help. In **Hosts**, choose **Retire** in each one: right there it says what to delete in it, or what to write in the firewall to make it stop sending. Then, on the server:

```bash
cd /opt/ambar
sudo ./deploy/ambar compose down                          # takes it away, and leaves the data
sudo ./deploy/ambar compose down --volumes --rmi local    # takes the data away too, for ever
sudo docker volume ls --filter label=com.docker.compose.project=ambar    # what is left of it: nothing
```

The last one names a volume only when a setting moved what it kept to a folder after it was made, and `sudo docker volume rm` with that name takes it away.

What is outside of Docker stays, with every secret: the folder of Ámbar, the one of the copies and, if you asked for them, the one of the archived days. `deploy/.env` says where the last two are (`BACKUP_DIR` and `EVENT_ARCHIVE_DIR`), so look before it goes. Delete them when you are sure:

```bash
sudo rm -r /opt/ambar /var/backups/ambar
```

Docker also keeps what it downloaded and what it saved while it built, around 2 GB, with nothing of yours in it. If that machine has nothing else with Docker, `sudo docker system prune --all` takes it away. If it has, look first: that also takes the containers, the images and the networks of whatever is stopped.

If the installation signed its own certificate, take out of the computers that opened the dashboard the authority that you added to them, which is called “Caddy Local Authority”: nobody is going to renew it nor look after its key.
