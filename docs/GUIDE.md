# Using Ámbar

**English** | [Español](GUIDE.es.md)

For whoever looks at the alerts of an organization, and for whoever looks after Ámbar. It begins where the [installation](INSTALL.md) ends. Each page says what it shows, so this guide is about what to do with them, and in what order.

- [See that it works](#see-that-it-works)
- [Each morning](#each-morning)
- [Look into something](#look-into-something)
- [Work on a case](#work-on-a-case)
- [Have fewer alerts](#have-fewer-alerts)
- [Look for something of your own](#look-for-something-of-your-own)
- [Say what matters](#say-what-matters)
- [Tell others](#tell-others)
- [The people who use it](#the-people-who-use-it)
- [Look after Ámbar](#look-after-ámbar)
- [When something is not as you expect](#when-something-is-not-as-you-expect)

## See that it works

A machine that sends is not yet a machine that is watched. So make an alert happen. From another computer of your network, ask a Linux machine that sends its authentication log for ten users that it does not have. It takes a minute, and no password is asked for, so it is the same with a server that only takes keys:

```bash
for n in 1 2 3 4 5 6 7 8 9 10; do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "nobody$n@web-01"; sleep 6
done
```

In PowerShell, on Windows:

```powershell
1..10 | ForEach-Object { ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "nobody$_@web-01"; sleep 6 }
```

Each one ends in `Permission denied`, as it has to. The pause is there because the newest servers refuse for a while whoever goes faster, and one with fail2ban refuses you at the fifth: try with another, or stop it for that minute.

Then there is an alert in **Alerts**, *SSH password spraying from a single source*, with the address of your computer. If somebody has to be told, they were told. Close it as a **True positive**, with a note that says that it was you.

If nothing came, look at **Hosts**: it says when each machine sent something for the last time. The [last part](#when-something-is-not-as-you-expect) of this guide goes on from there.

## Each morning

![The Overview](screenshots/guide/overview.png)

**Overview** says what needs a look, with the worst first. Open an alert and read it from top to bottom. It says:

- **What happened**: who, where, from which address and when.
- **Why it was triggered**: what the rule looks for, next to what the event says.
- **Playbook**: steps to find out whether it matters, and what to do if it does. They were written with AI, from the rule, and nobody has reviewed them. They are a beginning, not an answer.

![An alert](screenshots/guide/alert.png)

Then decide:

| | When |
| --- | --- |
| **Acknowledge** | You are looking at it. The others see that somebody has it |
| **True positive** | It was an attack, or somebody did what should not be done |
| **False positive** | It did not happen: the rule took one thing for another |
| **Benign** | It happened, and it is normal here: an administrator, a scanner of your own |

The last three are what it is. Choose one as soon as you know it: it is kept when you acknowledge the alert, when you close it, or with **Save** while you go on working. Write in the note how you know. In three months somebody will see the same alert, and it may be you.

Press **Close alert** when there is nothing left to do. If it was an attack, that is not yet: choose **True positive** and [open a case](#work-on-a-case), which the same page offers. What is closed does not count any more in **Risk**, nor as in progress in the **Overview**, and closing the case closes its alerts.

When the same thing goes on happening there is not an alert for each time: the first one counts them, as long as no more than fifteen minutes go by between one and the next. After a longer silence, or when it was closed, there is a new one.

Some things are found late: a laptop that was off sends what it had, or a list of threats that you bring today has an address of last month. That alert is with the ones of today, which is when it was found, and says when it happened.

## Look into something

![Events](screenshots/guide/events.png)

**Events** has everything that arrived, also what no rule looks for. The box takes words, and fields with their values:

| | It finds |
| --- | --- |
| `failed password` | the events that say both words |
| `"Failed password"` | that text, as it is |
| `user:root and outcome:failure` | what root could not do |
| `host:(web-01 or web-02) not user:backup*` | those of two machines, but for the users that begin so |
| `ip:203.0.113.0/24` | what came from a network |
| `destination.ip:203.0.113.0/24` | what went to it |
| `process.name:*` | what has that field |

At the side are the values that are repeated the most. Press **+** to keep one, and **−** to leave it out: two or three of those and what is left is what is strange. A search can be saved, or taken as a file for a spreadsheet.

**Risk** begins at the other end. It adds up what the open alerts say of each host, each user and each address, so what appears in several small alerts comes before one that made noise once.

Events that are older than what is kept are in the archive, if there is one. When a search asks for one of those days, the page says so and offers to bring it back.

**A machine that does not send.** To look into one that is not connected, copy its logs and drop them in **Ingest**, several at once and also the compressed ones. The event logs of Windows go as they are, in `.evtx`, and so does the table that Microsoft 365 exports. Ámbar recognizes which one each is, takes them through the same rules, and at the end it leads to their alerts and their events. The page itself says where to find them. It sends them from the oldest to the newest. If an older one turns up later, or one that you uploaded has grown, upload it too: what is there already is not stored twice, and nobody is sent notices of what is old.

## Work on a case

![A case](screenshots/guide/case.png)

When something is more than an alert, open a case with it: **Open a case**, in the alert, or in the list with several of them chosen. The case has an owner, and its page keeps what everybody did, in order.

1. **Take it.** A case without an owner is of nobody.
2. **Bring what goes with it.** The case shows open alerts that happened near, with the same host, user or address, and looks for others by a name.
3. **Write the tasks**, or take them from the guides of its rules. Each one says who did it and when.
4. **Ask for an action** if another program can do it, such as blocking an address. Nothing is done until somebody approves it, and it can be asked that it is not the same person. An administrator prepares them in **Actions**.
5. **Close it**: how it ended, what happened and what was done. It closes its alerts too. If somebody did something in it while you were writing, it stays open and shows you what it was.

If whoever installed Ámbar [said with which one](SECURITY.md#summaries-that-an-ai-writes), **Ask for a summary** has an AI write what happened in a few sentences, for whoever has to be told and is not a specialist. First the page shows all that is going to be sent, with a label in the place of each name. Read what comes back before you send it to anybody: an AI can be wrong.

Its report is made to be printed, or saved as a PDF. **Download the evidence** takes the events of its alerts in a file, up to a hundred of each one; the others are in **Events**, for as long as they are kept. The report has its SHA-256, so that months later somebody can see that the file was not changed.

## Have fewer alerts

A rule that is always wrong teaches people not to look. The page **Exceptions** says which rules repeat the most, and how many of their alerts were nothing. For each one, from less to more:

1. **An exception** for what is normal here: this scanner, this account, this program. It has a reason and an end, because what is normal changes. Before it is kept, it says how many of the last alerts it would have left out. If it is most of them, it is too wide. Of an alert of more than a hundred events Ámbar keeps a hundred, so it says apart whether those match.
2. **Another level** for the rule, when what it finds is true but does not matter so much here.
3. **Turning the rule off**, when it looks for something that this organization does not have.

The events are kept and counted as always, whatever is left out.

## Look for something of your own

**Rules** has those of [SigmaHQ](https://github.com/SigmaHQ/sigma) and those of Ámbar, some three thousand. The **Overview** says how many of them have nothing to look at today, and its link says what has to be connected for them.

To write one, begin with an event: open it, and **New rule from this event**. The editor says what is wrong while you write, and tries the rule with the events of the last days. A new rule is off. Turn it on when what it finds is what you wanted.

A rule can also be run over what is stored, up to 400 days back. It is how to know whether something that you learn today happened here before.

**Threat lists** are addresses, names and files that others saw in attacks. Ámbar has none of its own: you bring the ones that you trust. What is new in a list is looked for in what is stored too. The page of a list says which of its entries it finds most: when there are too many alerts, look there first for something that you use yourself.

## Say what matters

An alert of the server that has everything is not like the one of a printer. **Risk** has the **Inventory**: import the list of machines and people that you have in a spreadsheet, with how much each one matters and who looks after it. It counts in the points of risk, and the alert says whom to call.

## Tell others

In **Notifications** each destination has its own rules: from which level, at what hours, and whether it gets a summary each day or each week. Begin with *high* and with one destination that somebody reads, and send it a test to see that it arrives. What waits because a service did not answer is sent later, however long that takes. If Ámbar stops just while it sends a message, that one can come twice.

**Reports** has the summary of each week, for whoever does not open Ámbar: what happened, how it ended, how long it took and what is waiting. It is made to be printed.

## The people who use it

| Role | What it can do |
| --- | --- |
| **Read only** | See everything that the analysts see |
| **Analyst** | Decide about alerts, cases, rules and exceptions, and take events out |
| **Administrator** | Everything else: accounts, hosts, connectors, notifications and the audit log |

Give each person an account: the audit log says who did each thing, and that only helps if it was that person. Two administrators are better than one. The second factor is turned on by each one in their account, and it can be asked of everybody with `REQUIRE_SECOND_FACTOR`.

In **Your account** each person also adds passkeys, to sign in with a finger, a face or the PIN of the device and write nothing. Nobody can ask for one with a page that only looks like Ámbar, so it is the best way to sign in. The same page says where the account is open, and closes what somebody forgot in another computer. An organization with Google Workspace or Microsoft 365 can also let people sign in with those accounts: [SECURITY.md](SECURITY.md#signing-in-with-google-or-microsoft) says how.

The **Security** page has that log, and says whether somebody changed it with access to the database. If it ever says so, there is a critical alert too, and [SECURITY.md](SECURITY.md#audit-log) has what to do.

A program that asks Ámbar for something, or changes it, has a key. Each person makes the ones of their programs in **Your account**: what it is for, whether it only reads, and for how many days. The key is shown once. It never does more than its owner, the audit log names it, and it ends by itself. A program that only sends logs has a token instead, from **Hosts**. The [reference of the API](api/README.md) says how to use them.

## Look after Ámbar

**Health** says first whether it works. If something needs somebody, it says what and what to do. Nearly everything that it says there raises an alert too, after an hour at most, so there is no need to go and look each day. Two things do not: a connector that cannot read, which raises one only when it has brought nothing for a day, and alerts that the database does not take, which come when it takes them.

| How often | What |
| --- | --- |
| Each week | Look at the hosts that went silent, and at the rules that repeat the most |
| Each month | See that the exceptions that end are still needed, and that the accounts are of people who are still there |
| Each version | Read its [notes](releases), and then `sudo git pull` and `sudo ./deploy/ambar apply`. It takes a copy before it changes the database |
| Each year | Bring a [copy](INSTALL.md#copies) back in another machine, as if this one had burnt. Ámbar does it each night with a part; you do it with all of it, and with the clock |

## When something is not as you expect

**A host sends nothing.** In **Hosts**, look at when it was heard for the last time. If it is never, **See the steps** shows again how to install it, with another key, and the service `ambar-fluent-bit` of that machine says in its own log what is wrong: the address, the certificate or the token. If it stopped, it may be off, or somebody stopped it, and that is worth knowing.

**A host sends, and one of its logs is missing.** **Hosts** says which: it was chosen when the host was added, and not one line has come. Nearly always it is in another folder, or its server does not write it until it is asked to, as Caddy and Traefik do. Open the host, which says in which file of that machine the path is changed. A web server that runs in a container has to leave its log in a folder of the machine.

**Every visit to a site comes from the same address.** It is the one of whatever stands in front, such as Cloudflare or another proxy, and so no rule can tell who attacks from who visits. Tell the web server whom to trust, and it writes who visits: `set_real_ip_from` with `real_ip_header` in nginx, `mod_remoteip` in Apache, `trusted_proxies` together with `trusted_proxies_strict` in Caddy, `forwardedHeaders.trustedIPs` in Traefik. Only the addresses of that proxy go there. A server that trusts anybody, as Traefik does with `insecure`, writes the address that whoever attacks wants, and so does Caddy without `trusted_proxies_strict`. In Apache leave `HostnameLookups` in `Off`, which is how it comes: with `On` it writes the name that the reverse DNS of each address gives, and whoever owns an address chooses that name, which can be another address.

**Traefik writes its log as text.** That is what it does when nobody chose. In that text a part of what somebody says of themselves goes as it came, so Ámbar reads the requests that were made, but only the JSON of Traefik says for certain who made them. The panel of the host has the lines to put in its configuration: `format: json`.

**A firewall or a switch sends nothing.** Open it in **Hosts** and look at **See the steps**. They say whether syslog is on, what has to be written in the device and whether something arrives from an address that is of none. It is often the same one, which sends from another of its own, and it is changed right there.

**Some of what it sends cannot be read.** No rule looks at those lines and no search finds them. **Hosts** counts them, and the number stands out when there are some of today. Open the host to see why, and the first ones and the last ones as they came. Often they are the output of a program that writes its errors in several lines, or a log whose format changed with an update. One line alone that is almost right deserves a look: somebody may have wanted it not to be read.

**It sends, and there are no alerts.** It may be that nothing happened. In **ATT&CK**, see whether the rules have something to look at from that machine: a Windows without Sysmon tells much less, and a domain controller may not say who tries passwords until somebody asks it to, which is the last step of **Add a host**. Then [provoke one](#see-that-it-works).

**There are too many alerts.** It is usual in the first week. Begin with **Exceptions**: a few rules make most of the noise. If your site has a search, one of them is *SQL Injection Strings In URI*: somebody looked for *how to order by phone*, and those are words of SQL. Make an exception for that rule with the `url.path` of the search.

**The times are wrong.** A machine with another time zone says so in its log or not at all. An alert says when events arrive that claim another hour, and how much.

**An alert of Microsoft 365 comes late.** Microsoft hands its records over some time after they happen: in the lab, one day, up to eight and a half hours. The alert says when each thing happened.

**A name has something like `‹U+202E›` in it.** It is a character that is not seen, or that turns around the letters that come after it, and Ámbar writes it out so that you know that it is there. A name does not have one by accident: somebody wanted it to look like another.

**A machine is not there any more.** Open it in **Hosts** and choose **Retire**. Its key is not valid any more, it leaves the list, and nobody is told that it does not send. What it sent stays, with its alerts. Then the panel says what to delete in it, for when the machine goes on in other hands. If it comes back, add it again with the same name.

**Somebody cannot sign in.** An administrator gives them another password for the first time, in **Accounts**. If it is the only administrator, `sudo ./deploy/ambar accounts temporary-password <user name>` does it from the machine.

**It says that something left Ámbar stuck.** It spent a minute on one line of a log and did nothing else. It started again by itself and does not read that line any more. Nobody lost anything: those who send kept the rest. After three of the same log in an hour, it reads nothing of that log until the hour ends. What is written there meanwhile waits and comes in then, so it is seen late. It can be a fault of Ámbar alone, or somebody who writes in that log and wanted it, so look at what came from that host in those minutes. Then tell us [in private](SECURITY.md#reporting-a-vulnerability), so that the next version reads it.

**It says that the disk will be full.** Keep events for fewer days (`EVENT_RETENTION_DAYS`), and give what leaves a folder in another disk (`EVENT_ARCHIVE_DIR`): there it takes a tenth of the room, and it can come back.
