# Two weeks with Ámbar in your network

**English** | [Español](PILOT.es.md)

For whoever looks after the machines of a small organization and wants to know whether Ámbar is of use to them. It goes beside what you have already, reads the logs and tells you. No organization has used it yet, so whoever tries it will find things that nobody has seen, and [telling them](#what-helps-us-to-know) is the best way to help.

## Before you begin

**What it sees.** Who enters each machine and from where, which programs start and with which commands, what fails, and what your web server and your firewall write down. Of a Windows, also the text of the PowerShell scripts that run. Of Microsoft 365, if you connect it, what its audit log has: who did what, with the subject of a mail and the name of a file when the log has them. It does not see what is inside any other file nor the text of an email, nor the password that somebody types to sign in. One that is written where it does not go does stay: inside a command or a script, because they are written down whole, and in the place of the user name, because Linux and Windows write down the name that could not enter.

**What leaves your network.** Nothing that you do not ask for. Ámbar calls nobody by itself, neither to count who uses it nor to look for new versions. What leaves is what you set up:

- the notifications, to where you say. They have titles and names of machines, and not the lines of the logs;
- the summary of a case written by an AI, which comes turned off;
- what you connect it to: Microsoft 365, the provider that people sign in with, or a program that does what a person approved. [Where it goes](INSTALL.md#where-it-goes) has every one.

On the day that you install it, its machine downloads what it needs from Docker Hub and npm. It asks them again when you bring a new version.

**What it changes.** Nothing by itself. It does not block and it does not delete. It only asks another device for something, such as blocking an address in the firewall, if you add that action and a person approves it each time.

You are the one who changes a machine, with the commands that the dashboard gives you. A Linux gets a program, Fluent Bit, and a service of its own that starts with the machine. A Windows gets the same, and is told to write more in its own logs: sign-ins, accounts, programs and scripts. A firewall gets an address to send its log to. When you take one out, the dashboard gives you the commands for that too, and says what stays.

**Whom to tell.** Logs say who worked, when and with what, and in almost any country that is personal data. Ask whoever is in charge for permission in writing, tell the people who use those machines, and agree on who is going to see the dashboard and when everything is deleted.

**What it needs.** A Linux machine with 2 cores, 4 GB of memory and 40 GB free, which can be a virtual one, and an administrator's permission in the ones that you are going to connect. Five to ten are enough to begin with: the server that is reached from the Internet, the domain controller if there is one, the firewall, and two or three computers of people.

**An idea before all of that.** With [Ámbar on your own computer](../README.md#quick-start), drop in **Ingest** the logs that you are allowed to read, of a Linux server, of a Windows or of a website, and see what it finds. Nothing is installed or changed on that machine.

## The two weeks

| Day | What | How long |
| --- | --- | --- |
| 1 | [Install it](INSTALL.md), create your account with its second factor, connect two or three machines and [cause an alert](GUIDE.md#see-that-it-works) | 2 or 3 hours |
| 2 to 4 | Connect the others. What is raised and is normal there, such as a copy of each night or a program of accounting, becomes an [exception](GUIDE.md#have-fewer-alerts) with its reason | Up to an hour a day |
| 5 to 13 | Every morning, [what happened yesterday](GUIDE.md#each-morning) | Up to half an hour |
| One of those days | [A rehearsal](#a-rehearsal) | An hour |
| 14 | The [report](GUIDE.md#tell-others) of the week, and deciding whether it stays | An hour |

A day that you cannot look is no problem. The alerts wait.

## A rehearsal

The day of an attack is late to see a real alert for the first time. Tell whoever is in charge, and do in a machine of yours what somebody would do who has just got in:

1. From another machine, try ten users that do not exist, as in [See that it works](GUIDE.md#see-that-it-works), and then sign in with your account.
2. Once inside, create a new account and put it in the group of the administrators. On Linux, `sudo useradd prueba9` and `sudo usermod -aG sudo prueba9`; on Red Hat and its family the group is `wheel`.

In less than a minute Ámbar says it with several alerts. Work on them as if you did not know that it was you: [open a case](GUIDE.md#work-on-a-case), bring together in it what goes together, take the account out, write what you did, close it and print its report. What you looked for and did not find is what helps us the most.

## What helps us to know

Whatever you want to tell is enough, and [a form](https://github.com/DavidRamPari/ambar-siem/issues/new?template=tried_it.yml) asks these questions:

- How long it took to install, and where you got stuck.
- How many alerts there were a day in the second week, and how many were worth it.
- How many minutes each morning took.
- What you did not understand, and what you expected it to see and it did not.
- Whether you would leave it there, and why.

Anybody can read what you write there. Leave out the names of people and of your organization, and the addresses of your network. A security problem goes [in private](https://github.com/DavidRamPari/ambar-siem/security/policy).

## Leaving without a trace

If it was of no use to you, [Removing it](INSTALL.md#removing-it) says what to delete in each machine and on the server, in the order that helps.
