# Review of the response guides

A session that had written none of it read the playbooks of `content/sigma` one by one, each next to the rule that it explains, on 23, 24 and 26 December, on the branch `review/guias`. It read all of them: the 2,416 that there were when it began (at `8f62d4e8`), of which one left later with its rule, the 641 that came with S31 and the 4 of S52. The 92 whose rule changed meanwhile were read once more. 760 were corrected. There are 3,060 now.

They came to `main` in two parts, the first 2,566 with #96 and then the rest, 267 files. Before the second part was merged, its changes were read again by a session that had not written them: only the text of the playbooks had changed, both languages still have the same steps, and each name, version or path that is new and that the rule does not say was looked for in a source.

Only the text of the playbooks changes, in both languages. Not one rule, test event or file name does, and `npm run content:validate` gives what it gave before: 11,914 of 11,932 test events pass, and the 18 that do not are the ones of S31-05.

A playbook has no test of what it says, so each group below has examples with what they were compared with. One playbook can be in several.

| What was wrong | Playbooks |
| --- | --- |
| A step that does harm or that cannot be done | 347 |
| Spanish that nobody would write | 139 |
| Something false, or that no source says | 129 |
| It says that the rule looks for something else | 107 |
| The two languages do not say the same | 96 |
| A false positive that cannot happen, or the most common one is missing | 37 |

## GUIDES-R01 — A step lost the evidence that the next one asked for (2026-12-23, review)

Severity: high. Most of the 347 are of this kind: they isolated the machine, ended the process or restarted the service, and the step after that one asked to keep its memory or its connections, which were not there any more. The worst were the three about Windows Recall: they set `DisableAIDataAnalysis` again and then kept the snapshots as evidence, and Windows deletes the snapshots when that policy is set (Microsoft, "Manage Recall").

The order is the one of NIST SP 800-61 now: keep first, contain afterwards. Where files are being encrypted or deleted at that moment, isolating without turning off still goes first, as in the ransomware guide of CISA. What was left as it was: a step that says both things together (657 playbooks), because whoever reads it sees both before doing anything, and the ones that isolate and never speak of the memory.

## GUIDES-R02 — Remedies that do not exist, or that take away what is legitimate (2026-12-23, review)

Severity: high.

- Five playbooks about DPAPI ordered to rotate the backup key of the domain "following the guidance of Microsoft". That guidance says that there is no supported way, and to go to a new domain.
- `net use * /delete`, `bitsadmin /reset` and `dsacls /R` take away every network drive of the user, every BITS job and every permission of the account, not only what the attacker added.
- In English, one unlinked the Default Domain Policy, and the domain would be left without its policy of passwords.
- The one about EDR-Freeze ended the suspended processes of `MsMpEng`, which is Defender, the victim.

## GUIDES-R03 — Whoever looked for what the playbook said found nothing (2026-12-23, review)

Severity: medium. Not finding it is a reason to close the alert, so a wrong place is worse than none.

- `code tunnel service install` makes no service in Windows, and so no event 7045: it writes a value in the `Run` key of the user (`service_windows.rs`, in the code of VS Code).
- `BitLockerToGo.exe` is not in `System32` but in `C:\Windows\BitLockerDiscoveryVolumeContents`, so every normal run looked like an impostor.
- The GUID of the replication service, to know a DCShadow, had its last block wrong.
- Event 400 of `AppXDeployment-Server` is the end of an installation that went well, not its beginning.
- `Restore-MpThreat` is not a command of the Defender module, and `sc config start= disabled` has no service in it.
- The process of Exchange that HAFNIUM used is `UMWorkerProcess.exe`, and the playbook said `UMWorkerPool.exe`.
- Rorschach starts its programs with a false argument and puts the true one in their memory, so what it did is not in the command line where the playbook sent whoever read it.
- The one about CVE-2021-41773 said that only Apache 2.4.49 can be attacked. The rule also looks for the form with two encodings, CVE-2021-42013, which also works against 2.4.50, so an attack that had worked could be closed for the version.
- The ports that CVE-2020-1048 writes are in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports`, and the playbook sent to a key that does not have them.

## GUIDES-R04 — What it said of its own rule (2026-12-23, review)

Severity: medium. 107 said that the rule looks for something that it does not look for, or leaves out something that it does not. The one of the start-up keys of Office said that whatever `msiexec` and `regsvr32` write is left out: it is only for the add-ins of a list, and an alert of any other one could be taken for a mistake. In 37 the false positives were wrong: Teams and Discord, which install in a folder that the rule does not look at, or the versions 8.0.10 to 8.0.14 of AnyDesk, which are good and match, because the rule compares how the number begins, and the playbook did not say it.

## GUIDES-R05 — The two languages (2026-12-23, review)

Severity: low. In 96, one of the two had a condition, a tool or a step that the other did not. In 139 the Spanish was a copy of the English word by word: "reimagine el equipo", "confirme la malicia", "reinicie las credenciales".

## GUIDES-R06 — The rule had changed and its playbook had not (2026-12-26, review)

Severity: medium. The December version of SigmaHQ changed the detection of 92 rules whose playbook had been read already, and 52 of those playbooks said something that was no longer so. Many warned of a mistake that SigmaHQ had corrected: the one about `edputil.dll` said that the loads from `WinSxS` would raise alerts because a filter lacked a colon, and whoever read it could close a true alert for that. Four of the ones that came with S31 had been written for the version of before too, and one of them left out half of what its rule looks for today: `curl`, `wget`, the interpreters and the shells under a web server.

## Decisions of the review

- `generated.review` stays `unreviewed` in all of them, and the dashboard goes on saying that nobody has reviewed them: that field is for a person, and this was a second reading by a program.
- A technique of ATT&CK that is not in the version of `data/mitre-attack` is only named as what an old test or an old label says.
- What is outside of the rule was looked for only when the playbook says something that the rule does not, and it was taken out when no source was found.

## Left open

- **When a rule changes again.** The dashboard says that a rule is newer than its playbook by comparing two dates (S31), and the date of a playbook is the one on which it was generated. So it says it in 95 that have been read against the rule of today, and it does not in 37 whose rule had changed before that date and after the copy from which they were written. **Resolved** in [S60](S60.md).
- **The public dataset,** `sigma-playbooks`, has the text of before.
- **Whether to be strict with the order** in the 657 that isolate and keep the memory in the same step.
- **What is wrong in a rule and not in its playbook,** 67 things so far, is written down to be offered to SigmaHQ. Of the first 38, SigmaHQ had already corrected 17 in December. Nothing of `rules/sigma` is changed here.
