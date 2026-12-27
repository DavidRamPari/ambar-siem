# Review of the response guides

A session that had written none of it read the playbooks of `content/sigma` one by one, each next to the rule that it explains, on 23, 24 and 26 December, on the branch `review/guias`. It read 2,566: the 2,416 that there were when it began (at `8f62d4e8`), of which one left later with its rule, and the first 150 of the ones that came with S31, all the critical ones among them. 501 were corrected. There are 3,060 now.

Only the text of the playbooks changes, in both languages. Not one rule, test event or file name does, and `npm run content:validate` gives what it gave before: 11,914 of 11,932 test events pass, and the 18 that do not are the ones of S31-05.

A playbook has no test of what it says, so each group below has examples with what they were compared with. One playbook can be in several.

| What was wrong | Playbooks |
| --- | --- |
| A step that does harm or that cannot be done | 212 |
| Spanish that nobody would write | 112 |
| Something false, or that no source says | 95 |
| The two languages do not say the same | 80 |
| It says that the rule looks for something else | 28 |
| A false positive that cannot happen, or the most common one is missing | 15 |

## GUIDES-R01 — A step lost the evidence that the next one asked for (2026-12-23, review)

Severity: high. Most of the 212 are of this kind: they isolated the machine, ended the process or restarted the service, and the step after that one asked to keep its memory or its connections, which were not there any more. The worst were the three about Windows Recall: they set `DisableAIDataAnalysis` again and then kept the snapshots as evidence, and Windows deletes the snapshots when that policy is set (Microsoft, "Manage Recall").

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

## GUIDES-R04 — What it said of its own rule (2026-12-23, review)

Severity: medium. 28 said that the rule looks for something that it does not look for, or leaves out something that it does not. The one of the start-up keys of Office said that whatever `msiexec` and `regsvr32` write is left out: it is only for the add-ins of a list, and an alert of any other one could be taken for a mistake. In 15 the false positives were wrong: Teams and Discord, which install in a folder that the rule does not look at, or the versions 8.0.10 to 8.0.14 of AnyDesk, which are good and match, because the rule compares how the number begins, and the playbook did not say it.

## GUIDES-R05 — The two languages (2026-12-23, review)

Severity: low. In 80, one of the two had a condition, a tool or a step that the other did not. In 112 the Spanish was a copy of the English word by word: "reimagine el equipo", "confirme la malicia", "reinicie las credenciales".

## Decisions of the review

- `generated.review` stays `unreviewed` in all of them, and the dashboard goes on saying that nobody has reviewed them: that field is for a person, and this was a second reading by a program.
- A technique of ATT&CK that is not in the version of `data/mitre-attack` is only named as what an old test or an old label says.
- What is outside of the rule was looked for only when the playbook says something that the rule does not, and it was taken out when no source was found.

## Left open

- **495 playbooks that nobody has read again:** 324 high, 127 medium, 39 low and 5 informational. The critical ones are all read. The first 50 about recent threats had something to correct in 26, more than any other group, and the next hundred in 21.
- **92 to read once more,** because the December version of SigmaHQ changed the detection of their rule or its name. The dashboard says it on the page of each one (S31).
- **The public dataset,** `sigma-playbooks`, has the text of before.
- **Whether to be strict with the order** in the 657 that isolate and keep the memory in the same step.
- **What is wrong in a rule and not in its playbook** is written down to be offered to SigmaHQ. Nothing of `rules/sigma` is changed here.
