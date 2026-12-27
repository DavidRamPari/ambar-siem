# Content pack

`content/sigma/<rule-id>.json` holds, for each vendored SigmaHQ rule, an AI-generated bilingual investigation playbook and test fixtures, produced by `tools/content-pack` (see its README). The server loads the playbooks at start-up and serves them at `GET /api/rules/:id/playbook`; the dashboard shows them on alert and rule pages.

`content/centinela/<rule-id>.json` holds the same for Centinela's own rules (`rules/centinela/**`, `rules/correlation/**`, MIT), generated with `tools/content-pack/content_pack.py --origin centinela`. Correlation rules have a playbook and no fixtures: a correlation cannot be tested with single events. The server reads both folders.

## Fixture validation

`npm run content:validate` evaluates every fixture against its rule with Centinela's engine (positives must match, negatives must not) and writes:

- `docs/content-pack-report.md`: pass rates by rule folder, every failing fixture with the engine's reason, unsupported rules and rules without content;
- `content/sigma-failures.json`: each failing fixture (rule id, kind, index, event, reason). `tools/content-pack/content_pack.py repair` sends these back for correction, and the regression suite in `npm test` skips exactly these fixtures and requires every other one to pass. Re-run the command and commit both files whenever the content changes.

For Centinela's own content, run `npm run content:validate -- --content content/centinela`: it loads the full `rules/` folder with the engine's loader, evaluates the detection rules' fixtures, lists the correlation playbooks without evaluating them, and writes `content/centinela-report.md` and `content/centinela-failures.json`. Once `content/centinela` exists, the regression suite checks it too, so commit those files with it.

`--prune` moves failing fixtures to `content/sigma-rejected/` with their reason. It has not been run yet: the failing fixtures are kept for `repair` first.

Each file keeps the rule's author, link and license (Detection Rule License 1.1). The content is marked `"review": "unreviewed"` until a person checks it.

## First generation run (2026-10-25)

- Generator: `tools/content-pack` (`content-pack/1`), model `claude-opus-5-5` with effort `high`, through the Message Batches API.
- Input: the 1,231 vendored SigmaHQ rules in `rules/sigma/` (SigmaHQ commit `05d1031f`).
- Output: 1,221 files in `content/sigma/`. Each rule had up to two attempts. Cost: about $53.
- 10 rules had no file: Anthropic's safety filter stopped the answer in both attempts (`stop_reason: refusal`). Those rules detect offensive techniques, so their test events would have to contain attack command lines; they were left out instead of working around the filter. The second run covered them.
- Fixture validation (session S7, 2026-10-26): 4,843 of 4,851 fixtures pass (99.8%); see `docs/content-pack-report.md`.
- Fixture repair (2026-10-30): the failing fixtures were rewritten with `tools/content-pack` (`repair`), which sends each rule, its failing fixtures and the engine's error back to the model; 4,850 of 4,851 fixtures now pass (99.9%); the one that still fails belongs to a vendored rule that no event can match as written (see `docs/DETECTION.md`); see `docs/content-pack-report.md`.

## Second generation run (2026-12-02)

- Same generator and model, through the Message Batches API.
- Input: the 1,188 vendored SigmaHQ rules without a file, which are the 1,178 Windows rules vendored in S13 and the 10 that the safety filter stopped in the first run; and, with `--origin centinela`, the 6 Centinela rules added in S13 (4 detection rules and 2 correlations).
- Output: 1,188 files in `content/sigma/` and 6 in `content/centinela/`. Three rules came back with incomplete fixtures and were sent again (`retry`). Cost: about $47, including a sample of 5 rules run first.
- The safety filter stopped no answer, the ten of the first run included. They were sent with the same instructions as in October and nothing added for them. Their test events were read one by one: log records that hold the fragments their rules look for, with addresses from documentation ranges and no working tool or payload (the reverse shell events, for example, open a connection and write a few bytes).
- Fixture validation: 9,402 of 9,408 fixtures passed at first; `repair` rewrote the five new failures, and 9,407 of 9,408 pass now (99.9%). The one that fails is the October one. Centinela's content: 52 of 52 fixtures pass for 13 detection rules; the 7 correlations have a playbook only.

## FortiGate rules (2026-12-03)

- Same generator and model, through the Message Batches API, for the 7 FortiGate rules vendored in S16. Cost: $0.26.
- Fixture validation: their 27 fixtures pass at the first attempt; in all, 9,434 of 9,435 fixtures pass (99.9%), and the one that fails is the October one.

## From the public dataset (2026-12-23, S31)

The same generator went over every rule folder of SigmaHQ between 2026-10-25 and 2026-10-30, and what it wrote is in [DavidRamPari/sigma-playbooks](https://github.com/DavidRamPari/sigma-playbooks). 566 files were copied from there as they are, for rules that had none here: 429 of the ones about recent threats that S31 brought, the four for Microsoft 365, and 133 of the 136 Linux rules of S15. Nothing was generated for them again.

`npm run content:validate`: 11,603 of 11,621 fixtures pass (99.8%) for 2,979 rules. The other 18 belong to 15 rules that SigmaHQ changed after they were written ([docs/decisions/S31.md](../docs/decisions/S31.md), S31-05), and `repair` can write them again. The dashboard says on the page of a rule when it is newer than its playbook.

## The fifteen that were missing (2026-12-24, S52)

Rules that are newer than the generator's runs: of Centinela's own, the five for Microsoft 365, their two correlations and the four for the lists of threats; and four of SigmaHQ from November and December. These were written with AI in the session and not with the generator, from the text of each rule and from what the parsers give, and nobody has reviewed them either ([docs/decisions/S52.md](../docs/decisions/S52.md)).

- `npm run content:validate -- --content content/centinela`: 155 of 155 fixtures pass for 35 detection rules, and the 22 correlations have a playbook only. With the fifteen rules for MikroTik that S66 added and the one that S70 did there are 217, for 49 rules and 24 correlations, and all of them pass.
- `npm run content:validate`: 11,914 of 11,932 fixtures pass for 3,058 rules. The other 18 are the ones of S31.

## Read again (2026-12-23 to 26)

All the playbooks were read one by one next to their rule, by a program that had not written them, and 760 were corrected: steps that lost the evidence that the next one asked for, places where there was nothing to find, and languages that did not say the same. The 92 whose rule changed meanwhile were read twice. `generated.review` is still `unreviewed` in all of them, because no person has read them. What was found is in [docs/decisions/guides-review.md](../docs/decisions/guides-review.md).

## Which rule each playbook was read with

A playbook explains what its rule looks for, so when that changes it can say something that is no longer so. `content/read-with.json` has a mark for each one, of the rule that was beside it the last time that somebody read it whole: of what the rule looks for, in which log, and its level. While the rule is another one, the dashboard says on the playbook that it changed and when.

```bash
npm run content:read                   # the ones whose rule changed since they were read
npm run content:read -- <rule id> ...  # these have been read again, with the rules of now
```

Write it down only after reading the playbook next to its rule, in both languages. `npm run rules:update` says how many there are to read.

## Rules without content

Three SigmaHQ rules: *Potential Perl Reverse Shell Execution*, *Potential PHP Reverse Shell* and *Potential Ruby Reverse Shell*. The safety filter of the generator stopped the answer in both attempts, and that was left as it is.

All of Ámbar's own rules have theirs.
