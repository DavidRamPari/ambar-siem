# Publishing a version

What is done for each version, from the number to the page on GitHub. Whoever installs Ámbar reads only the notes and runs one command ([INSTALL.md](INSTALL.md)), so what can go wrong in an upgrade has to be found here.

A version closes a phase of the [roadmap](ROADMAP.md), or brings what has been built when what it fixes cannot wait. The notes say which one, and what is missing. Until 1.0 the second number is the one of the roadmap: it grows when a version closes a phase or has all that one builds. The third one brings what was repaired and what was added since, without waiting for that. Either can change the database, always with a way to go on from the version before, and the notes say what whoever upgrades has to do. A third number never asks for more than one command, and takes nothing away from the settings nor from the API.

## 1. Its number

```bash
npm version 0.4.1 --workspaces --include-workspace-root --no-git-tag-version --no-workspaces-update
```

That leaves the old one where a package asks for another of ours, and in two files more. A test says each place ([releases.test.ts](../packages/server/test/upgrade/releases.test.ts)). With all of them changed:

```bash
npm install --package-lock-only
npm run api:reference
```

## 2. Its notes

`docs/releases/0.4.1.md`, for somebody who runs the version before and has not read the repository: what is new, what was wrong and is not, what was measured and how, how to upgrade, and what is known to be missing.

"Upgrading from 0.4.0" says what has to be done by hand, how long the migrations take with a million events, and what looks different afterwards. A setting keeps its name: a test says when one of an earlier version is not there any more.

## 3. What later versions are compared with

Everybody who installs this version will upgrade it some day. For that day, it leaves a database written by its own server and what its API said of it:

```bash
npm run upgrade:data -- --tree .
```

It fills an empty database with what somebody can do in Ámbar, once: machines that send, alerts that are looked at, cases, rules, exceptions, accounts. When the version has something new that is kept, it is added first to [upgrade-steps.ts](../scripts/upgrade-steps.ts). It takes eleven minutes, because one of the days has to leave for the archive.

From then on, the tests take that database to the version that is being written and ask the same questions. The answers have to be the same: every row, every event with its fields, every alert with its state and its note. The attack that was in the middle is detected, the token of the machines works, and the day in the archive comes back. The files are never made again: what they have is what the version really wrote.

If an answer has to change, the change goes in the notes, and the test says which one and why.

## 4. The checks

In a new clone, on two processors, as `CLAUDE.md` says. Then the installation, from the release before to this one, with real containers: `./deploy/ambar apply`, with a host that goes on sending meanwhile.

## 5. The page on GitHub

After the merge, the tag `v0.4.1` on `main` and a release with the notes. With it go the names and versions of everything that is not ours in the images, in the CycloneDX format, for whoever has to look for a known problem in them:

```bash
npm run --silent sbom > ambar-0.4.1.cdx.json
```

What comes from the system of each image is not in that list. The base of each one is in the first lines of its Dockerfile.

## What is not done yet

The images are built in the machine of whoever installs, from the source and the lock file. Publishing them, signed and with the list of all that is inside, needs a workflow that can write packages in the name of the project. Until then nobody has to trust a registry, and an installation takes some minutes more.
