# Screenshots

Taken by session S7b from `npm run demo` data (seed 42), in the production build (`vite preview`, strict Content Security Policy), English unless the name says otherwise. PNGs are reduced to 256 colours. Session S8 retook the two alert pages (they now show the copy buttons added after S7b's set) and recorded the demo GIF, both from the Docker stack on `http://localhost:8080` (nginx serving the production build) with the same data. Session S49 retook every PNG with the Ámbar name and logo, the same way: the same pages, sizes, themes and languages, `npm run demo -- --reset` data (seed 42) and the production build in `vite preview`. Session S50 retook every PNG in direction D (DESIGN.md §5) the same way, at the default range (last 24 hours). The review of the redesign ([S50b](../decisions/S50b.md), 2026-12-22) retook all of them and recorded the demo GIF again on the reviewed screens, with the same story as before ([S49b](../decisions/S49b.md)). Version 0.3 ([R03](../decisions/R03.md), 2026-12-24) retook the pictures and recorded the GIF again the same way, because the menu has four pages more and an alert says why it was triggered, and added two pages that are new. Version 0.4 ([R04](../decisions/R04.md), 2026-12-26) retook them, with the pages of the guide, and recorded the GIF again, because every page changed with the first use of the dashboard ([S54](../decisions/S54.md)).

| File | What it shows |
| --- | --- |
| `demo.gif` | 48 s at 1280 px, 10 frames per second, recorded from the real app: the Overview, the critical alert "Successful SSH login after a brute force" with its folded events and its playbook in Spanish, the ATT&CK matrix for the last 7 days, and a live brute force followed by a successful login sent to `POST /api/ingest`, arriving as two alerts with their notifications while the light of the tower turns on |
| `overview.png` | Overview at 1440 px, dark theme: the "Needs your attention" frame and the alerts to start with, then the activity, levels and sources panels |
| `alerts.png` | Alerts list, last 24 hours, 1440 px |
| `events.png` | Events (S20): what failed in the last 24 hours outside the web servers, with the search, when it happened and the values of its fields, 1440 px |
| `alert-with-playbook.png` | An alert from the demo with what happened, why it was triggered, its events, its playbook and what to do next, 1440 by 1400 |
| `attack.png` | ATT&CK matrix, techniques with alerts in the last 24 hours, 1440 px |
| `risk.png` | Risk (S28): the hosts whose open alerts add up to the most points, 1440 px |
| `rule-editor.png` | A rule written in the dashboard (S30), without errors and tried over the last seven days, 1440 by 1042 |
| `sign-in.png` | Sign-in page, 1440 px |
| `overview-light.png` | Overview in the light theme, 1440 px |
| `overview-phone.png` | Overview at 390 px (a phone), full page, with the bottom bar |
| `overview-es.png`, `alert-with-playbook-es.png` | The same pages in Spanish |
| `guide/*.png` | The pages of the user guide (S47), in English and in Spanish (`-es`), from the online demo |
| `s50/before/*.png`, `s50/after/*.png` | Every page in Spanish before and after the redesign, with the same data: `<page>-desktop.png` (1440 by 900, dark), `<page>-phone.png` (390 by 844 at twice the density, dark) and `<page>-light-desktop.png`; `after/` adds the Alerts side panel and the phone's More page. Before is version 0.2, after is direction D as reviewed in S50b |
| `before-after/*.png` | The Overview, the alert with its playbook, the events list, the ATT&CK matrix and the sign-in page before (S7) and after (S7b, with the revised colours of S7b-16) the redesign |

The brand files (mark, lockups, icon, favicon) are in `packages/web/public/brand/`; the brand is described in `docs/decisions/S49.md`, which replaced the sheet in `docs/decisions/S7b.md`.
