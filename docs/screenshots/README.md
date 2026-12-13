# Screenshots

Taken by session S7b from `npm run demo` data (seed 42), in the production build (`vite preview`, strict Content Security Policy), English unless the name says otherwise. PNGs are reduced to 256 colours. Session S8 retook the two alert pages (they now show the copy buttons added after S7b's set) and recorded the demo GIF, both from the Docker stack on `http://localhost:8080` (nginx serving the production build) with the same data. Session S49 retook every PNG with the Ámbar name and logo, the same way: the same pages, sizes, themes and languages, `npm run demo -- --reset` data (seed 42) and the production build in `vite preview`. The demo GIF is still S8's, from before the brand. Session S50 retook every PNG in direction D (DESIGN.md §5) the same way, at the default range (last 24 hours), with the demo stack having no hosts or connectors added; `s50/` holds each page before and after S50.

| File | What it shows |
| --- | --- |
| `demo.gif` | 41 s at 1280 px, 10 frames per second, recorded from the real app (S8): the Overview, the critical alert "Successful SSH login after a brute force" with its folded timeline and its playbook in Spanish, the ATT&CK matrix for the last 7 days, and a live brute force followed by a successful login sent to `POST /api/ingest`, arriving as two alerts with their notifications |
| `overview.png` | Overview at 1440 px, dark theme: the "Needs your attention" frame and the alerts to start with, then the activity, levels and sources panels |
| `alerts.png` | Alerts list, last 24 hours, 1440 px |
| `events.png` | Events list, last 24 hours, 1440 px |
| `alert-with-playbook.png` | An alert from the demo with what happened, what to do next and its playbook, 1440 px |
| `attack.png` | ATT&CK matrix, techniques with alerts in the last 24 hours, 1440 px |
| `sign-in.png` | Sign-in page, 1440 px |
| `overview-light.png` | Overview in the light theme, 1440 px |
| `overview-phone.png` | Overview at 390 px (a phone), full page, with the bottom bar |
| `overview-es.png`, `alert-with-playbook-es.png` | The same pages in Spanish |
| `s50/before/*.png`, `s50/after/*.png` | Every page in Spanish before and after S50: `<page>-desktop.png` (1440 by 900, dark), `<page>-phone.png` (390 by 844, dark) and `<page>-light-desktop.png`; `after/` adds the Alerts side panel and the phone's More page. Before is the brand branch (S49) with the login fix, after is direction D |
| `before-after/*.png` | The Overview, the alert with its playbook, the events list, the ATT&CK matrix and the sign-in page before (S7) and after (S7b, with the revised colours of S7b-16) the redesign |

The brand files (mark, lockups, icon, favicon) are in `packages/web/public/brand/`; the brand is described in `docs/decisions/S49.md`, which replaced the sheet in `docs/decisions/S7b.md`.
