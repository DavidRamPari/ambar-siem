# The design contract

Written by S49, before S50 builds the design system and moves every screen to it ([roadmap](ROADMAP.md#between-phases-1-and-2--the-dashboards-design)). It says who looks at each screen and to decide what, the principles the screens follow and where each one comes from, the brand, the two themes with every colour pair measured, and the direction David chose from the mock-ups. The decisions behind it are in [decisions/S49.md](decisions/S49.md).

The look of 0.1 was chosen for a personal project: the arcade concept of S7b, black and yellow. It is replaced so that phase 2 builds search, tuning and cases once, on the new design. A screen changes how it looks and how it is ordered, not what it does.

## 1. Who looks at each screen, and to decide what

Three people:

- **Someone who looks after security among other jobs**, such as the IT person of a small company. They come in once or twice a day and need the screen to say what to look at and what to do.
- **An experienced analyst.** They have used another SIEM, expect to find what they know in its usual place, and work fast, also with the keyboard.
- **Someone evaluating the product.** They watch a five-minute demo and keep the clarity, the brand and the trust it gives.

| Screen | The question it answers first | What it lets you decide |
| --- | --- | --- |
| Overview | What needs my attention now? | Which alert to start with |
| Alerts | Which alert do I look at now? | Open one, or acknowledge several at once |
| Alert detail | What happened, to which host and user, and what do I do? | Acknowledge it and close it with a resolution |
| Events | What exactly happened around this? | Confirm or rule out what the alert says |
| ATT&CK | Which techniques did we see, and where are we blind? | Which logs to connect and which rules to turn on |
| Rules | What does the system detect, and where does each rule come from? | Turn a rule on or off |
| Hosts and connectors | Which sources send, and which went quiet? | Check a machine or add another |
| Security | Who did what? | Revoke a token, read the audit log |

The first four questions come from S7b and stay.

## 2. Principles, each with its source

1. **Each screen answers one question first.** Stephen Few defines a dashboard as one screen with what matters most, to watch at a glance, and criticizes what does not fit, what has no context and what is decoration ([Why Most Dashboards Fail](https://blogs.ischool.berkeley.edu/i247s13/files/2013/02/WhyMostDashboardsFail.pdf), 2007). Nielsen's heuristic 8: leave out what does not help the task.
2. **What people know, in its usual place.** Nielsen's heuristic 4 ([the ten heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/)): follow conventions so nobody has to guess. The conventions of a SIEM: a menu by task, a queue with a side panel, status plus verdict, time at the top right.
3. **Explain before showing.** Studies with analysts ask for alerts that explain themselves and carry their context: a good alert is reliable, explainable, analytical, contextual and transferable ([Alahmadi, Axon and Martinovic, "99% False Positives", USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi)), and when twelve analysts reviewed real alerts of their own centre, about 83 % of their verdicts were right but only about 39 % of their explanations matched the real cause ([Moosmann, Pekaric and Apruzzese, DIMVA 2026](https://arxiv.org/abs/2604.22001)). Nielsen's heuristic 2: the user's language, not the system's.
4. **Colour has a job, and severity never depends on colour alone.** [WCAG 2.2](https://www.w3.org/TR/WCAG22/) 1.4.1 (level A). [IBM Carbon](https://www.carbondesignsystem.com/patterns/status-indicator-pattern) and [PatternFly](https://patternfly.org/patterns/status-and-severity) ask for text, shape and colour together, and PatternFly keeps severity and status as separate scales. Each level carries its name and a five-step meter.
5. **Contrast measured, not judged by eye.** WCAG 1.4.3: 4.5 to 1 for text (3 to 1 when large). WCAG 1.4.11: 3 to 1 for control borders and graphical marks. Every pair of the mock-ups is measured (section 4).
6. **Two themes, and the dark one is not pure black.** Google's Material guidance uses a very dark grey instead of black for dark surfaces: small light text smears less and colours stay apart, and it asks for less saturation on dark ([Material Design dark theme](https://design.google/library/material-design-dark-theme)). Nielsen Norman Group: offer both themes and follow the system's choice ([Dark mode](https://www.nngroup.com/articles/dark-mode/)). The black version was mocked up only to compare (section 4).
7. **Tables made for many rows.** IBM Carbon: 40 px rows by default, 24 and 32 for dense views; the batch action bar appears when rows are selected; when the detail does not fit in an expanded row it goes to a side panel ([style](https://carbondesignsystem.com/components/data-table/style), [usage](https://carbondesignsystem.com/components/data-table/usage/)). The tables already use 40 px.
8. **The side panel keeps the keyboard working.** Elastic's flyout: focus enters when it opens, returns when it closes, and Escape closes it ([EUI, flyout](https://eui.elastic.co/docs/components/containers/flyout/)). WCAG 2.4.7 (focus visible) and 2.4.11 (focus not hidden).
9. **Targets of at least 24 by 24 px** (WCAG 2.5.8) and content that works at 320 px wide (WCAG 1.4.10; data tables are exempt).
10. **The system says what it is doing.** Nielsen's heuristic 1. It exists today (the live indicator, "Saving…", errors that say what to do) and stays.
11. **Plain words, addressed as tú, no sustained capitals.** S7b's fifth principle, kept.

## 3. The brand

### The name: Ámbar

David chose Ámbar on 9 December 2026, from a family of mineral names for his products. It needs no explanation: amber is the colour of a warning light, and amber is the resin that keeps what it traps intact for millions of years, as a SIEM keeps the evidence. The repository, the packages, the settings and the database keep the code name Centinela.

Whether it can be told apart from other security products (checked on 9 and 11 December 2026):

- Indecopi, Peru's trademark office, classes 9 and 42 (phonetic search, marks in force): no ÁMBAR. The closest are AMBEL (class 9) and AMBU (an application, class 9).
- Outside Peru, Ambar Telecomunicaciones (Santander, Spain) has a cybersecurity department with an incident response team, Ambar-CSIRT. Low risk in Peru, medium if the product is sold in Spain.
- Peru's official alert for missing people is called Alerta Amber (Law 31939), and this product lives on alerts. David kept the name knowing it.
- Microsoft Sentinel and SentinelOne, the reason to leave the name Centinela, share nothing with it.

The name is not registered yet; registering it in classes 9 and 42 is David's decision. [TRADEMARKS.md](../TRADEMARKS.md) keeps it and the logo out of the code's license.

### The mark: the tower and its light

A tower that keeps watch and, behind it, its light: a rook with three merlons, a band, a body that narrows upwards, a collar and a base, and an amber disc behind its body that shows as a half disc. The light keeps a gap of one module from the tower, so the mark also works in one colour. It replaces S7b's "Containment" mark and its arcade concept.

The geometry is exact (`packages/web/src/components/brand/mark-paths.ts`): the tower is a polygon on a 1-module grid (17 wide, 22 tall) and the light is an arc of radius 4. A second drawing on a 16-unit grid, with whole pixels for the merlons and their gaps, is used at 20 px and below, so the favicon stays sharp on a screen at 100 %.

### The wordmark: Ámbar in Corridor

The word is drawn with Corridor, the letters S7b drew for the dashboard: one-unit monoline strokes on an orthogonal grid that turn corners with a one-unit radius. Á, m, b and r are new and follow the same rules. The capital Á is 4.5 units wide, between the digits (4) and a wide capital (5). Its acute accent is the only diagonal of the alphabet, as thick as the letters and cut flat at top and bottom, and it takes the colour of the light. A square accent, like the tittle of the i in the old wordmark, read as a dot over the A rather than an accent, so it was dropped.

In the lockup the tower is exactly as tall as the word with its accent: its top is level with the tip of the accent and its base stands on the baseline. Below 20 px of height, the mark goes alone.

Corridor is used for the wordmark and for the Overview's scoreboard numbers only, never in text or tables.

### Colours

| Name | Hex | Role |
| --- | --- | --- |
| Ivory | `#F4EEDF` | The tower and the letters on dark backgrounds |
| Amber | `#F0A83F` | The light and the accent on dark backgrounds; the primary action and the focus in the interface |
| Ebony | `#17130F` | The tower and the letters on light backgrounds |
| Deep amber | `#B8701A` | The light and the accent on light backgrounds (3.9 to 1 on white) |
| Night blue | `#0A0E13` | The app icon's tile and the dark theme's background |

### Type

- **Atkinson Hyperlegible Next** for the whole interface, and **Atkinson Hyperlegible Mono** for addresses, times, hosts, techniques, log lines and commands: it tells l, I and 1 apart, and 0 and O, which is what matters in IP addresses and host names (S7b, kept).
- **Corridor** for the wordmark and the scoreboard numbers.
- The type scale of S7b stays: 12, 13, 14, 16 and 22 px; page titles move to 24 px.

### Voice

- Addressed as tú, in full sentences, without sustained capitals.
- The dashboard speaks as tú and the generated playbooks as usted ("Revise", "Verifique"): they are unified as tú.
- The playbook label goes from "Generada con IA — revísala antes de usarla" to two sentences: "Generada con IA. Revísala antes de usarla."
- "Usuarios: Ninguno" instead of a lone dash.

## 4. The two themes

Measured with the same script for every round of mock-ups: text against every surface it sits on (4.5 to 1), and severity marks, chart marks and control borders (3 to 1). Both themes pass WCAG 2.2 AA.

| Role | Dark (night blue) | Light |
| --- | --- | --- |
| Background and side bar | `#0A0E13` | `#F2F4F7` |
| Panels | `#121821` | `#FFFFFF` |
| Row under the pointer | `#18202B` | `#F6F8FA` |
| Selected row | `#241C0E` | `#FFF3DD` |
| Lines | `#1F2732` | `#E3E7ED` |
| Frame border | `#2B3543` | `#D5DBE3` |
| Control border | `#6A778A` | `#7B8696` |
| Text | `#E9E7E2` | `#121820` |
| Secondary text | `#A6ACB6` | `#4C5866` |
| Faint text | `#8D949F` | `#5F6B79` (`#56616F` in the side bar) |
| Link | `#8FB4E3` | `#1F5FBF` |
| Success | `#5DB3A2` | `#1C7A5E` |
| Primary action | Amber `#F0A83F`, text `#0A0E13` | Amber `#F0A83F`, text `#121820`, border `#B8701A` |
| Critical | `#F2545E` | `#CF2F3D` |
| High | `#EF7B3B` | `#CB5A13` |
| Medium | `#D9C24C` | `#9C7A0C` |
| Low | `#6E9FE0` | `#2563C9` |
| Informational | `#8D949F` | `#5F6B79` |
| Chart bars | Amber `#F0A83F` | Deep amber `#B8701A` |

| Theme | Pairs measured | Worst text pair | Worst mark or border |
| --- | --- | --- | --- |
| Dark, night blue | 61 | 4.85 to 1 | 3.92 to 1 |
| Light | 61 | 4.62 to 1 | 3.35 to 1 |
| Black, to compare | 61 | 4.97 to 1 | 3.70 to 1 |

Neighbouring severity levels are at least 15.4 apart in CIEDE2000 in the dark theme (low and informational) and 14.2 in the light one.

On 12 December David asked to see the dark theme in black too, only to compare, and said he likes the night blue. The black version replaces the blue ramp with neutral greys (background `#000000`, panels `#111111`, lines `#242424`, control borders `#6E6E6E`, faint text `#8F8F8F`) and passes the same checks. The dark theme is night blue; black stays a mock-up.

S50 moves these values into the contrast test that already checks every pair in both themes (`packages/web/test/theme.test.ts`).

On paper there is one theme, the light one, whatever the screen has, and only the page: no menu, no buttons (S35).

## 5. The direction: D, "Centinela renewed"

David chose D on 12 December 2026 ("it is easier to look at") over the directions A and B of the first round and C and E of the second.

- **The idea:** today's order (what needs attention first) with calmer colours, and SIEM panels under it: activity by hour, alerts by level and sources.
- **Amber** marks the action, the focus and where you are, as yellow does today; in charts it marks the alerts.
- **The Overview:** the "Needs your attention" frame with four numbers in Corridor, then "Start with these".
- **The menu** in three groups: Watch (Overview and Alerts), Investigate (Events, ATT&CK and Rules) and Configure (Hosts, Connectors, Ingest and Security), with System, Preferences and Account at the foot.
- **Alerts** with a search box, alerts by hour, filters and the side panel with "On this host".
- **The phone:** a bottom bar with Overview, Alerts, Events and More; cards instead of tables; actions fixed at the bottom of an alert.

The mock-ups, with the demo data and the dashboard's Spanish texts (the command line in the alert panel is an example):

| Mock-up | File |
| --- | --- |
| Overview, dark | [design/overview-dark.png](design/overview-dark.png) |
| Overview, light | [design/overview-light.png](design/overview-light.png) |
| Overview, black (only to compare) | [design/overview-black.png](design/overview-black.png) |
| Alerts with the side panel, dark and light | [design/alerts-dark.png](design/alerts-dark.png), [design/alerts-light.png](design/alerts-light.png) |
| An alert in full | [design/alert-detail.png](design/alert-detail.png) |
| Events | [design/events.png](design/events.png) |
| Hosts and the assistant to add one | [design/hosts.png](design/hosts.png) |
| Sign-in, with Show password and the Caps Lock warning | [design/sign-in.png](design/sign-in.png) |
| Six phone screens | [design/phone.png](design/phone.png) |

The built screens were reviewed on 22 December ([S50b](decisions/S50b.md)) and left the mock-ups in these places: an alert and a rule are read in one column, with the guide inside it and the controls beside it, because real guides are three times as long as the mock-up's; times use the 24-hour clock; a new alert is a dot and a word, without a chip; and on a phone the filters wait under one button.

## 6. What it replaces from S7b

| S7b decision | What happens |
| --- | --- |
| S7b-02, the arcade concept | Replaced by the tower and its light |
| S7b-03, the "Containment" mark and the Corridor letters | The mark is replaced; Corridor stays and draws Ámbar, with a new Á, m, b and r |
| S7b-03, the palette | Replaced by the two themes of section 4 |
| S7b-03, Atkinson Hyperlegible | Kept |
| S7b-03, the Corridor scoreboard numbers | Kept |
| S7b-04, the five principles | Kept |
| S7b-04, the radii (14, 8, 6 and 4 px) | Kept, with panels at 10 px |
| S7b-04, components, 40 px tables, Lucide icons | Kept, with the new colours |
| S7b-04, the memorable element (the scoreboard) | Kept: the "Needs your attention" frame |
| S7b-05, the "frightened" blue of acknowledged alerts | Replaced by a neutral label |
| S7b-06, the side bar with its groups at the foot | Kept; the menu gains three groups |
| S7b-07 to S7b-10 | Kept |
| S7b-11, fonts served by the product itself | Kept; no new font is needed (the logo is drawn) |
| S7b-12, the drawn mark and its generated files | The method stays, with the new geometry |
| S7b-13 and S7b-14, components and tests | Kept; the contrast test takes the new values |
| S7b-16, colour only where it means something | Kept and reinforced; the values change |
| S7b-17, loading, states and motion | Kept |
| S7b-18, tab titles and the link preview image | Kept; both say Ámbar and the image was retaken |

## 7. What does not change

- Every text goes through i18n, in English and Spanish.
- Log content is never rendered as HTML.
- Alerts from SigmaHQ rules show the author, the link and the license.
- Light and dark themes, the keyboard and screen readers.
- The same functions.

## 8. What S50 builds, and what David still decides

S50 builds the design system in code (the tokens of section 4 and the components) and moves every existing screen to it, in both themes, both languages and at phone width. Each screen is photographed before and after; automated accessibility checks run on every page; someone who has not seen the new design triages an alert, investigates it and adds a host, and what slowed them down is recorded.

Still to mock up in D before or during S50: ATT&CK, Rules, Connectors, Ingest, Security, the label of an acknowledged alert, keyboard focus, and the empty, loading and error states.

David's decisions, with a recommendation for each:

1. **The theme a new installation starts with.** Recommended: the system's, with the usual switch. Nielsen Norman Group found that people with normal vision read better on light, and advises not to impose the dark theme.
2. **Whether the side panel of Alerts enters the redesign.** Recommended: yes. It is the most repeated pattern among the SIEMs reviewed and avoids going back and forth for every alert.
3. **Whether the phone layout enters S50.** Recommended: yes. They are the same screens in another order; doing them later means touching everything twice.

Already in place since S49: the mark, the wordmark, the icons, the name in every text and the link preview (decision S49-08).
