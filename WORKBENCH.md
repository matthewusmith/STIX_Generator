# STIX Workbench — user guide

A browser UI for the STIX Generator pipeline. You submit a threat intelligence report and watch it
run. Then you check every extracted entity and relationship against the source text, correct what's
wrong, and save the result as a gold-standard file.

Everything runs on your own machine. The only thing that leaves it is the report text, which goes to
the Anthropic API exactly as it does when you run the pipeline from the notebook or command line.
(The page also loads the IBM Plex Mono font from Google Fonts when it can. Offline, it falls back to
your system's monospace font.)

---

## The pieces

| Path | What it is |
|-|-|
| `stix_generator/workbench/server.py` | Local web server. Wraps the pipeline in HTTP endpoints and serves the UI. |
| `stix_generator/workbench/__main__.py` | What `python -m stix_generator.workbench` runs. |
| `stix_generator/workbench/static/STIX Workbench.html` | The whole UI in one file, no build step. |

The UI works in two modes:

* **Connected:** you opened it through the server, so uploads, extraction, editing and gold files are all real.
* **Offline:** you opened the HTML file directly. It loads a sample extraction baked into the file so
  you can click around, but nothing can be uploaded or saved. The runs shown in the left rail are
  mock examples. Useful for showing someone the tool.

The header tells you which mode you're in: a green dot and **server connected**, or a grey **offline · embedded IR**.

---

## First-time setup

You only do this once.

1. Open a terminal in the `STIX_Generator` folder: in File Explorer, click the address bar, type
   `powershell`, and press Enter.
2. Install the server's packages, if this copy of the project predates them:

   ```
   .venv\Scripts\pip.exe install -r requirements.txt
   ```

3. Confirm `.env` in this folder contains your `ANTHROPIC_API_KEY`. If extraction already works from
   the notebook, this is already done.

---

## Every time you want to use it

### Start the server

```
.venv\Scripts\python.exe -m stix_generator.workbench
```

You'll see `STIX Workbench: http://localhost:8000`. **Leave this window open**, because closing it
shuts the server down. It also prints each extraction pass as it completes, with token counts.

Options: `--port 8001` if 8000 is taken, and `--model <id>` to use a different Claude model for
this session. The default is `claude-opus-5`, or `STIX_GENERATOR_MODEL` from `.env` if it's set.

The server only listens on `localhost` and has no login, so other machines can't reach it. Keep it
that way.

### Open the UI

Go to **http://localhost:8000** in your browser.

### Stop when you're done

Click the terminal window and press **Ctrl + C**. Your runs and edits are saved on disk, and they're
all there again the next time you start the server.

---

## The screen

Four regions, left to right:

**Runs rail:** every report you've submitted, newest first, with live status. Click a run to open it.

**Source text:** the report as `load_report()` extracted it. The evidence quote for whatever you have
selected is highlighted here.

**Extraction list:** everything the model found, grouped by type, with tabs across the top.

**Inspector:** the selected item's full detail, and where you edit it. The **keep / drop / delete**
buttons always sit in the same place at the bottom of the inspector, whatever you've selected. On a
long item they stay pinned there while the details scroll behind them.

**Resizing:** drag the border between any two columns to make one wider or narrower. Double-click
a border to put that column back to its default width. The extraction list takes whatever space is
left, so it is never squeezed below a usable width; a column stops growing once the list reaches its
minimum. Your widths are remembered in this browser, so they're the same next time you open the
Workbench. If you make the window narrower than your widths allow, the source text gives up space
first, and your widths come back when the window is wide enough again.

The chips across the top describe the **open run**: the model that extracted it, whether critic and
verifier were on, and whether a gold file has been saved for this report. The model chip turns amber
and reads `+ fallback` if a fallback model handled any pass (see "If a run fails" below).

---

## Running a report

1. Click **+ report** in the rail (or the dashed drop area below it).
2. The run config appears, with two switches:

   * **critic:** one extra API call that re-reads the entity draft for things it missed or
     invented. Improves recall on *entities*. Off by default.
   * **verifier:** pass C. Judges every relationship the model proposed as supported, downgrade, or
     unsupported, and drops the unsupported ones. Improves precision on *relationships*. On by
     default; turn it off only when you're measuring two-pass against three-pass.
3. Click **choose report…** and pick a `.pdf`, `.txt`, or `.md` file. Anything else is rejected
   immediately, before any API spend.
4. The run appears in the rail and moves through its stages: `queued → loading → extracting →
   building → ready`. Extraction is the slow part: on Opus 5, the first real runs took about 2
   minutes, and about 3 with critic on. While a run is in progress the source pane says so; it never shows another report's text.

Runs execute one at a time. If you submit a second report while one is extracting, it waits in
`queued`.

When a run reaches `ready`, its extraction loads automatically.

### If a run fails

The rail row turns red and shows the reason. The source pane repeats it in full.

* **rejected:** wrong file type, or an empty or oversized file. Convert it to PDF or plain text.
* **truncated:** the model's answer hit the output limit on every retry. The report needs
  splitting, or `MAX_TOKENS_CEILING` in `extraction/extractor.py` needs raising.
* **refused:** Claude's safety classifiers declined the report and the fallback model declined it too.
  Threat reports read a lot like offensive-security material, so this occasionally happens to
  legitimate reports. One fallback is automatic: when Opus 5 declines a pass, the API re-runs it on
  the model Anthropic recommends for that refusal category (Claude Opus 4.8 for cyber). Only a
  second refusal lands here.
* **interrupted:** the server was stopped while the run was in progress. Submit the report again.
* **failed:** anything else. The full traceback is in the terminal window.

---

## Building an extraction by hand (manual runs)

You can skip the model entirely and build the extraction yourself. That costs nothing and needs no API
key. A gold file built this way is the most trustworthy kind: when you correct a model's draft, it's
easy to accept items you'd never have extracted yourself, which quietly favours the model when you later
score it.

1. Click **+ report** and choose **Manual, no model**. The critic and verifier options disappear.
   Pick the report as usual. The run is ready immediately, with an empty extraction, and the runs rail
   marks it **manual**. A manual run never writes to `data\output\`, so it can't overwrite a model
   run's output for the same report.
2. **Add items.** Highlight a phrase in the report, then click **+ entity** or **+ observable**. The
   highlighted text becomes the item's evidence. Observables are typed automatically; for entities,
   pick the type from the TYPE chips.
3. **Fill in details.** Some types have a **DETAILS** section in the inspector for the fields that change
   the STIX bundle: a location's country code or region, a vulnerability's CVE ID, CVSS score and fixed
   version, an attack pattern's ATT&CK ID, a campaign's first-seen date and objective, an
   intrusion-set's first-seen date. A location with neither a country nor a region is left out of the
   bundle, and the inspector says so. A vulnerability named like a CVE (e.g. `CVE-2099-21455`) gets its
   CVE ID automatically.
4. **Link items.** With an item selected, use **LINK** in the inspector:
   * Choose the direction: **this → other** or **other → this**.
   * Pick the other item, then the verb. Only the verbs STIX allows between the two types are listed,
     so you can't build a link STIX would have to rewrite. Some types have no outgoing verbs (e.g.
     vulnerabilities, observables), so link those from the other side.
   * Click **add link**. The new relationship is selected, ready for its evidence.
5. **Add evidence to anything.** Select an item or relationship, highlight the supporting text, and
   click **use as evidence for …** in the highlight bar. This also replaces a wrong quote on a model
   run. Undo can reverse it.
6. **Set the report details.** Click **edit details** under the report title to set the title,
   publication date, publisher and URL. If the builder can't read the date, it says so right there.
   This works on model runs too, where the model sometimes gets these wrong.
7. Save as gold as usual. The pre-save panel won't save or review an empty extraction.

Until the extraction has at least one item, the VALIDATION tab reads **NOTHING EXTRACTED YET** instead of
showing an error.

---

## Reviewing an extraction

This is the main job: confirming that each thing the model found is actually in the report.

Click any row in the extraction list, and three things happen at once:
* The row's evidence quote is highlighted in the source text on the left.
* The inspector fills in on the right.
* If you're on the map tab, the map centres on the item.

**The coloured dot** on each row is grounding status:

* **green:** the model's evidence quote was found verbatim in the report. The claim is anchored.
* **amber:** the quote could not be found. This does *not* automatically mean the model made it
  up. It often means the model paraphrased something real, or the PDF text extraction mangled the
  line (PDFs often split words and domains with stray spaces). It means *you* have to look. Every
  amber row deserves a read.

The **unverified** filter above the list shows you only those. That's the queue.

Use **keep** and **drop** in the inspector to record your judgement on entities and observables. The
counter in the header tracks how far through you are. Dropped items are left out of the gold file,
along with every relationship that touches them, but stay visible (faded) so the count stays honest.
Relationships have **keep** and **delete** instead: a wrong relationship is simply removed. Your marks
are saved with the run, so you can stop partway and come back later.

### Reading the relationship rows

Relationships show the verdict the **verifier** gave them (see "Running a report"):

* **supported:** the verifier found text backing the relationship as stated.
* **downgraded:** the report connects the two items, but less strongly than the proposed verb
  claimed, so the verifier swapped in a weaker one. For example "BRINE LANTERN *owns* the C2
  infrastructure" became *uses*, because the report says the servers are rented. The row shows the
  new verb, and hovering its "downgraded" tag shows the original. In the inspector the verdict reads
  *downgraded from owns*, with a short explanation. If you disagree, pick the original verb again from
  the VERB menu. Downgrades are judgement calls, so they're worth a quick look; the **downgraded**
  filter lists only these.
* Relationships judged unsupported were already dropped before you saw them. They're listed in the
  **VALIDATION** tab under extraction notes, so nothing disappears silently.

---

## Correcting an extraction

Every edit saves to the server automatically about a second after you stop. The header shows
`unsaved edits` → `saving…` → `all edits saved`. If it shows **save failed** in red, hover it for the
reason. The edit was rejected (for example a relationship pointing at something that no longer
exists) or the server isn't running. There's no save button for edits, only for promoting the whole
thing to a gold file.

The server re-checks grounding on every save, so an amber dot turns green once you fix an evidence
quote. It also rebuilds and re-validates the STIX bundle, so the VALIDATION tab is always current.

Your edits never overwrite what the model produced. The run folder keeps the model's original IR
alongside your edited copy (see "Where files end up").

**Rename, re-describe, add aliases:** type in the inspector fields.

**Change an entity's type:** click a different chip in the TYPE row. This is the most common
correction: tools misfiled as malware, infrastructure filed as tools. A one-line description of the
selected item's type sits under the chips, edged in that type's colour. **Hover over another chip** and
the description previews that type ("intrusion-set · A vendor's tracking name…"), then goes back when you
move away, so you can check a type before switching. The group headings in the extraction list (TOOL,
MALWARE, RELATIONSHIPS, …) show the same text as a tooltip.

Notes in the inspector use grey text to **explain** (type descriptions, how vocabulary values are
handled). An **amber** note is a warning that something needs your attention, e.g. an observable's value
doesn't fit its type.

**threat-actor or intrusion-set?** A name a security vendor uses to *track* a group's activity (APT28,
FIN7, "BRINE LANTERN") is an intrusion-set; other vendors' names for it are aliases. A threat-actor is
who is actually behind it: a person or handle, a government agency, a company, or a group that speaks
for itself. When a report says who runs a tracked group, link them: intrusion-set `attributed-to`
threat-actor.

**Merge two entities that are the same thing:** select one, then pick the other from **MERGE INTO**.
The names fold into the survivor's alias list, every relationship rewires to it, and the duplicate's
`local_id` disappears. Self-referencing relationships created by the merge are removed.

**Fix a relationship:** select it and use the three dropdowns: source, verb, target. The line
underneath says whether the triple is a valid STIX pairing. If it isn't, it tells you what the builder
will emit instead. For example, `threat-actor -exploits-> vulnerability` will be written as `targets`,
because that's what the STIX 2.1 spec allows. Green means it'll be emitted as you typed it; amber
means it'll be rewritten.

**Add something the model missed:** select the phrase in the source text on the left. A bar
appears offering **+ entity** and **+ observable**. The selected text becomes the new item's evidence
quote, so it's grounded by construction. Set its type and name in the inspector.

For **+ observable**, the Workbench works out the type for you:
* It refangs the text: `[.]`, `(.)`, `{.}` become `.`; `[:]` becomes `:`; `hxxp` becomes `http`.
* It recognises a **url** (keeping the full path and the report's scheme), an **ipv4-addr**, an
  **ipv6-addr** or a **domain-name**.
* If you select a few words around the indicator ("a second C2 server, 198.51.100.12, was"), it picks
  out the indicator itself. The whole selection is still kept as the evidence quote.

If the guess is wrong, click the right chip in the TYPE row: for observables it shows domain-name,
ipv4-addr, ipv6-addr and url, each with a hover hint. If an observable's value doesn't look like its
type (say, a domain filed as an ipv4-addr), an amber note appears under the chips. The VALIDATION tab
also lists it, because the indicator built from it would never match anything.

**Add a missing relationship:** the **+ add** button in the RELATIONSHIPS group header. It creates
a `related-to` between the first two items; change the endpoints and verb in the inspector.

**Delete a relationship:** the **delete** button in its inspector.

**Delete an entity or observable:** the **delete** button next to keep and drop, at the bottom of the
inspector. It removes the item from the extraction, together with every relationship that uses it. If
there are any such relationships, you're asked to confirm first and told how many. Use it for things
that shouldn't be in the extraction at all, such as an item you added by mistake or one the model
already found. Use **drop** instead for something the model extracted that turns out to be wrong. A
dropped item stays visible and keeps your review honest; a deleted one is gone from the list. The
model's original output is always kept in the run folder (`extraction.original.json`), whatever you
delete.

Tip: if what you've added duplicates something the model found but with a different name, **merge**
it into the model's item instead of deleting it. Its name is kept as an alias.

**Undoing a delete:** every delete, whether of an entity, observable or relationship, brings up a
bar at the bottom of the screen: *Deleted 'MiniMax' and 1 relationship — **Undo***. Undo puts
everything back as it was: the item, the relationships that went with it (in their original places),
and your keep/drop marks. If you delete several things in a row, each Undo restores the most recent
one, and the bar shows how many deletes can still be undone.

Undo is only available until your next change. Editing anything, marking keep or drop, or opening
another run closes the bar for good, because restoring the earlier state would also wipe out that
change. Click ✕ to close the bar yourself. So if you delete something by mistake, undo it *before*
doing anything else.

### Filters

Above the list: **all**, **unverified**, **downgraded**, **edited**, **dropped**. `edited` is the most
useful on a second pass, because it shows only what you've touched.

---

## The other tabs

**GOLD IR:** exactly what **save as golden** will write: the corrected extraction minus dropped
items, and minus any relationship that touches a dropped item. Same shape as
the files in `data\golden\` and the `.extraction.json` files the pipeline writes, so it's directly
comparable.

**VALIDATION:** the STIX 2.1 schema result for the bundle built from your current edits, plus the
extraction notes (pass C verdicts, fallback notices, grounding). It also has a pairing check listing
every relationship the builder will rewrite. Rewrites aren't errors, because the builder fixes them,
so they don't make the bundle INVALID.

**MAP:** the relationship graph, laid out in columns: actor and campaign, TTPs, tooling,
infrastructure and targets, observables. Built from the live IR, so anything you add appears
immediately. Click a node to select it. The source pane and inspector collapse on this tab to give
the graph room.

---

## Saving a gold file

Click **save as golden ↓** in the header. Before anything is written, a **pre-save check** panel opens.

**Automatic checks** run straight away. They're instant and free, and they use the same rules as the
STIX builder, so they never disagree with it:
* **Amber, worth a look:** the bundle won't build or validate; duplicates (same name or alias, the same
  name under two types, the same observable twice, the same relationship twice); an observable whose
  value doesn't fit its type; a location with no country or region (the builder would leave it out);
  a malformed CVE ID; evidence that's missing or can't be found in the report; an item linked to itself.
* **Grey, often fine:** near-identical names, items linked to nothing, relationship verbs the builder
  will rewrite, and values outside STIX's standard lists. Similar notes are grouped into one line.

Every finding links to the items it's about. Click one to close the panel and jump to that item, then
open the panel again with **save as golden** when you're done.

**Claude's review** is optional: click **Ask Claude to review**. Claude reads the report and your
corrected extraction and flags likely mistakes the automatic checks can't judge:
* items filed under the wrong type;
* duplicates under different names;
* items or relationships the report doesn't support;
* relationship verbs that claim more than the text says;
* up to a few clearly stated things that are missing.

**It never changes anything itself.** Every flag quotes the report so you can check it quickly, and
each one has:
* **Apply**, which makes the suggested change using the Workbench's own edit actions (retype, merge,
  change the verb, drop). The Undo bar then shows *Applied: merge … into … — Undo*. Undoing puts the
  extraction back exactly as it was and reopens the flag. Several applies can be undone one at a time.
* **Dismiss**: a dismissed flag isn't shown again on later reviews, unless the item it was about
  changes.

The Workbench checks each flag's quote against the report, using the same matcher as the evidence
dots. If a quote can't be found, the flag gets an amber note: treat that flag with suspicion.

If you've changed an item since the review, its flag's Apply is switched off, so a stale suggestion
can't be applied to something it wasn't about. A review is one model call. Its timing on real reports
hasn't been measured yet; expect a minute or two.
Its result is saved as soon as it arrives, so reloading the page doesn't lose it. The panel shows the
token count and which model answered.

**Save as gold** writes the file. Open checks and flags never block saving. The GOLD IR is written to
`data\golden\<report-name>.json`, and the header confirms the path.

Every review, every Apply or Dismiss, and a summary at each save are kept in the run's
`review_log.json`. That way you can always see how much the model shaped a gold file. The gold file
itself stays a plain extraction.

If a gold file for that report already exists, it isn't overwritten. It's renamed to
`<report-name>.<date-time>.bak.json` first, so an accidental save never destroys earlier work.

Two important things about gold files:

1. **A gold file is ground truth.** It's what accuracy is measured against, so it needs to be right.
   Work through the whole extraction (every amber row read, every type checked) before saving one.
   A gold file saved from an unreviewed extraction just measures the model against itself.
2. **They're plain JSON.** You can hand-edit them later in any text editor if you spot something.

Once you have a gold file, score a run against it from the command line, without paying for
another extraction:

```
.venv\Scripts\python.exe -m stix_generator.evaluation data\reports\<report>.pdf --from-extraction data\output\<report>.extraction.json --golden data\golden\<report>.json
```

`data\output\<report>.extraction.json` is the model's original output, written when the run
finished, before any of your edits.

---

## Sharing the UI with someone

Send them just `stix_generator\workbench\static\STIX Workbench.html`. They double-click it and it
opens in any browser with a sample extraction loaded: no Python, no install, no server. They can
click through the whole interface, but they can't upload a report or save anything. That needs the
server, which needs the repo and an API key.

---

## Where files end up

| Path | What lands there |
|-|-|
| `data\reports\` | reports you upload through the UI (a different file with the same name gets `-2`, `-3`, …) |
| `data\output\<name>.json` | the STIX 2.1 bundle as the model produced it |
| `data\output\<name>.extraction.json` | the model's IR, for re-scoring and re-building with no API call |
| `data\workbench\<run-id>\` | one folder per run: `meta.json` (status, settings), `text.txt`, `extraction.original.json` (never modified), `extraction.json` (your edits), `review.json` (keep/drop marks), `review_log.json` (Claude's reviews, what you did with each flag, and each gold save), `bundle.json` and `validation.json` (rebuilt on every edit) |
| `data\golden\<name>.json` | gold files you save from the UI |

`data\workbench\` is ignored by git, like `data\output\`.

To delete a run, stop the server and delete its folder under `data\workbench\`.

---

## For developers: the HTTP API

The UI is the only client, but the endpoints are plain JSON:

| Method and path | Does |
|-|-|
| `GET /api/health` | `{ok, model}` — the UI uses this to decide connected vs offline |
| `GET /api/runs` | `{runs: [...]}`, newest first: status, failure `{code, detail}`, counts, settings |
| `POST /api/runs` | multipart `file`, `critic`, `verifier` → `{run_id, status}`; a 400 with `{detail: {code: "rejected", detail}}` on a bad file |
| `POST /api/runs/manual` | multipart `file` → `{run_id, status}`: a manual run, ready at once, no model. A separate URL on purpose, so a server too old to know manual runs answers 404 instead of running a paid extraction. `GET /api/health` lists `"manual"` in `features` when it's available. |
| `GET /api/runs/{id}` | run metadata plus `extraction`, `validation`, `warnings`, `build_warnings`, `review`, `golden_exists` |
| `GET /api/runs/{id}/text` | `{text}`, the loaded report text |
| `PUT /api/runs/{id}/extraction` | `{extraction, review}` → re-grounded IR, validation, warnings; a 422 with a reason if the IR is malformed |
| `POST /api/runs/{id}/golden` | `{gold: <IR>}` → `{path, backup}`; also logs the save in `review_log.json` |
| `POST /api/runs/{id}/checks` | `{gold: <IR>}` → `{findings}`, the instant pre-save checks |
| `GET /api/runs/{id}/review` | the latest Claude review (or `null`) and whether one is running |
| `POST /api/runs/{id}/review` | `{gold: <IR>}` → runs a review (one model call; a 409 if one is already running) |
| `POST /api/runs/{id}/review/flags/{flag_id}` | `{status: "applied" \| "dismissed" \| "open"}` |

To start runs from somewhere other than a file upload (for example a reports database), call
`RunStore.submit_text(name, text, critic=False, verifier=True, manual=False)` on `app.state.store`. It queues the run
exactly like an upload, and the run shows up in the UI.

Tests: `tests/test_workbench_server.py` covers the API against a temporary data folder with a stubbed
extractor, so it makes no API calls and never touches `data\`.

---

## Troubleshooting

**Header says "offline · embedded IR" but the server is running:** you opened the HTML file directly
instead of going to `http://localhost:8000`. Use the URL.

**`ModuleNotFoundError: No module named 'fastapi'` (or `uvicorn`):** the install step didn't run, or
ran against a different Python. Re-run `.venv\Scripts\pip.exe install -r requirements.txt` from
inside the repo folder.

**`ModuleNotFoundError: No module named 'stix_generator'`:** you started the server from the wrong
folder. `cd` into `STIX_Generator` first.

**`WARNING: ANTHROPIC_API_KEY is not set` at startup:** the `.env` file is missing or doesn't have
your key. Runs will fail at extraction until it's fixed.

**Port 8000 is already in use:** another program, or an old Workbench window, is using it. Close the
old window, or start with `--port 8001` and open `http://localhost:8001`.

**A run sits at "extracting" for minutes:** long reports with critic on can take several minutes on
Opus 5. Watch the terminal window, which prints each pass as it completes. If it's genuinely stuck,
press Ctrl + C and restart; the run is marked **interrupted** and you can submit it again.

**"server out of date: restart it" in red in the header:** the Workbench's code was updated after
the server was started. The page itself is always current, but the server is still running the old
code and may reject edits that use anything new, such as a newly added type. Click the server's terminal
window, press Ctrl + C, and start it again with `.venv\Scripts\python.exe -m stix_generator.workbench`.
Your runs and edits are kept.

**"save failed" in the header:** hover it for the reason. If it says the server responded with an
error, the edit was invalid and you need to undo it. If nothing responds at all, check that the
terminal window is still running.

**Two people editing the same run:** last write wins, silently. Don't. It's a single-analyst tool
until someone adds locking.
