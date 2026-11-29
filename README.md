# STIX Generator

Turns narrative cyber threat intelligence reports (PDF/text) into STIX 2.1 bundles using Claude, then validates the result against the official schema.

![The STIX Workbench reviewing an extraction: clicking an item highlights its evidence in the report, the downgraded filter shows relationships the verifier weakened, then the relationship map, schema validation and the pre-save checks](docs/workbench-demo.gif)

*The [STIX Workbench](WORKBENCH.md) reviewing Claude's extraction of a fictional sample report
([`data/notional_reports/`](data/notional_reports/)). Every actor, victim and indicator in it is made up.*

## Getting the code

This repo includes the official STIX 2.1 schemas as a **git submodule**, so a plain clone leaves that folder empty. Clone it like this instead:

```
git clone --recurse-submodules https://github.com/matthewusmith/STIX_Generator.git
```

Already cloned without `--recurse-submodules`? Run this from inside the folder to fetch it after the fact:

```
git submodule update --init
```

## Running the interactive notebook (`phase1_walkthrough.ipynb`)

This is the easiest way to run and experiment with the pipeline — no command-line Python knowledge required beyond following these steps. Jupyter Lab and this project's dependencies are already installed and set up for you; you're just launching a program and clicking things.

### 1. Open a terminal in this folder

- In File Explorer, navigate to this `STIX_Generator` folder.
- Click the address bar at the top, type `powershell`, and press Enter. A blue terminal window opens, already pointed at this folder.

  (Alternative: hold Shift, right-click inside the folder, and choose "Open PowerShell window here.")

### 2. Start Jupyter Lab

In the terminal window, type this and press Enter:

```
.venv\Scripts\jupyter-lab.exe
```

A bunch of text will scroll by, and then your web browser should automatically open a new tab showing Jupyter Lab — a file browser and notebook editor running locally on your own machine (nothing is uploaded anywhere).

**Leave the terminal window open** while you work — closing it shuts down Jupyter Lab. If the browser tab doesn't open automatically, look in the terminal output for a line like `http://localhost:8888/lab?token=...` and copy/paste that whole URL into your browser.

### 3. Open the notebook

In the file browser panel on the left side of the Jupyter Lab window, double-click **`phase1_walkthrough.ipynb`**.

### 4. Check the kernel (important)

Look at the top-right corner of the notebook. It should say **"STIX Generator (.venv)"**. This tells Jupyter which Python environment to run your code in — the one with all this project's dependencies already installed.

- If it already says that, you're good — skip to step 5.
- If it says something else (like "Python 3" or "No Kernel"), click on that text, and in the dropdown that appears, choose **"STIX Generator (.venv)"**.

### 5. Run the notebook

Each notebook is a sequence of "cells" — some are just text/explanation (markdown), others contain runnable code. To run the whole thing top to bottom:

- Use the menu: **Run → Run All Cells**

Or run cells one at a time to see each step's output as you go:

- Click on the first code cell, then press **Shift + Enter**. This runs that cell and moves you to the next one.
- Repeat Shift + Enter down through the notebook.

As cells run, you'll see output appear directly underneath them — text, lists, JSON, etc.

### What it costs / how long it takes

Almost everything in the notebook is instant and free (it's just Python code running on your machine). The exceptions are the cells that call `extract(...)`. Those send the report to Claude (three calls per extraction) and cost money on your API account. On the default model, Claude Opus 5, each extraction costs about 2.5× what it did on Sonnet 5 per token, and takes longer. The two-pass comparison near the end runs a *second* full extraction when its guard is switched on (`if True and ...`). Everything else can be re-run freely at no cost.

### Stopping Jupyter Lab when you're done

Close the browser tab, then go back to the terminal window and press **Ctrl + C** twice (it'll ask you to confirm shutdown).

## Troubleshooting

**"ModuleNotFoundError: No module named 'stix_generator'"** — the notebook isn't using the right kernel, or Jupyter Lab was launched from the wrong folder. Confirm the kernel (step 4 above) says "STIX Generator (.venv)", and confirm you ran `.venv\Scripts\jupyter-lab.exe` from *inside* this `STIX_Generator` folder.

**An error mentioning `ANTHROPIC_API_KEY`** — this project reads your API key from a file named `.env` in this folder (not committed/shared anywhere). Confirm `.env` exists here and contains a line like `ANTHROPIC_API_KEY=sk-ant-...` with your real key.

**Kernel dropdown doesn't show "STIX Generator (.venv)" at all** — the kernel wasn't registered, or Jupyter Lab needs a restart to notice it. Close Jupyter Lab (Ctrl+C in the terminal) and reopen it.

**You renamed/moved this folder again** — the kernel and some installed command shortcuts remember the exact folder path they were set up with. If you move this folder, dependencies need to be reinstalled and the kernel re-registered from the new location; ask your assistant to redo that setup rather than trying to fix it by hand.

## Reviewing extractions in the browser (STIX Workbench)

A local web UI for submitting reports, checking every extracted item against the source text,
correcting mistakes, and saving the result as a gold-standard file:

```
.venv\Scripts\python.exe -m stix_generator.workbench
```

Then open **http://localhost:8000**. See [WORKBENCH.md](WORKBENCH.md) for the full guide.

## Running from the command line instead

If you'd rather run the whole pipeline in one shot without the notebook:

```
.venv\Scripts\python.exe -m stix_generator.pipeline data\reports\<your-report>.pdf --out data\output\<name>.json
```

Extraction is three model calls: (A) entities and observables, (B) relationships between the
entities pass A found, (C) a verdict on every relationship — `supported`, `downgrade` (to the weaker
verb the text actually supports), or `unsupported` (dropped). Every call sends the same tools, system
prompt, and a cached copy of the report, so passes B and C mostly read from the prompt cache rather
than re-paying for the report.

**Model.** Extraction uses Claude Opus 5 (`claude-opus-5`) by default. Override it per run with
`--model <id>`, or for every run by adding a line `STIX_GENERATOR_MODEL=<id>` to `.env`. (If
`STIX_GENERATOR_MODEL` is also set in your terminal, the terminal's value wins over `.env`.) Threat reports read
a lot like offensive-security material, so Opus 5's safety classifiers occasionally decline one;
requests opt into server-side fallback, which re-runs a declined pass on the model Anthropic
recommends for that refusal category (Claude Opus 4.8 for cyber). When that happens the run prints
an `EXTRACTION NOTE: Fallback model served ...` line, so you know which passes it affected. If the
fallback also declines, the run stops with a refusal error.

Flags: `--critic` adds one call after pass A where the model re-reads its own entity draft for
hallucinations, wrong types, and omissions. `--no-verifier` skips pass C (two-pass mode), which is
there so you can measure what pass C is buying you.

The pipeline also writes `<name>.extraction.json` next to the bundle — the intermediate result before
STIX construction — so a run can be re-scored or re-built without another API call.

## What's in the bundle

Every run wraps the output in a STIX `report` object that references everything else and carries the
source document's title, publication date, and URL when the extractor could find them in the text. Each
network observable becomes both a cyber observable object (`domain-name`, `ipv4-addr`, `url`, ...) and
an `indicator` with a STIX pattern, joined by `indicator --based-on--> observable`. A `STIX Generator`
identity is set as `created_by_ref` on every SDO/SRO.

Typed properties that take a STIX open vocabulary (`roles`, `sophistication`, `primary_motivation`,
`resource_level`, `malware_types`, `tool_types`, `infrastructure_types`, `identity_class`, `sectors`) are normalized against
the spec lists in `stix_generator/stix/vocab.py`; values that don't map are moved into the object's
description as "Reported <property>: ..." with a build warning. Relationships are checked against the
spec's allowed (source, verb, target) pairings in `stix_generator/stix/relationships.py` and rewritten
when needed (e.g. `threat-actor exploits vulnerability` becomes `targets`; anything with no sensible
rewrite becomes `related-to`), again with a warning. Both tables are also injected into the extraction
prompt so the model gets them right the first time and the warnings stay rare.

Object IDs are **deterministic**: they're UUIDv5 values derived from each object's type and name (or
CVE / ATT&CK ID where one exists), so re-running the same report produces the same IDs and a TIP
ingests the result as an update rather than a duplicate. `created` / `modified` timestamps still
reflect the run time.

## Measuring extraction accuracy

`stix_generator/evaluation/` scores an extraction run against a hand-verified gold-standard file
(precision/recall/F1 for entities, observables, and relationships):

```
.venv\Scripts\python.exe -m stix_generator.evaluation data\reports\<your-report>.pdf --golden data\golden\<name>.json
```

To bootstrap a gold file for a new report, run once with `--save-golden` (writes a draft from a
single extraction — hand-correct it against the source report before trusting it as ground truth):

```
.venv\Scripts\python.exe -m stix_generator.evaluation data\reports\<your-report>.pdf --save-golden
```

`--critic` and `--no-verifier` work here too. To score without calling the API, point at a saved
extraction (from the pipeline's `.extraction.json` or from `--save-extraction`):

```
.venv\Scripts\python.exe -m stix_generator.evaluation data\reports\<your-report>.pdf --from-extraction data\output\<name>.extraction.json
```

Because a single LLM run is noisy, compare configurations across several runs each. A typical
baseline capture is three runs of `--no-verifier --save-extraction data\runs\<name>-2pass-N.json`,
then three of the default, then `--from-extraction` on each to read the scorecards side by side.

The scorecard reports relationships two ways: overall, and "given both endpoints matched" — the
latter only counts gold relationships whose endpoints the model also found, which separates missed
links from missed entities. Right-endpoints-wrong-verb cases are listed separately.

## Running the tests

```
.venv\Scripts\python.exe -m pytest
```

The extractor tests use a scripted fake client (`tests/fake_anthropic.py`), and the Workbench tests
use a stubbed extractor and a temporary data folder, so nothing here touches the network, needs an API
key, or writes to `data/`.

## Project layout

- `stix_generator/` — the actual pipeline code (ingestion → extraction → construction → validation)
- `stix_generator/evaluation/` — precision/recall/F1 scoring against gold-standard extractions
- `stix_generator/review/` — the checks the Workbench runs before saving a gold file: instant rule-based checks, and an optional Claude review that flags likely mistakes
- `stix_generator/workbench/` — the STIX Workbench review UI (server + single-file HTML page); guide in `WORKBENCH.md`
- `tests/` — the test suite (see "Running the tests")
- `docs/workbench-demo.gif` — the Workbench tour at the top of this page; `scripts/make_demo_gif.py` re-records it after UI changes (no API calls; needs Node.js with Playwright, and ffmpeg)
- `data/reports/` — put source PDF/text reports here
- `data/notional_reports/` — five fictional reports for trying the pipeline or the Workbench. The actors, malware, victims and CVEs are invented and every indicator is in a reserved range; the only real names are a few legitimate utilities (PowerShell, rclone and the like), there to test the tool-vs-malware rule (see the README in that folder)
- `data/output/` — generated STIX bundles land here
- `data/golden/` — hand-verified gold-standard extractions, used to score accuracy
- `data/workbench/` — one folder per Workbench run (report text, original and edited IR, review marks)
- `phase1_walkthrough.ipynb` — the interactive notebook described above
- `third_party/cti-stix2-json-schemas/` — official STIX 2.1 JSON schemas, included as a git submodule (see note in `stix_generator/validation/validator.py` for why); see "Getting the code" above if this folder looks empty
