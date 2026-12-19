# BugScope AI

AI-assisted bug bounty reconnaissance. Discovers endpoints in a target's
scope, then ranks each one by bug likelihood using **Laya**, an open-source
local decision model — so you hunt where bugs are most likely, not blindly.
No API key, no cloud call, no endpoint data leaves your machine.

> **Authorized use only.** Scan targets you own or that are explicitly
> in scope for a bug bounty / pentest engagement. Scores are *candidates
> for manual testing*, never proof of a vulnerability.

## How it works

1. **Recon**: Crawl the target, extract JS files, parse API endpoints, forms, robots.txt, sitemap.xml
2. **Score**: Each endpoint is described as text and given to Laya
   (`convaiinnovations/laya-multilingual`, 322M mmBERT + decision head,
   non-generative) with one typed `noul` question per class — IDOR, XSS,
   SQLi, auth bypass, SSRF, info disclosure
3. **Rank**: Endpoints sorted by candidate score. Test the top ones first, by hand.

### Honest scoring notes

- Laya's multilingual checkpoint is **uncalibrated and can be over-confident**,
  so a score is a ranking signal, not a calibrated probability and not a finding.
- Final score = **0.6 × Laya + 0.4 × built-in heuristics**. If Laya is not
  installed or fails to load/predict, BugScope falls back to heuristics only
  and says so in the output — a scan never crashes because of the model.
- The model only sees the endpoint's URL, method, parameter names, auth flag,
  discovery source and JS snippet. It does not test the endpoint.

## Evidence, abstention and honest reports (2026-12-19 audit)

Full audit: [`docs/AUDIT.md`](docs/AUDIT.md). The first real scan reported
33/33 "high risk", 29 of them one identical SPA shell page. Now:

- Two random-path probes per host (inside the same rate limit) identify
  catch-all/soft-404 shells; identical response bodies are duplicates,
  never findings, and never sent to the model. Sensitive files must also
  *look* like the file (`.git/HEAD` starts `ref:`, `.env` has `KEY=` lines).
- Every finding separates **ranking score / confidence (`null` until
  calibration is measured) / severity (concrete evidence only, never a
  score) / evidence quality / verification / scope**, with an explanation
  and limitations. Signal-free endpoints get an explicit **abstention**,
  and flat Laya output (all classes ~equal) is recorded and ignored.
- Auth is observed (401/403/login redirect, or actually served logged-out)
  or `"unknown"` — never assumed false.
- Configurable scope (`--scope "example.com,*.example.com"`, or the web
  field). Third-party scripts/links are a separate inventory, not bugs.
- Dashboard counters: candidates / confirmed / unverified / abstained /
  duplicate / rejected / third-party. **Confirmed only happens when you
  click confirm after manual testing.**

```bash
python -m bugscope scan https://target.com --check-files --scope "*.target.com"
python scripts/benchmark.py              # offline labelled fixtures + baselines
python scripts/benchmark.py --with-laya  # + real Laya, on your GPU machine
```

Benchmark limits, plainly: synthetic hand-labelled patterns, so it is a
regression benchmark, not real-world accuracy. Laya's real accuracy is
unknown until `--with-laya` runs on a machine with the model.

## Quick start

Python 3.10+ (Laya requirement).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m bugscope scan https://target.com --output report.json
```

Laya is the default scorer. **First run downloads the model once**
(~1.3 GB into the Hugging Face cache; `pip install` also pulls torch +
transformers, which is the bigger download). After that it runs fully
offline, on CUDA if a GPU is available, otherwise CPU. The model is loaded
once per run and reused for every endpoint/subdomain.

Rules only, no model at all:

```bash
python -m bugscope scan https://target.com --scorer heuristic
```

Configuration (optional env vars):

| Variable | Meaning |
|---|---|
| `LAYA_MODEL_ID` | Override the Hugging Face model id |
| `BUGSCOPE_LAYA=0` | Disable Laya, use heuristics |

## Web page (easiest)

```bash
python -m bugscope web
```

Opens **http://localhost:8500** — enter the target, pick scorer
(Laya / heuristic), max pages, subdomains, request speed,
HackerOne username / custom header, tick the in-scope
confirmation, and hit **Scan**. You get live progress (stage, %,
elapsed time, log), evidence counters, a ranked searchable endpoint
table (category / class / evidence / verification), click-any-endpoint details, the full
report in the page, JSON/HTML download, copy-summary, cancel, and
history of past scans (`~/.bugscope/scans`). Stdlib only, no extra
install. Different port: `python -m bugscope web --port 9000`.

## Rate limit and identifying headers (program rules)

Many HackerOne programs cap your speed and want your traffic identified
(Files.com 2 req/sec, Visa 1 req/sec, FanDuel wants an `X-HackerOne:
<username>` header). BugScope defaults to **2 requests/second**, enforced
by one global limiter shared by the crawler, robots/sitemap, JS parser,
file checks and every parallel subdomain — no bursts, redirects count too.
The web page has fields for speed (0.5/1/2/5/10), HackerOne username and a
custom header, plus a **program preset** dropdown (Juice Shop local,
Shutterfly VDP, Files.com, GitHub, FanDuel, Visa) that sets only the rate
and header name — target URL and header value are always typed by you, and
a preset is not permission: re-check the program scope/policy on scan day.
On the CLI:

```bash
python -m bugscope scan https://target.com --rate 1 --h1-username myname
python -m bugscope full-scope https://target.com --rate 2 \
    --header "X-HackerOne: myname" --header "X-Bug-Bounty: research"
```

Every target request carries `User-Agent: BugScopeAI/1.0 (authorized bug
bounty research)` plus your headers. Program headers are not sent to
third parties (crt.sh), and header *values* are never saved in reports —
only their names and the rate used. Read the program policy first: some
programs ban automated scanning outright, and a rate limit does not make
a banned scan allowed.

## Full Scope Scan

```bash
python -m bugscope full-scope https://target.com -o report.json
```

This enumerates subdomains (CT logs + DNS), then scans each one: routes,
JS files and sensitive-file checks. Only run it on domains whose subdomains
are in scope too.

## Dashboard

`dashboard/index.html` is a static viewer for a saved JSON report.

## Tests

```bash
python -m pytest tests/ -q
```

Laya tests use a mocked agent with the real `predict()` response shape, so
they need no model download. The real-model run should be verified once on
the machine that will use it (first scan above does that).

## History

Originally scored with the Jev (TypeSafe AI) API. Replaced in Dec 2026 with
local open-source Laya: no key, no per-call cost, nothing sent to a third party.
