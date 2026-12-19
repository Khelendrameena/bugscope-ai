# BugScope audit — "33 endpoints, all high risk, 29 identical bodies"

Date: 2026-12-19. Scope: whole repo (~2,000 lines) — recon, Laya scorer,
heuristics, CLI, web UI, reporting. Everything below was verified in code
or measured; anything unmeasured is labelled **unknown**.

## What the project actually is

Recon + ranking, not a vulnerability scanner. It crawls, reads
robots/sitemap, parses JS, optionally probes well-known file paths, then
asks a model/rules "which endpoints look worth testing?" It sends **no
payloads and never tests an endpoint**, so no output of this tool can be
a confirmed bug. The old UI said "🔴 High" anyway. That mismatch is the
core defect; the rest are mechanisms.

There is **no training pipeline and no dataset in the repo**. Laya
(`convaiinnovations/laya-multilingual`, 322M mmBERT + decision head) is a
pretrained checkpoint used zero-shot through typed `noul` questions. So
"class imbalance / training leakage" cannot be audited here — they live
upstream and are **unknown**. What could be audited: hardcoded weights,
priors, thresholds, normalisation, and whether output means anything.

## Root causes, one per symptom

### 1. 29 findings, all 9984 bytes — catch-all shell, status-code evidence
`recon/files.py` probed 31 sensitive paths and called anything with
`200 and len > 50` an "exposed sensitive file". Single-page apps and many
WAFs return the **same 200 shell for every path**, including `/.env` and
`/.git/HEAD`. 29 identical bodies is exactly that signature. No body was
ever compared to anything, and no body was checked to look like the file
requested. `security.txt`, `crossdomain.xml` and `clientaccesspolicy.xml`
— public by design — were also on the "sensitive" list.

### 2. All 33 "high risk" — uncalibrated model × 0.6 weight × 0.60 threshold
Final score was `0.6·Laya + 0.4·heuristic`; the dashboard called ≥0.60
high. Measured on the held-out fixtures, the **legacy heuristic alone
never reaches 0.60 at all** (recall 0.0 at that threshold). So "all high"
came from Laya: if the uncalibrated checkpoint answers ~0.9 to a yes/no
question phrased "is this endpoint likely to have an X bug?", the blend
lands at 0.54 + 0.4·heuristic ≈ 0.58–0.78 for almost everything. A
ranking signal was being read as a probability, then as a severity.

### 3. Nearly identical class scores — global boosts + one text, six questions
The heuristic added **+0.10 to every class** for JS `/api/` endpoints and
multiplied **every class by 1.3** for `/api/`, on 0.10 priors — classes
were engineered to move together. Laya sees the same short endpoint text
for all six questions, and nothing checked whether its answers actually
differed. Query-string parameters were never parsed by the crawler, so
much of the class-specific signal (`?q=`, `?sort=`, `?url=`) was invisible.

### 4. Auth always false — `requires_auth: bool = False`
Nothing ever set it. The crawler discarded 401/403 responses, JS/robots
endpoints are never requested, and the heuristic then awarded
auth-bypass points for "state-changing request without auth" on endpoints
whose auth was simply unknown. Unknown was stored as a negative observation.

### 5. Third-party domains in reports — no scope model
Scope was "same netloc as target" inside individual components, with no
configurable owned-domain list and no inventory concept, so external
references either vanished or appeared undifferentiated.

### 6. Predictions without evidence — scores were the whole report
No status, length, hash, signals, limitations or verification state was
stored. A number with a red dot is not evidence.

### 7. Accuracy never measured — true, and still mostly true
See benchmark limits below.

## What was implemented

- **Fingerprinting + catch-all probe** (`fingerprint.py`): every observed
  response stores status/length/normalised-body hash (tokens, timestamps,
  link targets and the reflected path stripped). Two random non-existent
  paths per host, through the same global rate limiter, establish the
  shell. Matching responses are duplicates, never findings, and are never
  sent to the model.
- **Content verification** (`recon/files.py`): `.git/HEAD` must start
  `ref:`, `.env` must have `KEY=` lines, ZIP/gzip magic bytes, real JSON,
  etc. An HTML shell is never a `.env`. Public-by-design files removed.
- **Evidence signals** (`scoring/heuristic.py`): no global boosts, low
  unequal priors, every point of score is a named class-specific signal
  stored with the result; suppressors (static, public content, health,
  self-scoped, observed 404) recorded too; query params parsed.
- **Flat model output ignored** (`scoring/laya.py`): if all classes land
  within 0.08, the model distinguished nothing — recorded, not blended.
  The model itself and the 60/40 blend are unchanged: there is no
  benchmark evidence yet to replace or reweight it.
- **Honest finding schema** (`assessment.py`): category
  (`potential_issue` / `insufficient_evidence` / `duplicate` /
  `third_party_reference`), `confidence: null` (calibration unmeasured),
  severity from concrete evidence only (verified `.env` → high; an untested
  IDOR-looking URL → `unknown`, whatever the score), evidence quality,
  verification status, `requires_auth` true/false/`"unknown"`, scope
  status, explanation, limitations, observed response.
  **Abstention** when evidence is insufficient — a signal-free endpoint
  gets no prediction even if the model scores it 0.9.
- **Scope** (`scope.py`, CLI `--scope`, web field): exact hosts and
  `*.domain`; external scripts/links/JS references go to a separate
  inventory. Discovering them is not penalised and never a bug.
- **Dashboard**: candidates / confirmed / unverified / abstained /
  duplicate / rejected / third-party counters; evidence-first ranking;
  manual **confirm / reject** buttons — the only path to "confirmed" —
  persisted in the report. No red "high" from a score.
- **Auth observed, not assumed**: 401/403/login redirect → true; actually
  served logged-out → false (downgraded to unknown for catch-all shells);
  never requested → unknown.

## Benchmark (real numbers, synthetic data — read the limits)

`python scripts/benchmark.py` · `datasets/endpoints.jsonl`: 140 hand-labelled
endpoint **patterns** (would a human test this for class X?), dev 72 /
held-out 68, different site and vocabulary, no shared URLs. Logistic
regression fitted on dev only. Two heuristic weights were corrected from
**dev** failures only; held-out was not tuned on. Full output, PR curves,
confusion matrices, Brier and calibration bins: `docs/benchmark-results.json`.

Held-out, 27 pattern-positive / 41 benign:

| system | P | R | F1 | FPR | Brier |
|---|---|---|---|---|---|
| legacy heuristic @0.60 (old "high") | 0.000 | 0.000 | 0.000 | 0.000 | 0.222 |
| legacy heuristic @0.35 (old "medium") | 0.789 | 0.556 | 0.652 | 0.098 | 0.222 |
| keyword baseline | 1.000 | 0.037 | 0.071 | 0.000 | 0.315 |
| logistic regression (dev-trained) | 1.000 | 0.333 | 0.500 | 0.000 | 0.183 |
| new heuristic raw @0.25 | 0.926 | 0.926 | 0.926 | 0.049 | 0.157 |
| **new pipeline, evidence-gated** | **0.926** | **0.926** | **0.926** | **0.049** | — |

Catch-all scenario (28 sensitive paths, one 9,989-byte SPA shell): legacy
reported **28 exposed files**; new pipeline **0 candidates, 28 duplicates**.
A live local SPA test pins the same behaviour end to end.

Per class (new pipeline): IDOR/XSS/SSRF/info-disclosure F1 1.0, SQLi 0.80
(pagination/sort false positives), **auth-bypass 0.40** — recovery flows
alone deliberately stay below the bar, and multi-label endpoints are
counted under their top class.

**Do not quote 0.926 as accuracy.** The fixtures were written by the same
project that wrote the signals, so this is a regression test with a
held-out split, not field performance. Calibration bins confirm scores
are not probabilities (0.2–0.4 bin is 87% positive), which is why reports
carry `confidence: null`.

## Still unknown

- **Real Laya accuracy** — the model is not on the audit VM. Run
  `python scripts/benchmark.py --with-laya` on the RTX 3050 machine; it
  reports raw model, blend, gated pipeline, flat-output and fallback counts.
  Until then, keep-or-drop Laya is an open question, not a conclusion.
- **Real-world precision** — needs labelled manual outcomes. The
  confirm/reject buttons are how that dataset gets built, scan by scan.
- Whether 60/40 is the right blend, and any calibrated confidence.
- JS-discovered endpoints are still unrequested (by design — requesting
  every guessed URL is more traffic against a program's rate limit), so
  their existence is unconfirmed and the report says so.

## Hardware

No new dependencies. Benchmark and heuristics are pure Python; catch-all
and duplicate skipping means Laya runs on far fewer endpoints, which is
the main GPU saving on a 4 GB RTX 3050. Model loads once, one predict at
a time, CPU fallback unchanged.
