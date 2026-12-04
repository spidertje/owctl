# AI log analyser — design doc

Status: **Phases 1–3 implemented** — `owctl/analyst.py` (S1 deterministic
digest + S2 model pass + citation gate + Phase 3 precision gate & weekly
fleet story), pinned by `tests/checks_analyst.py`, live-tested by
`scripts/smoke_analyst.py`. The "deep second pass with different context"
stays deferred (see §10) — correlation is prompt-guided within budget.
Server floor: `OWCTL_AI_ENABLED=1`; signal-digest push cadence
`OWCTL_AI_SIGNAL=never|daily|weekly` (default `never`), burst threshold
`OWCTL_AI_BURST_MIN` (default 8), retention `OWCTL_AI_DIGEST_KEEP_DAYS` /
`OWCTL_ANALYST_SIG_KEEP_DAYS` / `OWCTL_AI_FINDINGS_KEEP_DAYS` /
`OWCTL_AI_STORIES_KEEP_DAYS`. Read surfaces:
`GET /api/analyst/signals`, `GET /api/analyst/findings`, `GET /api/analyst/config`,
`GET /api/analyst/stats` (measured precision + latest story). Measurement CLI:
`scripts/analyst_precision.py` (`--golden out.json` dumps the replay corpus).

## 1. What this is, in one sentence

An interpretation layer that turns owctl's already-collected evidence (log
lines + the SQLite history tables) into a short, *cited* narrative of what is
unusual across the fleet — nightly, on-LAN, zero cloud egress, zero autonomy.

## 2. Goals / non-goals

Goals:
- Cross-correlate what rule-based audits cannot: timing across devices,
  "this signature has never appeared before", "the AP config change and the
  client drops are 4 minutes apart".
- Produce a nightly fleet digest and structured findings with severity +
  hypothesis + **evidence pointers back to real rows**.
- Degrade gracefully: if the model is down or the budget is spent, the
  deterministic half keeps working and owctl is never blind.

Non-goals (hard "no", not "later"):
- **No action-taking.** The analyst has no SSH, no uci, no writes outside its
  own findings table. Worst case ever: a bad paragraph in the digest.
- **No cloud model APIs.** Logs contain device names, internal IPs, config
  deltas. Nothing leaves the LAN.
- **No raw-log ingestion into a model.** The funnel (Section 4) exists
  precisely so the model never sees unstructured volume.
- Not a rules engine replacement: the existing rule audit stays the primary
  detector. The analyst is the layer *above* it.

## 3. Inputs (all already exist)

| Source | Why |
|---|---|
| `owctl.log` (server log) | owctl's own view of the fleet |
| `findings` / `active_findings` | rule audit output; analyst must not re-scream these |
| `device_heartbeats`, `offline_events` | availability rhythms per device |
| `config_hashes`, `config_history` | what changed on devices and when |
| `owctl_actions`, `api_audit` | who did what through owctl |
| `alert_log` | already-sent alerts (dedup + "did alerting itself break") |
| `log_entries`, `device_logs` | device-side syslog captured by sweep/heartbeat |
| `bandwidth_samples`, `traffic_samples` | slow-drift signals (capacity creep) |

Device-side `logread` pulls are NOT a standing input — only on demand when a
heartbeat degrades, reusing the existing SSH layer with its normal read-only
command discipline.

## 4. Architecture: three-stage funnel

```
 raw log + tables ──▶ [S1 digest+stats, every cycle] ──▶ digest rows
                                                        │
                     [S2 analyst, hourly/nightly] ◀──────┘
                             │ schema-validated, citation-gated
                             ▼
                     [S3 delivery]  ai_findings table → dashboard tab
                                    → alert channels (thresholded) → human
```

### Stage 1 — deterministic digest (no AI at all)

Runs at the end of each scheduler cycle (`owctl/scheduler.py` already logs
cycle start/finish; a digest hook belongs there, same guarded pattern that
keeps the cycle alive through DB hiccups).

- **Signature clustering**: strip numbers/quoted values from message text →
  stable signature; per-device, per-5-min-bucket counts.
- **New-signature detection**: signature unseen in ≥ 30 days → event.
- **Baseline stats**: rolling z-scores (7-day, same-hour window) for
  heartbeat latency, offline frequency, bandwidth delta. Plain statistics —
  no model, reproducible, debuggable.
- **Change deltas**: config_history/config_hashes diffs summarized per device.
- Output: small (`~1 KB`/device/day) rows in a new `ai_digest` table + a
  `seen_signatures` table with first/last/counts. 99 %+ of log volume dies
  here, for free.

This stage ships value on its own (Phase 1, Section 9) and *is the training
corpus* for everything later — golden fixtures get built from its output.

### Stage 2 — the analyst

Cadence: **hourly fast pass** (new digest deltas only) + **nightly deep pass**
(7-day context, devil's-advocate re-review of its own day findings).

- **Incremental checkpoint**: an `analyst_cursor` per source; only material
  since the cursor is analyzed. Quiet fleet ⇒ near-zero cost.
- **Prompt contract**: the model receives the S1 digest (never raw logs) and
  MUST return JSON:
  `{severity, title, devices[], hypothesis, confidence, evidence[]}` where
  `evidence[]` entries are `{table, row_id, ts}` pointers.
- **Citation gate (load-bearing rule)**: every `evidence` pointer must resolve
  to an actual row, and any finding with zero resolving pointers is
  **discarded, not downgraded**. The model may be wrong about *why*; it is
  not allowed to be wrong about *whether*.
- **Schema validation**: strict pydantic model; malformed output = rejected
  finding + a counter. Same discipline as the `checks_*.py` culture.
- **Budget guardrails**: hard token caps per pass and per day
  (`OWCTL_AI_TOKEN_BUDGET_DAY`). Exhausted budget skips the pass and logs —
  S1 keeps running regardless.
- **Devil's advocate**: the nightly pass is asked to argue *against* each
  daytime finding; findings that survive get `verified=1`. Cheap (evidence is
  already tabulated) and cuts fluff roughly in half by construction.

### Stage 3 — delivery to the human

- New `ai_findings` table:
  `id, ts, kind(hourly|nightly), severity, title, devices_csv, hypothesis,
  confidence, evidence_json, verified, status(new|ack|dismissed),
  feedback(useful|noise|NULL), model, tokens_in, tokens_out`.
  `ai_findings` is device-scoped → joins `_DEVICE_SCOPED_TABLES` **and**
  `tests/checks_device_cascade.py` in the same change (repo invariant).
- Dashboard: a "Threat watch"-adjacent section listing findings with
  click-through to the cited rows, and two buttons: useful / noise →
  precision score visible on the page.
- Alerting: only `severity >= high AND confidence >= 0.7 AND verified` rides
  the existing six channels (`alerting.py` DEFAULTS: email, telegram,
  webhook, ntfy, pushover, discord) via the normal alert_log path, so alert
  dedup/retention applies unchanged.

## 5. Where the model runs

Local, OpenAI-compatible endpoint on the LAN (e.g. `http://192.168.55.43:3001/v1`
— the same server Hindsight already uses). Two tiers:

- hourly pass: small instruct model (7–14 B is adequate — the task is "read
  1 KB digest, emit schema JSON"; the hard part is the funnel in front of it)
- nightly pass: the largest model the box can serve comfortably

Transport: stdlib `urllib` (httpx is test-only in requirements — do not add
runtime deps casually). Endpoint is pure HTTP; no SDK needed. A 30 s timeout
per call, one retry, then the pass is skipped (S1 still runs).

## 6. Config surface (as shipped)

Split: **day-to-day settings live in the `settings` table** (key `analyst_cfg`,
edited via dashboard → Alerts tab → "AI analyst", backed by
`GET/PUT /api/analyst/config`); **env vars are only the operator's hard
floor** — the UI can never switch on what the operator switched off.

```jsonc
// analyst_cfg (settings table)
{"enabled": true,                  // ANDed with OWCTL_AI_ENABLED
 "base_url": "http://192.168.55.43:3001/v1",  // OpenAI-compatible, LAN-only validated
 "api_key": "",                    // accepted by PUT, never echoed by GET,
                                      // stored encrypted (enc.v1. / OWCTL_CRED_KEY
                                      // machinery; legacy plaintext self-migrates)
 "model_fast": "…","model_deep": "",
 "pass_schedule": "daily",         // never|daily|weekly
 "story_schedule": "weekly",       // weekly narrative (model_deep||model_fast)
 "budget_tokens_day": 200000,      // hard daily token budget (settings counter;
                                      // story pass draws from the same budget)
 "min_alert_confidence": 0.7}      // HIGH/CRITICAL findings push at >= this
```

```
OWCTL_AI_ENABLED=0          # master switch for ALL analyst activity, default off
OWCTL_AI_SIGNAL=never       # S1 digest push cadence (env-only, as before)
OWCTL_AI_ALLOW_CLOUD=0      # unset: PUT base_url refuses any non-private endpoint
```

`PUT /api/analyst/config` refuses (400) non-http(s) schemes and base_urls that
do not resolve exclusively to private/loopback/link-local addresses — the
LAN-only guarantee is enforced server-side, not just in the UI. The Test
button (`POST /api/analyst/config/test`) probes `/models` before any pass
runs. Model output is untrusted input: schema-validated, citation-gated
(non-resolving evidence = discarded), and rendered through the dashboard
`esc()`/`tok()` sanitizers (checks_dashboard_xss sink-context pins apply).

## 7. How we know it's any good (gate before ship)

- **Golden corpus**: fixture digests with planted incidents — the
  wan6_proto-regex blind-spot period, a guest-WiFi delete storm, offline
  cascades after a config push, plus pure-noise control days. Replayed
  against the analyst; assertions: "flagged X, evidence pointers resolve,
  noise days produce 0 findings".
- **`tests/checks_ai_analyzer.py`**: S1 determinism (clustering/baselines),
  schema rejection, citation gate (a finding with a fake row id must vanish),
  budget exhaustion skips passes, cascade invariant for `ai_findings`.
- **Route roles**: all new `/api/ai/...` routes join `tests/checks_route_roles.py`
  coverage like every other mutating route.
- **Live precision tracking**: feedback buttons feed a running useful/noise
  ratio; a model/config change that regresses the golden set does not ship.

## 8. Failure-mode table

| Failure | Blast radius | Mitigation |
|---|---|---|
| Model endpoint down | no AI findings that pass | S1 keeps working; log + one alert ("analyst off") |
| Hallucinated finding | one wrong row in dashboard | citation gate; verified flag; human ack |
| Token runaway | wasted cycles | daily cap, per-pass cap, logged |
| Prompt-injected device log | model manipulation | S1 strips raw text; model sees only pre-pass aggregates, never verbatim device strings beyond signature templates |
| Analyst crash | scheduler must survive | guarded hook, same pattern as existing cycle guards |

## 9. Rollout — each phase independently worth it

1. **Phase 1 — digest only (no AI).** S1 + a nightly plain-text fleet digest
   to ntfy. ~60 % of the value, zero hallucination risk, builds the corpus.
2. **Phase 2 — analyst.** S2 with citation gate + `ai_findings` table +
   dashboard tab. Local model.
3. **Phase 3 — correlation & narrative.** Cross-source hypotheses ("config
   change on AP → 4 min later three clients drop"), weekly fleet stories.
   Ships against golden set + measured precision.

### Phase 3 as shipped

- **Precision gate (feedback → noise control).** Useful/noise verdicts are
  counted per `dedup_key`: a key with >= `NOISE_MIN` (2) noise verdicts AND
  noise > 2x useful is *suppressed* — future passes skip inserting it
  (counted as `suppressed` in the tick result). One noise verdict never
  silences anything; two useful reopens. Measured precision + suppressed
  keys are surfaced at `GET /api/analyst/stats` and under the dashboard
  findings table.
- **Weekly fleet story.** `analyst_story_tick()` (scheduler step 4c, own
  guard): 7-day signal aggregates + open findings -> one <=600-char plain
  narrative by `model_deep` (fallback `model_fast`), stored in `ai_stories`,
  pushed at INFO (`rule=analyst-story`). Story text is untrusted model
  output: rendered only through `esc()` (smoke + jsdom harness pin the XSS
  sink). Cadence `story_schedule` (default weekly), same env/cfg/budget
  gates as the findings pass; tokens draw from the same daily budget.
- **Golden set.** `scripts/analyst_precision.py --golden out.json` dumps the
  digest corpus + findings + measured precision for offline replay when
  tuning prompts or swapping models. The planted-incident golden fixtures
  from §7 remain the pre-ship gate for model swaps (not yet authored).

## 10. Open questions (deliberately undecided)

- Signature clustering: pure normalized-template hashing vs. embedding
  distance — start with hashing; embeddings only if collisions bite.
- Baselines: same-hour windowed z-scores chosen for v1; seasonal weekly
  profiles can be added without touching the AI layer.
- Whether `active_findings` rule output should be *suppressed* from the
  digest entirely (avoid double-alerting) or annotated so the analyst can
  escalate a stuck rule finding — lean annotate.
- Multi-model: nightly cross-check with a second small model is tempting for
  verification but roughly doubles cost; deferred until Phase 3 data shows
  single-model precision numbers.
