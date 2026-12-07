# BLINDSPOT Autonomous Core — v1.5

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24945421.svg)](https://doi.org/10.5281/zenodo.24945421)

**Paper:** Muhammed Qaisar Fadel, *BLINDSPOT: Evidence-Gated Repair of Sigma Detection Rules with Hidden-Test Validation in an Instrumented Range*, preprint, 2026. doi:[10.5281/zenodo.24945421](https://doi.org/10.5281/zenodo.24945421)

منصة لضمان جودة قواعد الكشف (Detection Assurance) وأتمتة عمل SOC Tier-1، مع إنسان (T2) يوافق على كل إجراء.
Detection-rule assurance + an autonomous SOC Tier-1, with a human (Tier-2) approving every action.

## Local range (v1.5)
`./range/start.sh --fresh` then `python3 range/range.py all`: real attacks on an isolated Linux target, kernel-level telemetry, 10-day curriculum with hidden test labs, your LLM via `range.py llm`. Arabic guide: `range/دليل-اللاب.md`.

## Demo lab (v1.4)
`./demo-lab/start-lab.sh` starts a clean, reproducible lab (password `BlindspotLab1!`). Press **Guided lab** in the top bar for the 12-step in-app walkthrough. Presenter guide (Arabic): `demo-lab/دليل-المختبر.md`, with a screenshot per step in `demo-lab/screens/`.

## التشغيل / Run

```bash
./run.sh                 # Linux (Parrot/Kali): Go 1.22+ & Python 3.10+
# أو / or
docker compose up --build
```
افتح / open: http://127.0.0.1:8000 — tenant `telecom-demo`

| user | role | |
|---|---|---|
| muhammad | owner | كل الصلاحيات |
| engineer | detection_engineer | يكتب القواعد ويطلب AutoFix |
| t2 | soc_t2 | يوافق على الإصلاحات والإجراءات |
| analyst | analyst | عرض فقط |
| auditor | auditor | سجل التدقيق |

كلمة مرور العرض: ماكو كلمة ثابتة. تنولد عشوائياً بكل تثبيت وتنكتب بـ `api/data/DEMO_CREDENTIALS.txt` (صلاحية 0600)، أو حددها بـ `BLINDSPOT_DEMO_PASSWORD`.
Demo password: none built in — random per install (see `api/data/DEMO_CREDENTIALS.txt`) or set `BLINDSPOT_DEMO_PASSWORD`.

```bash
./test.sh                # Go engine tests + 57 Python tests
```

## سيناريو العرض (5 دقائق) / Demo script
1. **engineer** → Dashboard: 11 rules, average ≈ 67, all *weak* — the blind spots are visible on the ATT&CK grid.
2. **Run attack simulation**: a kill chain on `ws-017` + a reverse shell on the telecom core `core-mme-01`, hidden in 300 benign events. Note what the weak rules **miss** (encoded PowerShell `-enc`, LSASS via `comsvcs.dll`).
3. Alerts: every alert already triaged by the T1 agents (enrichment, correlation, kill chain, explainable risk score, Arabic/English summary, proposed containment).
4. Rules → *Encoded PowerShell Command* → **AutoFix**: 70 → 100, evasions 0/8 → 8/8, FP stays 0, with a diff.
5. Log in as **t2** → Approvals → approve (four-eyes: the requester can't approve his own change).
6. **auditor** → Audit → *Verify integrity* (SHA-256 hash chain).

## التحقق على بيانات حقيقية / Real-world validation (v1.2)
```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
python tools/sigma_realworld.py /tmp/sigma out.json   # compatibility + fidelity on real attack samples
python tools/holdout_eval.py   /tmp/sigma out.json   # AutoFix checked on real data it never saw
python tools/lab_dryrun.py     /tmp/sigma out.json   # 10-day lab cycle on real samples
```
| Test | Result |
|---|---|
| SigmaHQ rules parsed + compiled | 3,777 / 3,779 (99.95%) |
| SigmaHQ regression samples: exact expected match count on the full .evtx | 423 / 423 (+24 without a count: all matched) |
| Demo rules after AutoFix, real attack samples detected (never seen) | 10 → 15 of 77, cross-fires 0 → 1 |
| SigmaHQ rules in catalog scope: own real sample still detected after AutoFix | 15 / 15 |
| 10-day dry run, held-out labs detected | 33.3% vs 11.1% with original rules |

## Security & limits (v1.3)
| Variable | Default | Purpose |
|---|---|---|
| `BLINDSPOT_AUDIT_KEY` | file `data/keys/audit.key` | HMAC key of the audit chain (keep outside the DB) |
| `BLINDSPOT_LLM_HOSTS` | — | extra allowed LLM hosts (comma list) |
| `BLINDSPOT_LLM_ALLOW_PRIVATE` | off | allow on-prem/loopback LLM (Ollama) |
| `BLINDSPOT_MAX_BODY_MB` | 50 | request body cap |
| `BLINDSPOT_MAX_EVENTS` / `BLINDSPOT_MAX_LAB_EVENTS` | 20000 | events per batch / lab |
| `BLINDSPOT_LOGIN_RATE` / `BLINDSPOT_HEAVY_RATE` | 10 / 30 per min | rate limits |
| `BLINDSPOT_HEAVY_CONCURRENCY` | 2 | concurrent heavy operations |

See `CHANGELOG.md` for the audit findings, fixes and regression tests.

## Labs (المختبرات)
Upload labeled lab telemetry (`/api/labs`, `/api/labs/raw`, or the Labs page). Train-split labs feed the Judge
and AutoFix (guards: never lose a lab detection, never add FPs on lab benign events, never fire on other
techniques); test-split labs are never shown to AutoFix. Lab kit and the 10-day plan: `labkit/`.

## Architecture
```
engine/   Go (stdlib only)  Sigma evaluator: modifiers contains/startswith/endswith/re/all/cased/windash/exists/lt..gte,
                            wildcards, keywords, nested fields, full condition grammar (and/or/not/1 of/all of/them)
api/      Python FastAPI
  sigma.py     Sigma parse/normalize        attack.py  ATT&CK catalog (11 techniques, 50 variants) + benign corpus with FP traps
  judge.py     7 agents + optional LLM       fixer.py   AutoFix: every change proven by re-judging, never applied without approval
  triage.py    T1 agents: detection, enrichment, correlation, context, severity, decision, narrative
  services.py  rules/versions, approvals (four-eyes), continuous validation, dashboard
  security.py  PBKDF2 passwords, sessions, lockout, TOTP MFA, RBAC (5 roles), hash-chained audit log
  llm.py       anthropic / openai(-compatible: Qwen, Kimi, GLM…) / deepseek / mimo / ollama / gemini / none, budget cap
  db.py        one SQLite file per tenant = full physical isolation
static/   bilingual RTL/LTR dashboard, strict CSP (no inline JS/CSS)
```

**Safety:** `AUTONOMOUS_ACTIONS_ENABLED = False`. There is no code path that executes a response action; approval authorizes a human operator or SOAR.

**Ingestion (indirect):** upload JSON/NDJSON in the UI, or `POST /api/ingest` / `POST /api/ingest/raw`. API docs: `/api/docs`.

**AI:** Settings → provider. With no provider every agent runs deterministically; AI adds a review/rewrite/summary only, and every AI rewrite must beat the current rule on the same corpus to be proposed.

## الحدود الحالية / Known limits (v1.0)
- The synthetic corpus covers 11 techniques; AutoFix is validated on the same corpus it learns from — add a hold-out corpus and real customer logs before claiming field accuracy.
- Per-event rules only (no Sigma correlation/aggregation rules yet).
- SQLite fits a pilot on a laptop/one server; move to PostgreSQL + object storage for multi-customer SaaS.
- ISO 27001 / SOC 2 / PCI-DSS are certifications (external audit); the design supports them (RBAC, MFA, audit chain, isolation) but does not grant them.
- LLM API keys are stored in the tenant DB; use a KMS/secret manager in production.
- Not yet built: threat-intel feeds, vulnerability assessment, SIEM connectors, SOAR execution connectors.
