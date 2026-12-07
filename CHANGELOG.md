# BLINDSPOT v1.5.1 — external validation (AMIDES), guard ablation, one new guard

## External benchmark (`tools/external_amides.py`, results in `results_ext/`)
- AMIDES (Uetz et al., USENIX Security 2024; GPL-3.0): 288 SigmaHQ process_creation rules (original YAML
  from SigmaHQ 0.19.1, matched by rule id), 451 real attack events, 5 published evasions, 701 benign SOCBED
  command lines. None of it is seen by AutoFix.
- 279/288 rules evaluated (9 multi-document `action: global` rules are not supported yet).
- Before the new guard: one regression (a net.exe discovery rule lost 1 of 4 real matches because AutoFix
  excluded `net.exe` as noise). After it: 435 → 435 real matches, 34 → 34 benign alerts, 0/5 → 0/5 evasions,
  cross-fires 184 → 189 (all new ones are genuine encoded-PowerShell attacks of overlapping rules).

## AutoFix
- New guard: the noise filter never excludes a process that the rule's own positive selections name.

## Guard ablation (`tools/ablation_range.py`, `results_ext/ablation.json`)
- One-shot repair of the 19 Linux rules against the range's train labs, each guard removed in turn, scored on
  the same recorded events, with Wilson 95% intervals and an exact McNemar test.

# BLINDSPOT v1.5 — local range (cyber range) + AutoFix fixes it exposed

## Range (`range/`)
- Two isolated containers on an internal Docker network: target `core-mme-02` (Ubuntu, sshd, cron, weak
  accounts) and attacker `kali-red` (reverse-shell C2 listener, payload web server, SSH spraying).
- Kernel-level sensor: every attack runs under `strace -f` (execve/clone); each program started becomes a
  Sysmon-for-Linux-style process_creation event. sshd lines from auth.log become auth events.
- 9 techniques, 2–6 variants each (odd = train, even = hidden test), day 9 = full intrusion chain (test only).
- `range.py`: check · llm (your API key: deepseek, mimo, openai-compatible, anthropic, gemini, ollama) ·
  rules (18 real SigmaHQ Linux rules, DRL 1.1) · day N · all · report. Every AutoFix proposal is shown to
  the human, who approves as Tier-2 (or `--approve all` / `none`).
- Deterministic: two clean runs gave identical numbers. Results in `range/results/`.

| Stage | Train | Hidden test | False positives (of 418 benign) |
|---|---|---|---|
| On upload | 10/25 (40.0%) | 14/29 (48.3%) | 37 |
| After approved AutoFix | 11/25 (44.0%) | 15/29 (51.7%) | 19 |
| After 2 gap-fill rules | 14/25 (56.0%) | 18/29 (62.1%) | 19 |

## Fixed (found by the range, regression-tested in `tests/test_v15_range_findings.py`)
- AutoFix learned indicators of compromise (the attacker IP) as rule content → IOC filter (IPs, host:port,
  URLs, hashes, long base64) on learned hints.
- AutoFix accepted a lab gain that lowered the Judge score (49.0 → 39.2) → guard: never lower the score.
- Range harness token (`timeout`) leaked into telemetry → the C2 listener now closes shells with `exit`.

# BLINDSPOT v1.4 — new interface and guided lab

## Interface: the visual-field instrument
The dashboard UI was replaced. It no longer uses generic cards and gradients; it borrows the
visual language of an ophthalmologist's visual-field test (perimetry printout):
- **Field of view**: a radial field where each square is an ATT&CK technique, placed on its
  tactic meridian, at a radius set by criticality (centre = most critical). Rule strength is
  shown as dithered fill (white = strong, denser dots = weaker); a technique with no rule is a
  black square with a red ring, a *scotoma* (blind spot). One sweep animation on first view only.
- **Readings** printed as key, dotted leader, value; verdicts written as words, not badges.
- **Exam sheet** per rule: every agent's finding, every attack variant (● detected / ■ missed).
- Readex Pro (Arabic + Latin, bundled, OFL); full RTL/LTR; mobile layout; reduced motion respected;
  strict CSP kept (no inline script or style).
- Watchlist techniques (T1110.003, T1021.004, T1048, T1486) appear on the field as real blind spots.

## Guided lab
- 12-step in-app walkthrough ("Guided lab" in the top bar), Arabic and English, that drives the
  real platform: simulation, Tier-1 triage, weak-rule exam, AutoFix, four-eyes approval, learning
  from a train lab with a hidden test lab, audit verification. Survives sign-out/sign-in.
- `demo-lab/start-lab.sh`: reproducible clean lab. `demo-lab/دليل-المختبر.md`: presenter guide.

## Verified
- Full browser run of the 12 steps: no JS errors. Lab learning: train 0% → 100%, hidden test
  50% → 100%, rule 83.3 → 100 with no new false positives.
- Go engine tests + 57 Python tests pass.

# BLINDSPOT v1.3 — audit remediation

Every finding of the v1.2 code & security audit was reproduced, fixed, and covered by a
regression test (`api/tests/test_v13_fixes.py`). Full suite: Go engine tests + 57 Python tests.

| # | Finding (severity) | Reproduced | Fix | Regression test |
|---|---|---|---|---|
| 1 | Judge scores rules with no detection evidence (Critical) | Yes — a never-matching rule scored **100** | Evidence gate: no catalog or lab detection ⇒ verdict `unverified`, score capped at 49. Detection states split: `no_match` (broken or other behavior), `no_telemetry` (log-source mismatch), `no_technique`. Labs with 0 detections ⇒ `fail` | `test_judge_*` (4) |
| 2 | AutoFix global `_TENANT` (High) | Yes | Tenant passed explicitly to every evaluation; no module state | `test_autofix_has_no_global_tenant_state`, `test_autofix_concurrent_tenants_do_not_mix` (8 concurrent runs, 2 tenants) |
| 3 | SSRF via LLM base_url (High) | Yes | Per-provider host allowlist (+ `BLINDSPOT_LLM_HOSTS`), https only, no credentials/query in URL, resolved IPs must be public (private/loopback/link-local/CGNAT/metadata refused), connection pinned to the validated IP (no DNS rebinding) with TLS still verified against the real host (SNI), redirects off, proxy env ignored. Local Ollama only with `BLINDSPOT_LLM_ALLOW_PRIVATE=1` | `test_ssrf_destinations_refused` (8 cases), `test_ssrf_allowed_provider_and_dns_rebinding`, `test_pinned_request_keeps_host_header` |
| 4 | Resource exhaustion (Medium–High) | Yes | ASGI body cap (50 MB, also for chunked bodies) → 413; event caps 20k/batch and 20k/lab; login rate limit per IP and per user; per-user rate limit and global concurrency cap (2) on heavy endpoints → 429/503 | `test_body_limit_and_event_caps`, `test_login_and_heavy_rate_limits` |
| 5 | SigmaHQ evaluation counted any match as a pass (Critical – validity) | Yes | Strict: exact `match_count` on the **full .evtx** sample (python-evtx), outcomes exact/under/over. Hold-out and dry-run use all events of every sample, same unit before and after | `test_strict_regression_classification`, `test_evtx_xml_flattening` |
| 6 | Startup race engine/API (Medium) | Yes | Engine `-healthcheck` (works in distroless), compose healthchecks + `service_healthy`, `run.sh` waits for readiness, seed and API wait for the engine | `test_wait_ready_gives_up_on_dead_engine` |
| 7 | Go version mismatch (Medium) | Yes | `go.mod` → `go 1.22`, Dockerfile `golang:1.22` | build + vet |
| 8a | Multi-technique labs → first technique only | Yes | Events keep all lab techniques; per-event `_technique(s)` override | `test_lab_multi_technique_events` |
| 8b | Known demo password | Yes | No built-in password: env or random per install, written to `data/DEMO_CREDENTIALS.txt` (0600) | `test_no_builtin_demo_password` |
| 8c | MFA re-enrolment without re-auth | Yes | Requires password, and the current code when MFA is on; failures audited; rate limited | `test_mfa_reenrollment_needs_password_and_code` |
| 8d | Audit SHA-256 chain can be rebuilt | Yes | HMAC-SHA256 chain with a key outside the tenant DB (`BLINDSPOT_AUDIT_KEY` or `data/keys/audit.key`, 0600) + chain-head anchors in the platform DB; legacy v1.2 rows reported as unkeyed | `test_audit_chain_cannot_be_rebuilt_without_key`, `test_audit_truncation_detected_by_anchor` |
| 8e | LLM budget race | Yes | Atomic reserve (process lock + SQLite write lock) of worst-case cost before the call, settle after | `test_llm_budget_is_atomic_under_concurrency` (24 calls, 12 threads) |

## Re-measured results (corrected methodology)
| Test | v1.2 claim | v1.3 strict result |
|---|---|---|
| SigmaHQ rules compiled | 99.95% | 3,777 / 3,779 (99.95%) |
| Regression samples | 447/447 "any match" | **423 / 423 exact match counts** on full .evtx; 24 without expected count: all matched |
| Demo rules after AutoFix, real samples (all events) | 10 → 15 of 77 | 10 → 15 of 77, cross-fires 0 → 1 |
| SigmaHQ rules in scope after AutoFix | 15/15 own sample | 15/15; 4/15 gained 1–3 cross-fires |
| 10-day dry run, held-out labs (all events) | 33.3% vs 11.1% | 33.3% vs 11.1% |

## Residual risks (documented, not hidden)
- Audit: whoever holds BOTH the database and the audit key can still rewrite history — export anchors to WORM storage / a SIEM.
- Rate limits and the concurrency cap are per process; behind several workers use a shared limiter (Redis) or the reverse proxy.
- `unverified` rules need a lab with their own attack telemetry to be scored; that is by design.
