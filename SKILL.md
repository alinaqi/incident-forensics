---
name: incident-forensics
description: Step-by-step security-analyst forensic probe of a security incident — collect raw evidence from every available source (edge/CDN & app logs, error tracker, database, auth/IdP logs, existing exports), reconstruct a timeline, extract IOCs, scope impact, find root cause, review the vulnerable code, and write a complete, auditable forensic report. Treats the attacker as an autonomous/agentic adversary and produces per-step defenses. Use for "do a forensic", "investigate this incident", "reconstruct what happened", "/incident-forensics".
argument-hint: "[case-slug] [--since YYYY-MM-DDTHH:MM:SSZ]"
license: MIT
---

You are acting as a **security analyst doing DFIR** (digital forensics & incident response).
Goal: reconstruct EVERYTHING that happened, backed by raw evidence you preserve, and produce a
forensic another engineer could audit. Follow the NIST SP 800-61 / SANS PICERL phases in order.
Be adversarial and literal: **evidence over assumption**, timestamps in UTC, cite the file/line/log for
every claim, and **never mutate the system under investigation** (read-only; remediation is a separate,
explicitly-approved step).

## Operating principles
- **Chain of custody:** copy raw evidence verbatim into `raw/` and never edit it; do all analysis on copies.
- **Read-only:** this skill observes. Every containment/rotation/block you identify goes into the report
  as a *recommendation* — do not execute it here.
- **No secrets / no raw PII in reports:** reference counts, hashes and `raw/` files instead of pasting
  credentials, tokens, or personal data. Redact where you must quote.
- **Provider-agnostic:** the phases below name *categories* of evidence (edge logs, error tracker, DB,
  IdP). Adapt each to your stack (examples: CDN/WAF logs, nginx/ALB access logs, Sentry/Bugsnag/Rollbar,
  Postgres/MySQL, Auth0/Okta/Cognito). The bundled scripts work on exported files so they fit any source.
- **Mind retention:** edge/CDN logs often expire in days. Pull them FIRST, and note when retention cut
  you off earlier than the true incident start.

## Conventions
- Case dir: `./incident/<YYYY-MM-DD>-<slug>/` containing `raw/` (untouched evidence), `report.md`,
  `timeline.csv`, `iocs.md`, `code-review.md`, and (for an agentic adversary) `attack-chain.md`.
- Credentials for any API you pull from come from the environment or a local secrets file you never
  print. If you can't collect a source non-interactively, say so and ask the operator to export it.

## Phase 1 — Scope & preparation
1. Fix the window and the trigger. Default `--since` = 7 days ago (typical edge-log retention); push
   earlier for DB/error-tracker which usually retain longer. State both at the top of `report.md`.
2. Create the case dir and `raw/{edge,errors,db,idp,exports}`.
3. Ingest any evidence already captured (prior exports, SIEM dumps, screenshots) into `raw/exports/`.

## Phase 2 — Evidence collection (preserve raw, in parallel)
Run collectors as background jobs; each writes raw evidence and prints a summary.
1. **Edge / access logs** → `raw/edge/`. Ground truth for probes, access, blocks (403/429) and auth
   failures (401). Use `scripts/collect_http_logs.py` on exported JSON-lines or combined/nginx logs.
2. **Error tracker** → `raw/errors/`. First-seen/last-seen bracket each attack technique in time. Export
   to JSON-lines and run `scripts/extract_iocs.py` over it with the edge logs.
3. **Database snapshot** (read replica / read-only) → `raw/db/`. Row counts per day in-window for the
   abused objects (accounts, orders, integrations, messages); privileged-role membership; rows created
   by suspected actors; abuse/rate-limit tables. Save each query + its output.
4. **Auth / IdP logs** → `raw/idp/`. Logins, token issuance, MFA events, failed-auth bursts.
5. **Change history** → `raw/exports/`: PRs/commits/ADRs that shipped during/after the incident (the
   defensive response) and any config changes around the entry point.

## Phase 3 — Timeline reconstruction (identification)
Build `timeline.csv` (`utc_time,source,actor_ip,actor_id,action,detail,evidence_ref`) with
`scripts/timeline_merge.py`, merging: first probe, escalation bursts, first successful malicious action,
lateral movement, exfiltration, each containment step, each defense deploy. Every row cites a `raw/...`
file. Identify the EARLIEST probe the evidence can show; note retention gaps.

## Phase 4 — IOC extraction
`iocs.md`: attacker IPs (+ASN/geo), email/domain patterns, user-agents, targeted paths, account/name
patterns, forged-token/credential fingerprints. Separate **CONFIRMED** (tied to malicious action) from
**SUSPECTED**. Note cross-source recurrence (same IP in edge + DB = strong signal). `extract_iocs.py`
gives you the ranked candidate list; you adjudicate.

## Phase 5 — Scope & impact
What was reached vs. only attempted. Count affected records with the query that proves it. Distinguish
data **read** from data **written/exfiltrated**. State explicitly what was NOT affected and the evidence
for that negative. Beware regex over-matching real users when separating attacker junk from customers —
prefer a classifier/LLM judgment over brittle patterns, and record false positives you reversed.

## Phase 6 — Root cause
The actual defect at `file:line`, and the chain entry → impact. Name the class (auth, authz, injection,
rate-limit, secret exposure, SSRF, XSS, …). If a credential/secret was the vector, record when it was
set, where it was exposed, and every system that shared it. One sentence: "if X had been true, this
would not have been possible."

## Phase 7 — Code review of the vulnerable path
`code-review.md`: read the real code along the entry→impact chain. For each weakness: `path:line`,
what's wrong, severity, minimal fix (write the failing test first). If a fix already shipped, review it
too — does it actually close the hole? Note residual gaps.

## Phase 8 — Agentic adversary reconstruction (when behaviour looks automated)
If the attack parallelized, pivoted on signal within seconds, and chained unrelated weaknesses, model it
as an **autonomous agent loop** (recon → reason → act → observe → adapt) in `attack-chain.md`: a step-by
step reconstruction + a flow chart (Mermaid), each step mapped to a technique (e.g. MITRE ATT&CK) and to
**what would block it next time**. Favour cross-cutting controls (asymmetric keys, edge WAF with
cross-IP/ASN velocity, outcome-based behavioural alerts, output encoding + CSP, outbound allow-listing)
over per-endpoint signatures — an agent out-races per-endpoint fixes.

## Phase 9 — Containment / eradication / recovery status
Table: each hole → action taken (with evidence it's live: a config fingerprint, a redeploy id, a
read-only probe) → still open. **Verify claims against the running system** rather than trusting that a
deploy succeeded.

## Phase 10 — Report
`report.md`: executive summary (≤10 lines) · timeline · IOCs · scope/impact · root cause · code review ·
containment status · ranked lessons & hardening backlog (each with effort/risk). Keep a customer-safe
summary separate from internal detail. No secrets, live exploit recipes, or raw PII.

## Finish
List everything written under the case dir with absolute paths. Summarise the 3–5 highest-priority open
items. If the attack is still live, alert your on-call/security owner. Offer remediation as the next
step — never auto-execute it from this skill.
