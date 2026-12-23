# Forensic Report — <incident title>

**Case:** <YYYY-MM-DD>-<slug> · **Prepared:** <date, UTC> · **Analyst:** <name>
**Classification:** Internal. No secrets or raw PII — see `raw/` for evidence.
**Evidence window:** <source A back to …; source B all-time; …>. Note retention gaps.

## 1. Executive summary
<=10 lines: what happened, how, impact, current status.>

## 2. Timeline
See `timeline.csv` for the row-level, evidence-cited version. Summary table of phases here.

## 3. Root cause
The defect at `file:line`; chain entry → impact; class (auth/authz/injection/…).
One sentence: "if X had been true, this would not have been possible."

## 4. Scope & impact
Reached vs. attempted. Records affected (with the query that proves it). Read vs. written/exfiltrated.
What was NOT affected (and the evidence for that negative).

## 5. Containment / eradication / recovery status
| Hole | Action | Evidence it's live | Residual |
|---|---|---|---|

## 6. Lessons & hardening backlog (ranked)
1. <control> — effort / risk.

## 7. Companion docs & evidence index
`attack-chain.md`, `blocking-systems.md` (if applicable), `timeline.csv`, `iocs.md`, `code-review.md`, `raw/`.
