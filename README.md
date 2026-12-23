# incident-forensics

A **security-analyst DFIR skill** for AI coding agents (Claude Code, and any agent that loads
`SKILL.md`-style skills). It turns "something happened — investigate it" into a disciplined,
evidence-first forensic: collect raw evidence from every source, reconstruct a timeline, extract IOCs,
scope the impact, find root cause, review the vulnerable code, model the adversary, and write an
auditable report — **read-only**, remediation kept as a separate approved step.

It follows the **NIST SP 800-61** / **SANS PICERL** phases and is **provider-agnostic**: the method
names categories of evidence (edge/CDN logs, error tracker, database, IdP) and the helper scripts work
on exported files, so it fits any stack.

## What's in here
```
SKILL.md                     the methodology (10 phases) — the entry point an agent reads
scripts/collect_http_logs.py normalise exported access logs (JSON-lines or nginx/combined) + probe summary
scripts/extract_iocs.py      rank IOC candidates (IPs, emails, domains, paths, UAs) from any evidence
scripts/timeline_merge.py    merge CSV/JSON-lines evidence into one chronological timeline.csv
templates/                   report.md · timeline.csv · iocs.md · code-review.md · attack-chain.md
examples/                    a tiny synthetic access log to try the scripts on
```

## Install (Claude Code)
Copy the folder into your skills directory and invoke it:
```bash
git clone https://github.com/alinaqi/incident-forensics ~/.claude/skills/incident-forensics
# then, in a session:
/incident-forensics my-case --since 2026-01-01T00:00:00Z
```
Or vendor it into a repo and point your agent at `SKILL.md`.

## Use the scripts standalone (no agent needed)
```bash
# 1. normalise access logs you exported from your CDN/WAF/LB/app
python3 scripts/collect_http_logs.py access.jsonl --since 2026-01-01T00:00:00Z --out incident/case/raw/edge

# 2. pull ranked IOC candidates out of the evidence
python3 scripts/extract_iocs.py incident/case/raw/edge/http_normalised.jsonl --out incident/case/iocs_candidates.md

# 3. merge sources into one timeline
python3 scripts/timeline_merge.py edge=incident/case/raw/edge/http_normalised.jsonl errors=errors.jsonl --out incident/case/timeline.csv
```
Pure Python 3 standard library — no dependencies, no network, no credentials. The scripts only read
files you give them and write under your case directory.

## Principles
- **Evidence over assumption** — every claim cites a `raw/` file, timestamps in UTC.
- **Chain of custody** — raw evidence is copied verbatim and never edited; analysis runs on copies.
- **Read-only** — the skill observes; containment/rotation/blocks are recommendations, not actions.
- **No secrets, no raw PII in reports** — reference counts, hashes and `raw/` files instead.
- **Model the adversary** — when behaviour looks automated, reconstruct it as an agent loop and map each
  step to a technique and to the control that blocks it.

## Contributing
Issues and PRs welcome — especially input adapters for more log/error-tracker formats and additional
IOC heuristics. Keep scripts dependency-free (standard library) and provider-agnostic.

## License
MIT — see [LICENSE](LICENSE).
