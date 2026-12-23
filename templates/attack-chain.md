# Attack chain & agentic reconstruction — <case>

**Premise:** model the adversary as an autonomous agent loop (recon → reason → act → observe → adapt)
if the behaviour was automated (parallel probes, second-scale pivots, chained weaknesses).

## Flow chart (Mermaid)
```mermaid
flowchart TD
    A[Agent start: target] --> B[Recon] --> C{Foothold?}
    C -->|yes| D[Exploit] --> E[Lateral] --> F[Collect] --> G[Exfiltrate] --> H[Persist]
    C -->|no| B
```

## Step-by-step (what → why → what blocks it)
### Step N — <phase> · <technique e.g. MITRE Txxxx>
- **Did:** <observed actions + evidence ref>
- **Why (agent goal):** <...>
- **Block next time:** <control>

## Why "agentic" matters
Point fixes per endpoint lose the race. Prefer cross-cutting controls: asymmetric keys; edge WAF with
cross-IP/ASN velocity; outcome-based behavioural alerts; output encoding + CSP; outbound allow-listing.
