#!/usr/bin/env python3
"""Merge evidence from multiple sources into one chronological timeline.csv.

Reads CSV and/or JSON-lines files and emits a single timeline sorted by UTC time with a stable schema:
  utc_time,source,actor_ip,actor_id,action,detail,evidence_ref

Each input file is tagged with its `source` (derived from the filename, or set with name=path). Column
names are mapped flexibly (see ALIASES); anything unmapped is folded into `detail`. No network.

Usage:
  timeline_merge.py edge=raw/edge/http_normalised.jsonl errors=raw/errors/incident.jsonl \
                    db=raw/db/accounts.csv  --out timeline.csv
"""
import argparse, csv, json, os, sys, io

ALIASES = {
    "utc_time": ["utc_time", "timestamp", "ts", "time", "@timestamp", "date", "received_at", "first_seen"],
    "actor_ip": ["actor_ip", "ip", "client_ip", "clientIp", "remote_addr", "src_ip"],
    "actor_id": ["actor_id", "user_id", "userId", "account", "user", "email"],
    "action": ["action", "method", "event", "error_class", "verb", "type"],
    "detail": ["detail", "path", "message", "context", "summary", "url"],
    "evidence_ref": ["evidence_ref", "ref", "id", "source_file"],
}
COLS = ["utc_time", "source", "actor_ip", "actor_id", "action", "detail", "evidence_ref"]


def pick(d, names):
    for n in names:
        if n in d and d[n] not in (None, ""):
            return str(d[n])
    return ""


def row_from(d, source, ref):
    out = {c: "" for c in COLS}
    out["source"] = source
    out["evidence_ref"] = ref
    for col in ("utc_time", "actor_ip", "actor_id", "action", "detail", "evidence_ref"):
        v = pick(d, ALIASES[col])
        if v:
            out[col] = v
    if not out["detail"]:
        extra = {k: v for k, v in d.items() if k not in sum(ALIASES.values(), [])}
        if extra:
            out["detail"] = json.dumps(extra)[:200]
    return out


def load(path):
    rows = []
    with open(path, errors="replace") as f:
        head = f.read(1)
        f.seek(0)
        if head in "{[":
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        pass
        else:
            rows = list(csv.DictReader(f))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="name=path or path")
    ap.add_argument("--out", default="timeline.csv")
    a = ap.parse_args()
    merged = []
    for spec in a.inputs:
        name, _, path = spec.partition("=")
        if not path:
            path, name = name, os.path.splitext(os.path.basename(name))[0]
        if not os.path.isfile(path):
            print(f"# skip {path}", file=sys.stderr)
            continue
        ref = os.path.relpath(path)
        for d in load(path):
            if isinstance(d, dict):
                merged.append(row_from(d, name, ref))
    merged.sort(key=lambda r: r["utc_time"] or "~")  # blanks sort last
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        w.writerows(merged)
    print(f"wrote {a.out} ({len(merged)} rows from {len(a.inputs)} source(s))")


if __name__ == "__main__":
    main()
