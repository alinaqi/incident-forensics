#!/usr/bin/env python3
"""Extract and rank indicators of compromise (IOCs) from collected evidence.

Scans any mix of text / JSON-lines / CSV files (normalised logs, error exports, DB dumps) and pulls
IPv4/IPv6, emails, domains, URLs/paths, and user-agents, ranked by frequency. Flags common
attacker tells (disposable-mail domains, scripted UAs, sensitive paths, probe-style local parts).
No network, no credentials — it only reads the files you give it.

Usage:
  extract_iocs.py raw/edge/http_normalised.jsonl raw/errors/*.jsonl [--top 25] [--out iocs_candidates.md]

Output is a candidate list for a human to adjudicate (CONFIRMED vs SUSPECTED) — not a verdict.
"""
import argparse, json, re, sys, os
from collections import Counter

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URLPATH = re.compile(r"(?:https?://[^\s\"']+|/[A-Za-z0-9_./-]{2,})")
UA = re.compile(r"(python-requests|curl|wget|guzzle|go-http|httpx|scrapy|okhttp|axios|node-fetch|java/)[^\s\"']*", re.I)

DISPOSABLE = ("guerrillamail", "trashmail", "mailinator", "sharklasers", "getnada", "dispostable",
              "maildrop", "yopmail", "temp-mail", "10minutemail", "throwaway", "mapple.top")
SENSITIVE = ("/.env", "/config", "/phpinfo", "/.git", "/admin", "/actuator", "/secrets",
             "/.aws", "/api/users", "/wp-login", "/backup", "/debug", "/console")
PROBE_LOCAL = re.compile(r"^(probe|ssrf|xss|sqli|pentest|recon|test|admin)(\d|[._+-]|$)", re.I)


def iter_text(paths):
    for p in paths:
        try:
            with open(p, errors="replace") as f:
                for line in f:
                    yield line
        except (IsADirectoryError, FileNotFoundError):
            print(f"# skip {p}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    ips, emails, domains, paths, uas = Counter(), Counter(), Counter(), Counter(), Counter()
    for line in iter_text(a.inputs):
        for ip in IPV4.findall(line) + IPV6.findall(line):
            if ip.count(".") == 3 and all(0 <= int(o) <= 255 for o in ip.split(".")) or ":" in ip:
                ips[ip] += 1
        for dom in EMAIL.findall(line):
            domains[dom.lower()] += 1
        for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", line):
            emails[em.lower()] += 1
        for u in URLPATH.findall(line):
            if u.startswith("/"):
                paths[u.split("?")[0][:80]] += 1
        for m in UA.findall(line):
            uas[m.lower()] += 1

    def flag_dom(d):
        return " ⚠disposable" if any(x in d for x in DISPOSABLE) else ""

    def flag_path(p):
        return " ⚠sensitive" if any(x in p for x in SENSITIVE) else ""

    def flag_email(e):
        return " ⚠probe-local" if PROBE_LOCAL.match(e.split("@")[0]) else ""

    lines = ["# IOC candidates (adjudicate CONFIRMED vs SUSPECTED)\n"]
    lines.append("## Top client IPs")
    lines += [f"- `{ip}` × {c}" for ip, c in ips.most_common(a.top)]
    lines.append("\n## Email domains")
    lines += [f"- `@{d}` × {c}{flag_dom(d)}" for d, c in domains.most_common(a.top)]
    lines.append("\n## Emails")
    lines += [f"- `{e}` × {c}{flag_email(e)}" for e, c in emails.most_common(a.top)]
    lines.append("\n## Targeted paths")
    lines += [f"- `{p}` × {c}{flag_path(p)}" for p, c in paths.most_common(a.top)]
    lines.append("\n## Scripted user-agents")
    lines += [f"- `{u}` × {c}" for u, c in uas.most_common(a.top)]
    text = "\n".join(lines) + "\n"
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        open(a.out, "w").write(text)
        print(f"wrote {a.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
