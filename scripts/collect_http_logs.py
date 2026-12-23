#!/usr/bin/env python3
"""Normalise exported HTTP access logs into forensic evidence + a probe summary.

Provider-agnostic: works on whatever you can export to a file or pipe to stdin. No network, no
credentials. Point it at CDN/WAF/load-balancer/app access logs you've already exported.

Supported inputs (auto-detected per line):
  - JSON lines  (one JSON object per line; common keys are mapped, see FIELD_ALIASES)
  - nginx/Apache "combined" log format

Usage:
  collect_http_logs.py ACCESS.log [MORE.log ...]  [--since ISO8601] [--until ISO8601]
                       [--out DIR]                 [--suspicious-paths extra,comma,list]
  cat access.jsonl | collect_http_logs.py - --out incident/<case>/raw/edge

Writes <out>/http_normalised.jsonl (one normalised record per line) and prints a JSON summary:
total, time span, per-status tally, blocks (403/429), auth-fails (401), top client IPs, top paths,
scripted/suspicious user-agents, and hits on sensitive paths.
"""
import argparse, json, re, sys, os
from collections import Counter

FIELD_ALIASES = {
    "timestamp": ["timestamp", "ts", "time", "@timestamp", "datetime", "date"],
    "ip": ["ip", "clientIp", "client_ip", "remote_addr", "true_ip", "src_ip", "remoteIp", "c-ip"],
    "method": ["method", "httpMethod", "verb", "cs-method"],
    "path": ["path", "url", "uri", "request", "cs-uri-stem", "request_uri"],
    "status": ["status", "statusCode", "status_code", "sc-status", "response_status"],
    "ua": ["ua", "user_agent", "userAgent", "http_user_agent", "cs(User-Agent)"],
}
SUSPICIOUS_PATHS = [
    "/.env", "/config.json", "/phpinfo", "/.git", "/wp-login", "/admin", "/actuator",
    "/api/users", "/api/user", "/console", "/.aws", "/secrets", "/backup", "/debug",
]
SCRIPTED_UA = re.compile(r"(python-requests|curl|wget|guzzle|go-http|httpx|scrapy|libwww|java/|okhttp|axios/|node-fetch)", re.I)
NGINX = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"')


def pick(d, names):
    for n in names:
        if n in d and d[n] not in (None, ""):
            return d[n]
    return None


def normalise(line):
    line = line.strip()
    if not line:
        return None
    if line[0] in "{[":
        try:
            d = json.loads(line)
        except Exception:
            return None
        if isinstance(d, dict) and "labels" in d and isinstance(d["labels"], list):
            # flatten a labels:[{name,value}] shape (some providers)
            for lab in d["labels"]:
                if isinstance(lab, dict) and "name" in lab:
                    d.setdefault(lab["name"], lab.get("value"))
        return {k: pick(d, al) for k, al in FIELD_ALIASES.items()} if isinstance(d, dict) else None
    m = NGINX.match(line)
    if m:
        g = m.groupdict()
        return {"timestamp": g["time"], "ip": g["ip"], "method": g["method"],
                "path": g["path"], "status": g["status"], "ua": g["ua"]}
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="log files, or - for stdin")
    ap.add_argument("--since")
    ap.add_argument("--until")
    ap.add_argument("--out", default="incident/raw/edge")
    ap.add_argument("--suspicious-paths", default="")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    extra = [p for p in a.suspicious_paths.split(",") if p]
    sus = SUSPICIOUS_PATHS + extra

    status, ips, paths, uas, sens = Counter(), Counter(), Counter(), Counter(), Counter()
    tmin = tmax = None
    total = kept = 0
    out = open(os.path.join(a.out, "http_normalised.jsonl"), "w")

    def streams():
        for p in a.inputs:
            yield sys.stdin if p == "-" else open(p, errors="replace")

    for st in streams():
        for line in st:
            total += 1
            r = normalise(line)
            if not r:
                continue
            ts = str(r.get("timestamp") or "")
            if a.since and ts and ts < a.since:
                continue
            if a.until and ts and ts > a.until:
                continue
            kept += 1
            out.write(json.dumps(r) + "\n")
            if ts:
                tmin = ts if tmin is None or ts < tmin else tmin
                tmax = ts if tmax is None or ts > tmax else tmax
            s = str(r.get("status") or "")
            if s:
                status[s] += 1
            if r.get("ip"):
                ips[r["ip"]] += 1
            p = r.get("path") or ""
            if p:
                paths[p] += 1
                if any(x in p for x in sus):
                    sens[p] += 1
            ua = r.get("ua") or ""
            if ua and SCRIPTED_UA.search(ua):
                uas[ua[:60]] += 1
    out.close()

    blocks = sum(v for k, v in status.items() if k in ("403", "429"))
    auth_fail = status.get("401", 0)
    summary = {
        "lines_read": total, "records_normalised": kept,
        "time_span": [tmin, tmax],
        "status_tally": dict(status.most_common()),
        "blocks_403_429": blocks, "auth_fails_401": auth_fail,
        "top_client_ips": ips.most_common(15),
        "top_paths": paths.most_common(15),
        "sensitive_path_hits": sens.most_common(15),
        "scripted_user_agents": uas.most_common(10),
        "out": os.path.join(a.out, "http_normalised.jsonl"),
    }
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
