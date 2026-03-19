#!/usr/bin/env python3
"""cspmap - pull the third-party domains a site trusts out of its CSP header.

Fetches a URL, parses Content-Security-Policy (and -Report-Only), lists every
host referenced per directive, flags risky values ('unsafe-inline', wildcards,
http: sources), and can resolve the hosts. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.request
from collections import defaultdict

UA = "cspmap/1.0"
KEYWORDS = {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'",
            "'unsafe-hashes'", "'report-sample'"}
RISKY = {"'unsafe-inline'": "allows inline scripts/styles (XSS risk)",
         "'unsafe-eval'": "allows eval() (XSS risk)"}


def fetch_headers(url: str, timeout: float, insecure: bool) -> dict:
    if "://" not in url:
        url = "https://" + url
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return {k.lower(): v for k, v in r.headers.items()}


def parse_csp(policy: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for directive in policy.split(";"):
        parts = directive.split()
        if not parts:
            continue
        out[parts[0].lower()] = parts[1:]
    return out


def host_of(source: str) -> str | None:
    s = source.strip()
    if not s or s in KEYWORDS or s.startswith("'nonce-") or s.startswith("'sha"):
        return None
    if s.endswith(":") and "//" not in s:  # scheme-only source like data: or https:
        return None
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)  # strip scheme
    s = s.split("/")[0].split(":")[0]  # drop path and port
    return s or None


def resolve(host: str) -> list[str]:
    target = host[2:] if host.startswith("*.") else host
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(target, None)})
    except (socket.gaierror, UnicodeError):
        return []


def analyse(policy: str, do_resolve: bool) -> dict:
    directives = parse_csp(policy)
    hosts_by_directive: dict[str, list[str]] = {}
    all_hosts: set[str] = set()
    warnings: list[str] = []

    for name, sources in directives.items():
        hosts = []
        for src in sources:
            if src in RISKY:
                warnings.append(f"{name}: {src} - {RISKY[src]}")
            if src == "*":
                warnings.append(f"{name}: wildcard '*' allows any host")
            if src.startswith("http://"):
                warnings.append(f"{name}: insecure http:// source {src}")
            if src == "data:" and name in ("script-src", "default-src", "object-src"):
                warnings.append(f"{name}: data: source can be abused to inject {name}")
            h = host_of(src)
            if h:
                hosts.append(h)
                if h.startswith("*."):
                    warnings.append(f"{name}: wildcard host {h}")
                all_hosts.add(h)
        if hosts:
            hosts_by_directive[name] = sorted(set(hosts))

    result = {
        "directives": hosts_by_directive,
        "unique_hosts": sorted(all_hosts),
        "warnings": warnings,
    }
    if "default-src" not in directives and "script-src" not in directives:
        warnings.append("no default-src or script-src directive")
    for critical in ("object-src", "base-uri"):
        if critical not in directives:
            warnings.append(f"missing {critical} directive (recommended: {critical} 'none')")
    if "frame-ancestors" not in directives:
        warnings.append("no frame-ancestors directive (clickjacking protection)")
    if do_resolve:
        result["resolved"] = {h: resolve(h) for h in sorted(all_hosts)}
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Extract trusted domains from a site's CSP header.")
    ap.add_argument("url", help="URL or hostname to fetch")
    ap.add_argument("-r", "--resolve", action="store_true", help="resolve each host to IPs")
    ap.add_argument("-p", "--policy", help="analyse this CSP string instead of fetching a URL")
    ap.add_argument("-t", "--timeout", type=float, default=15.0)
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("-j", "--json", action="store_true", help="JSON output")
    ap.add_argument("--fail-on-warn", action="store_true",
                    help="exit 1 if any warnings are raised (for CI gating)")
    args = ap.parse_args(argv)

    if args.policy:
        policy, source = args.policy, "(supplied)"
    else:
        try:
            headers = fetch_headers(args.url, args.timeout, args.insecure)
        except Exception as e:
            print(f"[!] fetch failed: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        if "content-security-policy" in headers:
            policy, source = headers["content-security-policy"], "Content-Security-Policy"
        elif "content-security-policy-report-only" in headers:
            policy, source = headers["content-security-policy-report-only"], "Content-Security-Policy-Report-Only"
        else:
            print(f"[!] {args.url} sends no CSP header", file=sys.stderr)
            return 1

    result = analyse(policy, args.resolve)
    result["source"] = source

    warned = bool(result["warnings"])
    if args.json:
        print(json.dumps(result, indent=2))
        return 1 if (args.fail_on_warn and warned) else 0

    print(f"[*] CSP source: {source}")
    for name, hosts in result["directives"].items():
        print(f"\n[{name}]")
        for h in hosts:
            ips = result.get("resolved", {}).get(h)
            print(f"  {h}" + (f"  -> {', '.join(ips) if ips else 'no DNS'}" if args.resolve else ""))
    print(f"\n[*] {len(result['unique_hosts'])} unique host(s)")
    if result["warnings"]:
        print("\n[warnings]")
        for w in result["warnings"]:
            print(f"  - {w}")
    return 1 if (args.fail_on_warn and warned) else 0


if __name__ == "__main__":
    sys.exit(main())
