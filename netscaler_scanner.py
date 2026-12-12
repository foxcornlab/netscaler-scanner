#!/usr/bin/env python3
"""Detection-only triage for the Citrix NetScaler December 2026 bulletins.

CTX697390 (ADC / Gateway / SVM, CVE-2026-141110..141121) and
CTX697402 (Console / Console Agent, CVE-2026-141122..141123),
both published 10 Dec 2026. Six criticals at CVSS 4.0 9.3-9.4.

Grades a release-build string against the fixed-build table, and
optionally reads an ns.conf to check Citrix's own per-CVE
preconditions. Also hunts the FLASHHILL rogue-policy headers
(Sec-Fetch-VpnAuth / Sec-Fetch-Vpnmfa, GTIG/Mandiant 10 Dec 2026)
in that config. Never sends payloads; --url is plain GETs only.
"""
import argparse
import gzip
import json
import re
import sys
import urllib.error
import urllib.request

# product -> variant -> release -> fixed build (major, minor)
FIXED = {
    "adc": {
        "standard": {(14, 1): (73, 64), (13, 1): (64, 43)},
        "fips": {(14, 1): (73, 64), (13, 1): (37, 296)},
        "ndcpp": {(13, 1): (37, 296)},
    },
    "gateway": {"standard": {(14, 1): (73, 64), (13, 1): (64, 43)}},
    "svm": {"standard": {(14, 1): (73, 64), (13, 1): (64, 43)}},
    "console": {"standard": {(14, 1): (74, 36)}},
    "agent": {"standard": {(14, 1): (74, 36)}},
}

CVES = [
    # id, cvss, product scope, short label
    ("CVE-2026-141110", 9.4, "svm", "SVM auth bypass (SVM management IP)"),
    ("CVE-2026-141111", 9.3, "adc", "Gateway/AAA vserver memory overflow, potential RCE"),
    ("CVE-2026-141112", 9.3, "adc", "LB/CS/ADNS/LSN-ALG memory overflow, potential RCE"),
    ("CVE-2026-141113", 9.3, "adc", "feature datapath OOB write, potential RCE"),
    ("CVE-2026-141114", 7.7, "adc", "dynamic routing daemon memory safety, DoS"),
    ("CVE-2026-141115", 8.7, "adc", "SSL/TLS/DTLS memory overflow, DoS"),
    ("CVE-2026-141116", 8.7, "adc", "GSLB memory corruption"),
    ("CVE-2026-141117", 8.7, "adc", "HTTP/1.x, HTTP/2, HTTP/3 smuggling/DoS"),
    ("CVE-2026-141118", 8.7, "adc", "advanced policy / WASM memory corruption, DoS"),
    ("CVE-2026-141119", 8.3, "adc", "AppFW / API security decompression, DoS"),
    ("CVE-2026-141120", 8.8, "adc", "core IPv6/ICMP/L3 packet processing (no feature needed)"),
    ("CVE-2026-141121", 8.7, "adc", "management-plane privilege escalation (low priv)"),
    ("CVE-2026-141122", 9.4, "console", "Console/Agent memory overflow, potential RCE"),
    ("CVE-2026-141123", 9.4, "console", "Console/Agent injection to root (low priv)"),
]

# Citrix CTX697390 precondition patterns, simplified to ns.conf lines.
PRECONDITIONS = {
    "CVE-2026-141111": [r"^add vpn vserver\b", r"^add authentication vserver\b"],
    "CVE-2026-141112": [
        r"^add lb vserver\b", r"^add cs vserver\b",
        r"^add service \S+ \S+ ADNS(_TCP|_DOH|_DOT)?\b",
        r"^add lsn group\b.*-(rtspalg|sipalg) ENABLED",
    ],
    "CVE-2026-141113": [
        r"^add lsn (pool|client|group)\b", r"^bind lsn\b",
        r"^add ipTunnel\b", r"^set ipv6\b.*-natprefix",
        r"^set ns dhcpParams\b.*-dhcpClient ON",
        r"^set lldp param\b", r"^set interface\b.*-lldpmode",
        r"^add HA node\b", r"^add lb wlm\b", r"^bind lb wlm\b",
        r"^enable ns feature\b.*\bLSN\b",
    ],
    "CVE-2026-141114": [r"^enable ns feature\b.*\b(ospf|rip|isis)\b"],
    "CVE-2026-141115": [
        r"^add (lb|cs|cr|vpn|authentication) vserver \S+ (SSL|SSL_TCP|SSL_DIAMETER|SSL_FIX|SSL_PROXY|SSL_PUSH|USER_SSL_TCP|SIP_SSL|MONGO_TLS|MQTT_TLS|DOT|HTTP_QUIC)\b",
        r"^add (service \S+ \S+|serviceGroup \S+) (SSL|SSL_TCP|SSL_DIAMETER|SSL_FIX|USER_SSL_TCP|SIP_SSL|LOGSTREAM_SSL|MONGO_TLS|MQTT_TLS|DOT|ADNS_DOT|ADNS_DOH|HTTP_QUIC|DTLS)\b",
        r"^add (lb|vpn) vserver \S+ DTLS\b",
        r"^(add|set) (cs|vpn) vserver\b.*-dtls ON",
        r"^(add|set) ssl profile\b.*-sslInterception ENABLED",
        r"^add ns encryptionKey\b", r"\.(DECRYPT|ENCRYPT)\(",
        r"^bind\b.*-type ICA_REQ",
    ],
    "CVE-2026-141116": [r"^add gslb site\b"],
    "CVE-2026-141117": [
        r"^add (lb|cs) vserver \S+ (HTTP|SSL|SSL_BRIDGE|TCP|SSL_TCP|FTP|NNTP|RTSP|RDP|DNS_TCP|DOT|SIP_TCP|SIP_SSL|DIAMETER|SSL_DIAMETER|MYSQL|MSSQL|ORACLE|SMPP|MQTT|MQTT_TLS|MONGO|MONGO_TLS|PROXY|SSL_PROXY|USER_TCP|USER_SSL_TCP|HTTP_QUIC)\b",
        r"^add vpn vserver \S+ SSL\b",
    ],
    "CVE-2026-141118": [
        r"^add wasm module\b", r"^add feo policy\b",
        r"^add contentinspection policy\b",
        r"^enable ns feature\b.*\b(IC|SSLVPN|AAA)\b",
        r"^add (vpn|authentication) vserver\b",
        r"-enableHaObjPersist\b", r"-invalObjects\b",
        r"\b(AUTH_KEYID|XPATH|XML_DECRYPT|URLSET)\b",
    ],
    "CVE-2026-141119": [
        r"^add appfw profile\b", r"^bind appfw\b",
        r"^add apisec\b", r"^bind apisec\b", r"appfwProfile",
    ],
    # 141120: no feature required. 141121: management access, see below.
}

FLASHHILL_HEADERS = ("sec-fetch-vpnauth", "sec-fetch-vpnmfa")

VERSION_RE = re.compile(
    r"(?:NS)?(?P<rel>\d+)\.(?P<relmin>\d+)\s*[-:]\s*(?:Build\s*)?(?P<b1>\d+)\.(?P<b2>\d+)",
    re.IGNORECASE,
)
NS_BUILD_RE = re.compile(
    r"NS(?P<rel>\d+)\.(?P<relmin>\d+).*?Build\s*(?P<b1>\d+)\.(?P<b2>\d+)",
    re.IGNORECASE,
)
BARE_RE = re.compile(r"^\s*(?:NS)?(\d+)\.(\d+)\s*$", re.IGNORECASE)


def parse_version(text):
    """Return ((release, build), variant_hint) or (None, hint)."""
    if not text:
        return None, None
    hint = None
    low = text.lower()
    if "ndcpp" in low:
        hint = "ndcpp"
    elif "fips" in low:
        hint = "fips"
    m = NS_BUILD_RE.search(text) or VERSION_RE.search(text)
    if m:
        rel = (int(m.group("rel")), int(m.group("relmin")))
        build = (int(m.group("b1")), int(m.group("b2")))
        return (rel, build), hint
    return None, hint


def fmt(rel, build):
    return "%d.%d-%d.%d" % (rel[0], rel[1], build[0], build[1])


def grade(version_text, product="adc", variant=None):
    parsed, hint = parse_version(version_text or "")
    variant = variant or hint or "standard"
    result = {"input": version_text, "product": product, "variant": variant}
    if parsed is None:
        if version_text and BARE_RE.match(version_text.strip()):
            result.update(verdict="UNKNOWN",
                          reason="bare release with no build; the build decides "
                                 "(14.1 alone is both vulnerable and fixed)")
        else:
            result.update(verdict="UNKNOWN",
                          reason="no release-build found; paste `show ns version` "
                                 "output or a string like 14.1-73.64")
        return result
    rel, build = parsed
    result["version"] = fmt(rel, build)
    table = FIXED.get(product, {}).get(variant)
    if table is None:
        result.update(verdict="UNKNOWN",
                      reason="no %s %s fixed build in CTX697390/CTX697402; "
                             "check the bulletin for this variant" % (product, variant))
        return result
    if rel in table:
        fixed = table[rel]
        result["fixed"] = fmt(rel, fixed)
        if build >= fixed:
            result.update(verdict="PATCHED",
                          reason="at or past fixed build %s" % fmt(rel, fixed))
        else:
            result.update(verdict="VULNERABLE",
                          reason="before fixed build %s; upgrade" % fmt(rel, fixed))
        return result
    if product in ("console", "agent"):
        result.update(verdict="UNKNOWN",
                      reason="CTX697402 lists only Console 14.1 (fixed 14.1-74.36); "
                             "no fixed build published for %d.%d" % rel)
    elif rel < (13, 1):
        result.update(verdict="VULNERABLE",
                      reason="%d.%d is end-of-life, no fix on this line; "
                             "migrate to 13.1-64.43 or 14.1-73.64" % rel)
    else:
        result.update(verdict="UNKNOWN",
                      reason="%d.%d is not in CTX697390 (14.1/13.1 only); "
                             "not graded, check the bulletin" % rel)
    return result


def read_text(path):
    if path.endswith(".gz"):
        with gzip.open(path, "rt", errors="replace") as fh:
            return fh.read()
    with open(path, errors="replace") as fh:
        return fh.read()


def check_config(conf_text, product="adc"):
    """Per-CVE precondition exposure from ns.conf text."""
    lines = [ln.strip() for ln in conf_text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    exposure = {}
    for cve, _cvss, scope, _label in CVES:
        if scope == "svm":
            exposure[cve] = "EXPOSED" if product == "svm" else "NOT-EXPOSED"
            continue
        if scope == "console":
            exposure[cve] = ("EXPOSED" if product in ("console", "agent")
                             else "NOT-EXPOSED")
            continue
        if product in ("console", "agent", "svm"):
            exposure[cve] = "NOT-EXPOSED"
            continue
        if cve == "CVE-2026-141120":
            exposure[cve] = "EXPOSED"  # no feature required
            continue
        if cve == "CVE-2026-141121":
            # Management access is on by default on NSIP; ns.conf silence
            # does not prove it is restricted.
            hit = any(re.search(r"-mgmtAccess ENABLED", ln) for ln in lines)
            exposure[cve] = "EXPOSED" if hit else "POSSIBLE"
            continue
        pats = PRECONDITIONS.get(cve, [])
        hit = any(re.search(p, ln, re.IGNORECASE) for ln in lines for p in pats)
        exposure[cve] = "EXPOSED" if hit else "NOT-EXPOSED"
    flashhill = [ln for ln in lines
                 if any(h in ln.lower() for h in FLASHHILL_HEADERS)]
    return exposure, flashhill


def fingerprint_url(base):
    """Plain GETs only. NetScaler does not disclose its build unauthenticated."""
    markers = ("netscaler", "logonpoint", "ns_gui", "citrix", "/vpn/")
    found = []
    for path in ("/", "/vpn/index.html"):
        url = base.rstrip("/") + path
        req = urllib.request.Request(url, headers={"User-Agent": "netscaler-scanner"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read(65536).decode("utf-8", "replace").lower()
                server = (resp.headers.get("Server") or "").lower()
        except urllib.error.HTTPError as exc:
            body = exc.read(65536).decode("utf-8", "replace").lower()
            server = (exc.headers.get("Server") or "").lower() if exc.headers else ""
        except Exception as exc:  # network error is a finding, not a crash
            return {"url": base, "verdict": "UNKNOWN",
                    "reason": "request failed: %s" % exc}
        hits = [m for m in markers if m in body or m in server]
        if hits:
            found.append({"path": path, "markers": hits})
    if found:
        return {"url": base, "verdict": "UNKNOWN", "fingerprint": found,
                "reason": "looks like NetScaler, but the build is not disclosed "
                          "unauthenticated; grade it with --version from "
                          "`show ns version`"}
    return {"url": base, "verdict": "UNKNOWN",
            "reason": "no NetScaler markers on / or /vpn/index.html"}


def assess(item):
    product = item.get("product", "adc")
    if item.get("url") and not item.get("version"):
        return fingerprint_url(item["url"])
    result = grade(item.get("version", ""), product, item.get("variant"))
    if item.get("name"):
        result["name"] = item["name"]
    conf = item.get("ns_conf_text")
    if conf is None and item.get("ns_conf"):
        conf = read_text(item["ns_conf"])
    if conf is not None:
        exposure, flashhill = check_config(conf, product)
        result["exposure"] = exposure
        result["exposed_cves"] = [c for c, v in exposure.items() if v == "EXPOSED"]
        if flashhill:
            result["flashhill"] = flashhill
            result["verdict"] = "COMPROMISE-INDICATOR"
            result["reason"] = ("FLASHHILL rogue-policy header in ns.conf; "
                                "patching does not remove the bootkit, run "
                                "Citrix IoC scanner v7 and rebuild")
    return result


def print_result(r):
    name = r.get("name") or r.get("version") or r.get("url") or r.get("input")
    print("%s: %s (%s, %s) - %s" % (name, r["verdict"], r.get("product", "?"),
                                     r.get("variant", "?"), r.get("reason", "")))
    for cve in r.get("exposed_cves", []):
        label = next(lbl for cid, _s, _sc, lbl in CVES if cid == cve)
        print("  EXPOSED %s %s" % (cve, label))
    for ln in r.get("flashhill", []):
        print("  FLASHHILL header line: %s" % ln[:160])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", help="e.g. 14.1-73.57 or 'NetScaler NS14.1: Build 73.57.nc'")
    ap.add_argument("--version-file", help="file with `show ns version` output")
    ap.add_argument("--ns-conf", help="ns.conf to check per-CVE preconditions")
    ap.add_argument("--product", default="adc",
                    choices=["adc", "gateway", "svm", "console", "agent"])
    ap.add_argument("--variant", choices=["standard", "fips", "ndcpp"])
    ap.add_argument("--url", help="fingerprint a live appliance (plain GETs)")
    ap.add_argument("--inventory-json", help="JSON list of {name,version,product,variant,ns_conf,url}")
    ap.add_argument("--list", action="store_true", help="print the fix table")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.list:
        for product, variants in FIXED.items():
            for variant, table in variants.items():
                for rel, build in sorted(table.items()):
                    print("%s %s fixed at %s" % (product, variant, fmt(rel, build)))
        for cve, cvss, scope, label in CVES:
            print("%s CVSS 4.0 %.1f [%s] %s" % (cve, cvss, scope, label))
        return 0

    items = []
    if args.inventory_json:
        with open(args.inventory_json) as fh:
            items = json.load(fh)
    elif args.url and not args.version:
        items = [{"url": args.url}]
    else:
        version = args.version
        if args.version_file:
            version = read_text(args.version_file)
        items = [{"version": version or "", "product": args.product,
                  "variant": args.variant, "ns_conf": args.ns_conf}]
    results = [assess(it) for it in items]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_result(r)
    if any(r["verdict"] in ("VULNERABLE", "COMPROMISE-INDICATOR") for r in results):
        return 1
    if any(r["verdict"] == "UNKNOWN" for r in results):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
