"""Behavioural feature extraction for the ML detector (M06-02) and the no-cheating rule (DEP-02).

A "window" is everything one entity (a host or an address) did in the last
five minutes. This module turns a window into 22 numbers that describe
BEHAVIOUR: how many logon failures, how random the DNS names look, how many
different hosts were touched, and so on.

DEP-02, the no-cheating rule
----------------------------
Red tags its traffic with X-Exercise-Run-ID so the exercise can be scored.
If the model could see that tag it would "detect" every attack trivially.
So the extractor never receives whole events. It receives `ml_view(event)`,
a copy built from an explicit allowlist of fields. `labels` (the tag) and
`raw_log` (which contains the tag as text) are not on the list, so they
cannot reach a feature. tests/test_blue.py proves it: features are identical
with and without the tag.
"""
from __future__ import annotations

import math
import re
from collections import Counter

ML_ALLOWED_FIELDS = ("timestamp_utc", "source", "vendor", "category", "action", "outcome", "src_ip", "dst_ip",
                     "dst_port", "hostname", "user", "process", "details", "entity")

SUSPICIOUS_PROC = re.compile(
    r"(-enc\b|-encodedcommand|\bwmic\b|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami /all|nc -e|/dev/tcp|pty\.spawn|base64 -d)", re.I)
WEB_SIGNATURE = re.compile(
    r"(<script|%3Cscript|union(\s|/\*\*/|%20|\+)+(all(\s|%20)+)?select|sleep(\s|%20)*\(|ontoggle|onerror|onfocus|\.\./|%252|/internal"
    r"|'(\s|%20)*(or|and)\b|%27|/debug|/actuator|\\u00|%5Cu00|/\.git|/backup|x/[0-9a-f]{8,}|fetch\(|/\*\*/)", re.I)

# name -> (meaning shown to the analyst, log-scale?)
FEATURES = {
    "auth_fail_count":          ("failed logons", True),
    "auth_fail_distinct_users": ("different usernames that failed", True),
    "auth_success_count":       ("successful logons", True),
    "auth_fail_ratio":          ("share of logons that failed", False),
    "kerb_tgs_count":           ("Kerberos service-ticket requests", True),
    "kerb_distinct_services":   ("different services tickets were requested for", True),
    "kerb_rc4_ratio":           ("share of tickets using weak RC4 encryption", False),
    "dns_query_count":          ("DNS queries", True),
    "dns_mean_entropy":         ("randomness of DNS names (bits per character)", False),
    "dns_mean_label_len":       ("average length of the first DNS label", True),
    "dns_txt_ratio":            ("share of DNS queries of type TXT", False),
    "smb_fanout_hosts":         ("different hosts reached over the network", True),
    "lateral_logon_count":      ("network logons to other hosts", True),
    "proc_suspicious_count":    ("processes with attacker-style command lines", True),
    "persistence_events":       ("persistence changes (WMI, Run key, cron, systemd)", True),
    "privesc_events":           ("root shells obtained through sudo", True),
    "outbound_rare_count":      ("outbound connections to unusual ports", True),
    "arp_violation_count":      ("ARP inspection violations", True),
    "web_req_count":            ("web requests", True),
    "web_error_ratio":          ("share of web requests that returned an error", False),
    "web_signature_hits":       ("web requests containing injection patterns", True),
    "waf_block_count":          ("requests blocked by the WAF", True),
}
NAMES = list(FEATURES)

# Which technique a feature most strongly suggests (used only to NAME an ML-only alert).
FEATURE_TECHNIQUE = {
    "auth_fail_count": "T1110.003", "auth_fail_distinct_users": "T1110.003", "auth_fail_ratio": "T1110.003",
    "kerb_tgs_count": "T1558.003", "kerb_distinct_services": "T1558.003", "kerb_rc4_ratio": "T1558.003",
    "dns_query_count": "T1071.004", "dns_mean_entropy": "T1071.004", "dns_mean_label_len": "T1071.004", "dns_txt_ratio": "T1071.004",
    "smb_fanout_hosts": "T1021.002", "lateral_logon_count": "T1021.002", "proc_suspicious_count": "T1059.001",
    "persistence_events": "T1546.003", "privesc_events": "T1548.003", "outbound_rare_count": "T1071.001",
    "arp_violation_count": "T1557.002", "web_req_count": "T1190", "web_error_ratio": "T1190", "web_signature_hits": "T1190",
    "waf_block_count": "T1190",
}


def ml_view(event: dict) -> dict:
    """The ONLY form in which an event reaches the model. No labels, no raw log."""
    return {k: event.get(k) for k in ML_ALLOWED_FIELDS}


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())


def window_features(events: list[dict]) -> dict[str, float]:
    """`events` must already be ml_view() copies for a single entity and window."""
    f = dict.fromkeys(NAMES, 0.0)
    fail_users, services, hosts, labels = set(), set(), set(), []
    rc4 = txt = web_err = 0
    for e in events:
        d, cat, action = e.get("details") or {}, e["category"], e["action"]
        if cat == "authentication":
            if action == "logon_failure":
                f["auth_fail_count"] += 1
                fail_users.add(e.get("user"))
            else:
                f["auth_success_count"] += 1
                if d.get("logon_type") == 3 and e.get("hostname"):
                    f["lateral_logon_count"] += 1
                    hosts.add(e["hostname"])
        elif cat == "kerberos":
            f["kerb_tgs_count"] += 1
            services.add(d.get("service"))
            rc4 += bool(d.get("rc4"))
        elif cat == "dns":
            f["dns_query_count"] += 1
            labels.append(str(d.get("qname", "")).split(".")[0])
            txt += d.get("qtype") == "TXT"
        elif cat == "process":
            if SUSPICIOUS_PROC.search(f"{e.get('process') or ''} {d.get('command_line', '')}"):
                f["proc_suspicious_count"] += 1
        elif cat == "persistence":
            f["persistence_events"] += 1
        elif cat == "privilege":
            f["privesc_events"] += bool(d.get("root_shell"))
        elif cat == "arp":
            f["arp_violation_count"] += d.get("count", 1)
        elif cat == "network":
            if action in ("connection_allowed", "outbound_connection") and e.get("dst_ip"):
                if e.get("dst_port") == 445:
                    hosts.add(e["dst_ip"])
                if d.get("rare_port"):
                    f["outbound_rare_count"] += 1
        elif cat == "web":
            if d.get("self_request"):
                continue                          # a server calling itself is judged by rule R-SSRF-001, not by these counts
            if action == "waf_block":
                f["waf_block_count"] += 1
                f["web_signature_hits"] += 1
            elif action == "http_request":
                f["web_req_count"] += 1
                web_err += d.get("status", 200) >= 400
                f["web_signature_hits"] += bool(WEB_SIGNATURE.search(str(d.get("url", ""))))
    attempts = f["auth_fail_count"] + f["auth_success_count"]
    f["auth_fail_distinct_users"] = float(len(fail_users - {None}))
    f["auth_fail_ratio"] = f["auth_fail_count"] / attempts if attempts else 0.0
    f["kerb_distinct_services"] = float(len(services - {None}))
    f["kerb_rc4_ratio"] = rc4 / f["kerb_tgs_count"] if f["kerb_tgs_count"] else 0.0
    f["smb_fanout_hosts"] = float(len(hosts))
    if labels:
        f["dns_mean_entropy"] = sum(entropy(x) for x in labels) / len(labels)
        f["dns_mean_label_len"] = sum(len(x) for x in labels) / len(labels)
        f["dns_txt_ratio"] = txt / len(labels)
    f["web_error_ratio"] = web_err / f["web_req_count"] if f["web_req_count"] else 0.0
    return f


def vector(features: dict[str, float]) -> list[float]:
    """Ordered list for the model. Counts are log-scaled so one huge burst cannot dominate."""
    return [math.log1p(features[n]) if FEATURES[n][1] else features[n] for n in NAMES]
