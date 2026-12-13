"""Deterministic correlation rule engine (M06-01).

Rules catch what is already known, exactly, and can be read by a human:
"five RC4 service tickets for four different services from one host in two
minutes is Kerberoasting". Each rule is a small function over one entity's
recent events and returns the events that satisfied it, so every hit has
evidence attached.

Rules and ML are complementary, and the SOC workbench shows which one fired:
    rule only - known signature
    ML only   - unusual behaviour with no signature yet
    both      - highest confidence ("hybrid")
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from .features import WEB_SIGNATURE, entropy


@dataclass
class Hit:
    rule_id: str
    technique: str
    title: str
    because: str
    event_ids: list
    confidence: float = 0.9


def _within(events: list[dict], seconds: int) -> list[dict]:
    if not events:
        return []
    last = max(e["timestamp_utc"] for e in events)
    floor = (datetime.strptime(last, "%Y-%m-%dT%H:%M:%S.%fZ") - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"
    return [e for e in events if e["timestamp_utc"] >= floor]


def kerberoasting(events, ctx):
    tickets = [e for e in _within(events, 120) if e["category"] == "kerberos" and e["details"].get("rc4")]
    services = {e["details"].get("service") for e in tickets}
    if len(tickets) >= 5 and len(services) >= 4:
        return Hit("R-KERB-001", "T1558.003", "Kerberoasting",
                   f"{len(tickets)} service tickets with RC4 (0x17) encryption for {len(services)} different services within 120 seconds",
                   [e["event_id"] for e in tickets], 0.95)


def password_spraying(events, ctx):
    fails = [e for e in _within(events, 300) if e["category"] == "authentication" and e["action"] == "logon_failure"]
    per_user: dict = {}
    for e in fails:
        per_user[e.get("user")] = per_user.get(e.get("user"), 0) + 1
    if len(per_user) >= 8 and max(per_user.values()) <= 3:
        return Hit("R-SPRAY-001", "T1110.003", "Password spraying",
                   f"logon failures for {len(per_user)} different accounts from one source within 300 seconds, at most "
                   f"{max(per_user.values())} attempt(s) per account (many accounts, few guesses each)",
                   [e["event_id"] for e in fails], 0.93)


def arp_spoofing(events, ctx):
    arps = [e for e in _within(events, 120) if e["category"] == "arp"]
    claims_protected = [e for e in arps if e["details"].get("claimed_ip") in ctx["protected_ips"]]
    if len(arps) >= 2 and claims_protected:
        ip = claims_protected[0]["details"]["claimed_ip"]
        return Hit("R-ARP-001", "T1557.002", "ARP spoofing of the gateway",
                   f"{len(arps)} ARP inspection violations in 120 seconds from MAC {arps[0]['details'].get('mac')} on port "
                   f"{arps[0]['details'].get('port')}, claiming the protected address {ip}",
                   [e["event_id"] for e in arps], 0.95)


def dns_tunneling(events, ctx):
    queries = [e for e in _within(events, 120) if e["category"] == "dns"]
    by_parent: dict = {}
    for e in queries:
        parts = str(e["details"].get("qname", "")).split(".")
        by_parent.setdefault(".".join(parts[1:]), []).append((parts[0], e))
    for parent, items in by_parent.items():
        labels = [label for label, _ in items]
        ent = sum(entropy(x) for x in labels) / len(labels)
        length = sum(len(x) for x in labels) / len(labels)
        if len(items) >= 25 and ent >= 3.5 and length >= 24:
            return Hit("R-DNS-001", "T1071.004", "DNS tunnelling",
                       f"{len(items)} DNS queries to subdomains of {parent} within 120 seconds, average first-label length "
                       f"{length:.0f} characters and entropy {ent:.2f} bits per character (names that long and random carry data)",
                       [e["event_id"] for _, e in items][:60], 0.92)


def lateral_movement(events, ctx):
    logons = [e for e in _within(events, 120) if e["category"] == "authentication" and e["action"] == "logon_success"
              and e["details"].get("logon_type") == 3 and e.get("hostname")]
    smb = [e for e in _within(events, 120) if e["category"] == "network" and e.get("dst_port") == 445]
    hosts = {e["hostname"] for e in logons}
    if len(hosts) >= 4 and ctx["entity"] not in ctx["expected_fanout"]:
        return Hit("R-LAT-001", "T1021.002", "Lateral movement over SMB",
                   f"network logons to {len(hosts)} different hosts within 120 seconds ({', '.join(sorted(hosts))})"
                   + (f", confirmed by {len(smb)} firewall connection log(s) to port 445" if smb else ""),
                   [e["event_id"] for e in logons + smb], 0.9)


def linux_privesc_persistence(events, ctx):
    recent = sorted(_within(events, 300), key=lambda e: e["timestamp_utc"])
    shell = next((e for e in recent if e["category"] == "privilege" and e["details"].get("root_shell")
                  and e.get("user") not in ctx["linux_admins"]), None)
    if not shell:
        return None
    persist = next((e for e in recent if e["category"] == "persistence" and e["timestamp_utc"] >= shell["timestamp_utc"]), None)
    if persist:
        return Hit("R-LNX-001", "T1053.003", "Linux privilege escalation followed by persistence",
                   f"user '{shell.get('user')}' (not an administrator) opened a root shell with sudo, and "
                   f"{int((datetime.strptime(persist['timestamp_utc'], '%Y-%m-%dT%H:%M:%S.%fZ') - datetime.strptime(shell['timestamp_utc'], '%Y-%m-%dT%H:%M:%S.%fZ')).total_seconds())} "
                   f"seconds later {persist['details'].get('path')} was written ({persist['action']})",
                   [shell["event_id"], persist["event_id"]], 0.95)


def reverse_shell(events, ctx):
    recent = _within(events, 300)
    host_side = [e for e in recent if e["action"] == "outbound_connection" and e["details"].get("from_shell")
                 and not str(e.get("dst_ip", "")).startswith("10.")]
    net_side = [e for e in recent if e["action"] == "connection_allowed" and e["details"].get("direction") == "outbound"
                and not str(e.get("dst_ip", "")).startswith("10.")]
    if host_side and net_side:
        e = host_side[0]
        return Hit("R-LNX-002", "T1059.004", "Outbound shell connection",
                   f"process '{e.get('process')}' on the host opened a connection to external address {e.get('dst_ip')}:{e.get('dst_port')} "
                   "(host audit log), and the core firewall logged the same outbound connection (network log)",
                   [x["event_id"] for x in host_side + net_side], 0.9)


def wmi_persistence(events, ctx):
    wmi = [e for e in _within(events, 120) if e["action"] in ("wmi_filter", "wmi_consumer", "wmi_binding")]
    if {e["action"] for e in wmi} == {"wmi_filter", "wmi_consumer", "wmi_binding"}:
        return Hit("R-WMI-001", "T1546.003", "WMI event-subscription persistence",
                   "a WMI event filter, a consumer and the binding that joins them (Sysmon events 19, 20, 21) were all created "
                   "on the same host within 120 seconds", [e["event_id"] for e in wmi], 0.95)


def web_attack(events, ctx):
    recent = _within(events, 60)
    blocks = [e for e in recent if e["action"] == "waf_block"]
    probes = [e for e in recent if e["action"] == "http_request" and not e["details"].get("self_request")
              and WEB_SIGNATURE.search(str(e["details"].get("url", "")))]
    if ctx["entity"] in ctx.get("authorised_scanners", ()):
        return None                                   # the organisation's own vulnerability scanner is expected to do this
    if len(probes) >= 5 or len(blocks) >= 3:
        return Hit("R-WEB-001", "T1190", "Web application attack",
                   f"{len(probes)} request(s) carrying injection patterns and {len(blocks)} WAF block(s) from one source within 60 seconds",
                   [e["event_id"] for e in (probes + blocks)][:60], 0.9)


def ssrf_internal(events, ctx):
    hits = [e for e in _within(events, 120) if e["action"] == "http_request" and e["details"].get("self_request")
            and str(e["details"].get("url", "")).startswith("/internal") and e["details"].get("status") == 200]
    if hits:
        return Hit("R-SSRF-001", "T1552.005", "Server requested its own internal metadata endpoint",
                   f"the web server itself fetched {hits[0]['details']['url'].split('?')[0]} {len(hits)} time(s) and got HTTP 200. "
                   "An application has no reason to call its internal-only endpoint through the public listener: "
                   "this is what server-side request forgery looks like from the inside", [e["event_id"] for e in hits], 0.88)


RULES = [
    ("R-KERB-001", "Kerberoasting", "T1558.003", "windows", kerberoasting,
     ">= 5 Kerberos service tickets (event 4769) with RC4 encryption for >= 4 distinct services from one source in 120 s"),
    ("R-SPRAY-001", "Password spraying", "T1110.003", "windows", password_spraying,
     "logon failures (event 4625) for >= 8 distinct accounts from one source in 300 s, <= 3 attempts per account"),
    ("R-ARP-001", "ARP spoofing", "T1557.002", "network", arp_spoofing,
     ">= 2 Dynamic ARP Inspection violations in 120 s where the claimed IP is a protected gateway"),
    ("R-DNS-001", "DNS tunnelling", "T1071.004", "network", dns_tunneling,
     ">= 25 DNS queries under one parent domain in 120 s with mean label length >= 24 and entropy >= 3.5 bits/char"),
    ("R-LAT-001", "Lateral movement", "T1021.002", "windows + network", lateral_movement,
     "type-3 logons to >= 4 distinct hosts from one source in 120 s (source is not an expected fan-out server)"),
    ("R-LNX-001", "Linux privesc then persistence", "T1053.003", "linux", linux_privesc_persistence,
     "SEQUENCE: sudo root shell by a non-administrator, THEN a cron or systemd write on the same host within 300 s"),
    ("R-LNX-002", "Outbound shell", "T1059.004", "linux + network", reverse_shell,
     "auditd outbound connection from a shell process to an external address AND a matching firewall connection log"),
    ("R-WMI-001", "WMI persistence", "T1546.003", "windows", wmi_persistence,
     "Sysmon 19 + 20 + 21 (filter, consumer, binding) on one host in 120 s"),
    ("R-WEB-001", "Web attack", "T1190", "web + network", web_attack,
     ">= 5 requests with injection patterns OR >= 3 WAF blocks from one source in 60 s"),
    ("R-SSRF-001", "SSRF to internal metadata", "T1552.005", "web", ssrf_internal,
     "the web server's own address requests an /internal path on itself and receives HTTP 200"),
]


def evaluate(events: list[dict], ctx: dict, disabled: set | None = None) -> list[Hit]:
    hits = []
    for rule_id, _name, _tech, _platform, fn, _logic in RULES:
        if disabled and rule_id in disabled:
            continue
        hit = fn(events, ctx)
        if hit:
            hits.append(hit)
    return hits


def catalogue() -> list[dict]:
    return [{"rule_id": r[0], "name": r[1], "technique": r[2], "platform": r[3], "logic": r[5]} for r in RULES]
