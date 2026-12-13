"""Vendor-agnostic telemetry normalisation (M05-01 .. M05-04).

Five parsers, one output shape. Whatever the device, every log line becomes
the same canonical event (see core/schemas/event.schema.json), aligned with
the Elastic Common Schema / OCSF idea of "one field name per meaning":

    FortiGate key=value syslog  --\\
    Cisco ASA / IOS syslog      ---\\
    Windows Security + Sysmon   ----> { timestamp_utc, src_ip, dst_ip, host_id,
    Linux auth.log + auditd     ---/    user, process, action, mitre_hint, raw_log }
    nginx access log            --/

Two details matter for the oral defence:
  * `labels` holds the exercise run ID (ground truth). It is parsed here and
    kept apart from every field the detector may read (DEP-02).
  * the event id is a hash of the raw line, so the same line delivered twice
    is stored once (idempotent ingestion, E08).
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
RUN_TAG = re.compile(r'exercise_run_id="([^"]+)"')
STAGE_TAG = re.compile(r'attack_stage="([^"]+)"')
KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
COMMON_PORTS = {22, 25, 53, 80, 88, 123, 135, 139, 389, 443, 445, 464, 587, 636, 993, 1433, 3268, 3389, 5432, 8080}


def _utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _syslog_time(month: str, day: str, clock: str, year: str | None = None) -> datetime:
    now = datetime.now(timezone.utc)
    h, m, s = (int(x) for x in clock.split(":"))
    dt = datetime(int(year) if year else now.year, MONTHS[month], int(day), h, m, s, tzinfo=timezone.utc)
    if not year and (dt - now).days > 30:               # a December line read in January
        dt = dt.replace(year=dt.year - 1)
    return dt


def _event(raw: str, ts: datetime, source: str, vendor: str, category: str, action: str, **fields) -> dict:
    labels = {}
    run, stage = RUN_TAG.search(raw), STAGE_TAG.search(raw)
    if run:
        labels["exercise_run_id"] = run.group(1)
    if stage:
        labels["attack_stage"] = stage.group(1)
    labels.update(fields.pop("labels", {}))
    return {
        "event_id": hashlib.sha256(f"{vendor}|{raw}".encode()).hexdigest()[:24],
        "timestamp_utc": _utc(ts), "source": source, "vendor": vendor, "category": category, "action": action,
        "outcome": fields.pop("outcome", "unknown"), "src_ip": fields.pop("src_ip", None), "dst_ip": fields.pop("dst_ip", None),
        "dst_port": fields.pop("dst_port", None), "host_id": None, "hostname": fields.pop("hostname", None),
        "user": fields.pop("user", None), "process": fields.pop("process", None), "mitre_hint": fields.pop("mitre_hint", None),
        "details": fields.pop("details", {}), "labels": labels, "raw_log": raw,
    }


# ------------------------------------------------------------------ FortiGate
def parse_fortigate(raw: str) -> dict | None:
    kv = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in KV.finditer(raw)}
    if "devname" not in kv or "type" not in kv:
        return None
    if kv.get("eventtime", "").isdigit():
        ts = datetime.fromtimestamp(int(kv["eventtime"]) / 1000, tz=timezone.utc)
    else:
        ts = datetime.strptime(f"{kv['date']} {kv['time']}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    common = dict(src_ip=kv.get("srcip"), dst_ip=kv.get("dstip"), hostname=kv.get("devname"),
                  dst_port=int(kv["dstport"]) if kv.get("dstport", "").isdigit() else None)
    if kv["type"] == "dns":
        return _event(raw, ts, "network", "fortinet", "dns", "dns_query", outcome="allowed", **common,
                      details={"qname": kv.get("qname", ""), "qtype": kv.get("qtype", "A")})
    if kv["type"] == "utm":
        return _event(raw, ts, "network", "fortinet", "web", "waf_block", outcome="blocked", mitre_hint="T1190", **common,
                      details={"url": kv.get("url", ""), "rule": kv.get("msg", ""), "method": kv.get("httpmethod", "")})
    blocked = kv.get("action") in ("deny", "blocked", "close-by-policy")
    return _event(raw, ts, "network", "fortinet", "network", "connection_denied" if blocked else "connection_allowed",
                  outcome="blocked" if blocked else "allowed", **common,
                  details={"url": kv.get("url", ""), "service": kv.get("service", ""), "method": kv.get("httpmethod", ""),
                           "bytes_out": int(kv.get("sentbyte", 0) or 0), "bytes_in": int(kv.get("rcvdbyte", 0) or 0)})


# ---------------------------------------------------------------------- Cisco
ASA = re.compile(r"(\w{3}) (\d{1,2}) (\d{4}) (\d\d:\d\d:\d\d) (\S+) : %ASA-(\d)-(\d+): (.*)")
ASA_CONN = re.compile(r"Built (inbound|outbound) TCP connection \d+ for \w+:([\d.]+)/(\d+) \([^)]*\) to \w+:([\d.]+)/(\d+)")
ASA_DENY = re.compile(r"Deny (\w+) src \w+:([\d.]+)/(\d+) dst \w+:([\d.]+)/(\d+)")
IOS_DAI = re.compile(r"(\w{3}) (\d{1,2}) (\d\d:\d\d:\d\d) (\S+) \d+: %SW_DAI-4-DHCP_SNOOPING_DENY: (\d+) Invalid ARPs \((\w+)\) on (\S+), "
                     r"vlan (\d+)\.\(\[([0-9a-f.]+)/([\d.]+)/")


def parse_cisco(raw: str) -> dict | None:
    m = ASA.search(raw)
    if m:
        ts = _syslog_time(m.group(1), m.group(2), m.group(4), m.group(3))
        host, msg_id, text = m.group(5), m.group(7), m.group(8)
        conn = ASA_CONN.search(text)
        if conn:
            port = int(conn.group(5))
            return _event(raw, ts, "network", "cisco", "network", "connection_allowed", outcome="allowed", hostname=host,
                          src_ip=conn.group(2), dst_ip=conn.group(4), dst_port=port,
                          details={"direction": conn.group(1), "msg_id": msg_id, "rare_port": port not in COMMON_PORTS})
        deny = ASA_DENY.search(text)
        if deny:
            return _event(raw, ts, "network", "cisco", "network", "connection_denied", outcome="blocked", hostname=host,
                          src_ip=deny.group(2), dst_ip=deny.group(4), dst_port=int(deny.group(5)), details={"msg_id": msg_id})
        return _event(raw, ts, "network", "cisco", "system", f"asa_{msg_id}", hostname=host, details={"text": text[:200]})
    m = IOS_DAI.search(raw)
    if m:
        ts = _syslog_time(m.group(1), m.group(2), m.group(3))
        return _event(raw, ts, "network", "cisco", "arp", "arp_inspection_violation", outcome="blocked", hostname=m.group(4),
                      src_ip=m.group(10), mitre_hint="T1557.002",
                      details={"mac": m.group(9), "claimed_ip": m.group(10), "port": m.group(7), "vlan": int(m.group(8)),
                               "count": int(m.group(5))})
    return None


# -------------------------------------------------------------------- Windows
def parse_windows(raw: str) -> dict | None:
    try:
        doc = json.loads(raw)
        win = doc["winlog"]
        data = win.get("event_data", {})
        ts = datetime.strptime(doc["@timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (ValueError, KeyError, TypeError):
        return None
    eid = int(win.get("event_id", 0))
    host = str(win.get("computer_name", "")).split(".")[0].lower()
    labels = doc.get("labels") or {}
    ip = data.get("IpAddress")
    base = dict(hostname=host, labels=labels, src_ip=ip if ip and IPV4.match(str(ip)) else None)
    if eid in (4624, 4625):
        ok = eid == 4624
        return _event(raw, ts, "windows", "microsoft", "authentication", "logon_success" if ok else "logon_failure",
                      outcome="success" if ok else "failure", user=data.get("TargetUserName"),
                      mitre_hint=None if ok else "T1110", **base,
                      details={"event_id": eid, "logon_type": int(data.get("LogonType", 0) or 0), "status": data.get("Status", "")})
    if eid == 4769:
        etype = str(data.get("TicketEncryptionType", "")).lower()
        return _event(raw, ts, "windows", "microsoft", "kerberos", "service_ticket_request", outcome="success",
                      user=str(data.get("TargetUserName", "")).split("@")[0], mitre_hint="T1558.003" if etype == "0x17" else None, **base,
                      details={"event_id": eid, "service": data.get("ServiceName", ""), "encryption": etype, "rc4": etype == "0x17"})
    if eid == 4688:
        return _event(raw, ts, "windows", "microsoft", "process", "process_created", outcome="success", user=data.get("SubjectUserName"),
                      process=str(data.get("NewProcessName", "")).split("\\")[-1].lower(), **base,
                      details={"event_id": eid, "command_line": data.get("CommandLine", ""), "parent": str(data.get("ParentProcessName", "")).split("\\")[-1].lower()})
    if eid in (19, 20, 21):
        return _event(raw, ts, "windows", "microsoft", "persistence", {19: "wmi_filter", 20: "wmi_consumer", 21: "wmi_binding"}[eid],
                      outcome="success", user=data.get("User"), mitre_hint="T1546.003", **base,
                      details={"event_id": eid, "name": data.get("Name") or data.get("Consumer", "")})
    if eid == 13:
        key = str(data.get("TargetObject", ""))
        run_key = "currentversion\\run" in key.lower()
        return _event(raw, ts, "windows", "microsoft", "persistence" if run_key else "system", "registry_value_set", outcome="success",
                      user=data.get("User"), process=str(data.get("Image", "")).split("\\")[-1].lower(),
                      mitre_hint="T1547.001" if run_key else None, **base, details={"event_id": eid, "key": key, "value": data.get("Details", "")})
    return _event(raw, ts, "windows", "microsoft", "system", f"event_{eid}", **base, details={"event_id": eid})


# ---------------------------------------------------------------------- Linux
SYSLOG = re.compile(r"^(?:<\d+>)?(\w{3})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([\w.-]+)(?:\[(\d+)\])?: (.*)$")
AUDIT = re.compile(r"node=(\S+) type=(\w+) msg=audit\(([\d.]+):\d+\): (.*)")
SSH = re.compile(r"(Accepted|Failed) (\w+) for (?:invalid user )?(\S+) from ([\d.]+)")
SUDO = re.compile(r"^\s*(\S+) : .*USER=(\S+) ; COMMAND=(.*)$")


def parse_linux(raw: str) -> dict | None:
    a = AUDIT.search(raw)
    if a:
        host, body = a.group(1), a.group(4)
        ts = datetime.fromtimestamp(float(a.group(3)), tz=timezone.utc)
        kv = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in KV.finditer(body)}
        key = kv.get("key", "")
        if key in ("cron_persist", "systemd_persist"):
            return _event(raw, ts, "linux", "linux", "persistence", key, outcome="success", hostname=host, process=kv.get("comm"),
                          mitre_hint="T1053.003" if key == "cron_persist" else "T1543.002",
                          details={"path": kv.get("path", ""), "uid": int(kv.get("uid", -1)), "exe": kv.get("exe", "")})
        if key == "outbound_conn":
            port = int(kv["dport"]) if kv.get("dport", "").isdigit() else None
            return _event(raw, ts, "linux", "linux", "network", "outbound_connection", outcome="success", hostname=host,
                          process=kv.get("comm"), dst_ip=kv.get("daddr"), dst_port=port, mitre_hint="T1071",
                          details={"exe": kv.get("exe", ""), "uid": int(kv.get("uid", -1)), "rare_port": port not in COMMON_PORTS,
                                   "from_shell": kv.get("comm") in ("bash", "sh", "python3", "nc", "perl")})
        return _event(raw, ts, "linux", "linux", "system", f"audit_{key or a.group(2).lower()}", hostname=host, process=kv.get("comm"))
    m = SYSLOG.match(raw)
    if not m:
        return None
    ts, host, prog, text = _syslog_time(m.group(1), m.group(2), m.group(3)), m.group(4), m.group(5), m.group(7)
    if prog == "sshd":
        s = SSH.search(text)
        if s:
            ok = s.group(1) == "Accepted"
            return _event(raw, ts, "linux", "linux", "authentication", "logon_success" if ok else "logon_failure",
                          outcome="success" if ok else "failure", hostname=host, user=s.group(3), src_ip=s.group(4), process="sshd",
                          mitre_hint=None if ok else "T1110", details={"method": s.group(2), "logon_type": 10})
    if prog == "sudo":
        s = SUDO.search(text)
        if s:
            command = s.group(3)
            shell = bool(re.search(r"(^|/)(ba|z|da)?sh\b|pty\.spawn|/bin/su\b", command))
            return _event(raw, ts, "linux", "linux", "privilege", "sudo_command", outcome="success", hostname=host, user=s.group(1),
                          process="sudo", mitre_hint="T1548.003" if shell else None,
                          details={"target_user": s.group(2), "command": command[:200], "root_shell": shell and s.group(2) == "root"})
    if prog == "CRON":
        return _event(raw, ts, "linux", "linux", "system", "cron_job_run", outcome="success", hostname=host, process="cron",
                      details={"text": text[:160]})
    return _event(raw, ts, "linux", "linux", "system", f"syslog_{prog.lower()}", hostname=host, process=prog, details={"text": text[:160]})


# ---------------------------------------------------------------------- nginx
NGINX = re.compile(r'^([\d.]+) - \S+ \[(\d{2})/(\w{3})/(\d{4}):(\d\d:\d\d:\d\d) [+-]\d{4}\] "(\w+) (\S+) [^"]*" (\d{3}) (\d+) "[^"]*" "([^"]*)"(?: host=(\S+))?')


def parse_nginx(raw: str) -> dict | None:
    m = NGINX.match(raw)
    if not m:
        return None
    ts = _syslog_time(m.group(3), m.group(2), m.group(5), m.group(4))
    status = int(m.group(8))
    return _event(raw, ts, "web", "nginx", "web", "http_request", outcome="failure" if status >= 400 else "success",
                  src_ip=m.group(1), hostname=m.group(11) or "web01", dst_port=443,
                  details={"method": m.group(6), "url": m.group(7), "status": status, "bytes": int(m.group(9)), "user_agent": m.group(10)})


PARSERS = {"fortigate": parse_fortigate, "cisco": parse_cisco, "windows": parse_windows, "linux": parse_linux, "nginx": parse_nginx}


def sniff(raw: str) -> str | None:
    """Guess the source type of a bare syslog datagram from its shape."""
    text = raw.lstrip()
    if text.startswith("{") and '"winlog"' in text:
        return "windows"
    if "devname=" in text and "logid=" in text:
        return "fortigate"
    if "%ASA-" in text or "%SW_DAI-" in text:
        return "cisco"
    if "type=SYSCALL" in text or SYSLOG.match(text):
        return "linux"
    if NGINX.match(text):
        return "nginx"
    return None


class Normalizer:
    """Parses raw lines and resolves hosts against the asset registry published by GRC (API-01)."""

    def __init__(self) -> None:
        self.by_ip: dict[str, dict] = {}
        self.by_host: dict[str, dict] = {}
        self.stats = {"parsed": 0, "unparsed": 0, "by_source": {}}

    def load_assets(self, assets: list[dict]) -> None:
        self.by_ip = {a["ip"]: a for a in assets if a.get("ip")}
        self.by_host = {a["hostname"]: a for a in assets}

    def entity_of(self, event: dict) -> str:
        """Who the event is ABOUT: the acting host or address. Detection windows are grouped by this."""
        if event["category"] == "arp":
            return f"mac:{event['details'].get('mac', '?')}"
        if event["src_ip"]:
            known = self.by_ip.get(event["src_ip"])
            return known["hostname"] if known else event["src_ip"]
        return event["hostname"] or "unknown"

    def parse(self, source_type: str | None, raw: str) -> dict | None:
        raw = raw.rstrip("\r\n")
        source_type = source_type if source_type in PARSERS else sniff(raw)
        event = PARSERS[source_type](raw) if source_type else None
        if event is None:
            self.stats["unparsed"] += 1
            return None
        # host_id = the asset the event is ABOUT. For a firewall log that is the destination, not the firewall itself.
        observer, destination = self.by_host.get(event["hostname"] or ""), self.by_ip.get(event["dst_ip"] or "")
        host = (destination or observer) if event["source"] == "network" else (observer or destination)
        event["host_id"] = host["asset_id"] if host else None
        event["entity"] = self.entity_of(event)
        if event["category"] == "web" and observer and event["src_ip"] == observer.get("ip"):
            event["details"]["self_request"] = True       # the server (or a browser on it) calling itself
        self.stats["parsed"] += 1
        self.stats["by_source"][source_type] = self.stats["by_source"].get(source_type, 0) + 1
        return event
