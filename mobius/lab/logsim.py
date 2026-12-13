"""Vendor-format log generator for the synthetic enterprise.

There is no real FortiGate, Cisco switch or Active Directory in the lab, so
this module writes the log lines those devices WOULD write, in their real
formats. Blue's collectors then have to parse them exactly as they would
parse the real thing.

Two users:
  * live exercises - emit an attack scenario now, tagged with the run ID
  * model training - emit thousands of labelled benign and malicious windows

Every scenario has a `variant`:
    classic  - the textbook form the correlation rules were written for
    stealth  - altered timing, encoding or source (the unseen variant for E02)

Formats: FortiGate key=value syslog, Cisco ASA / IOS syslog, Windows events
as JSON (as shipped by a log agent), Linux auth.log and auditd lines.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

DOMAIN = "mdb.lab"
HOSTS = {"dc01": "10.20.0.10", "fs01": "10.20.0.20", "db01": "10.20.20.10", "web01": "10.20.10.10",
         "app-batch01": "10.20.20.30", "ws-fin-07": "10.20.30.107", "ws-hr-03": "10.20.30.203",
         "backup01": "10.20.20.50", "dns01": "10.20.0.53"}
USERS = ["fin.analyst01", "fin.analyst02", "fin.manager01", "hr.officer01", "hr.officer02", "cs.agent01",
         "cs.agent02", "dev.lead01", "dba.ops01", "it.admin01"]
SERVICES = ["MSSQLSvc/db01.mdb.lab:1433", "backup/backup01.mdb.lab", "HTTP/web01.mdb.lab", "cifs/fs01.mdb.lab",
            "HTTP/intranet.mdb.lab", "MSSQLSvc/report01.mdb.lab:1433", "ldap/dc01.mdb.lab", "exchangeMDB/mail01.mdb.lab"]
BENIGN_DOMAINS = ["update.vendor-cdn.test", "mail.mdb.lab", "intranet.mdb.lab", "time.pool.test", "portal.partner.test",
                  "api.payments.test", "docs.office-suite.test", "static.news-site.test"]
GATEWAY = "10.20.255.254"
WORKSTATIONS = [HOSTS["ws-fin-07"], HOSTS["ws-hr-03"]] + [f"10.20.30.{n}" for n in range(11, 41)]


class LogSim:
    def __init__(self, seed: int | None = None, run_id: str | None = None, stage: str = "post-exploit") -> None:
        self.rng = random.Random(seed)
        self.run_id, self.stage = run_id, stage
        self.out: list[tuple[datetime, str, str]] = []      # (time, source_type, raw line)
        self.seq = 5000

    # ------------------------------------------------------------ plumbing
    def _tag(self) -> str:
        return f' exercise_run_id="{self.run_id}" attack_stage="{self.stage}"' if self.run_id else ""

    def emit(self, ts: datetime, source: str, line: str) -> None:
        self.out.append((ts, source, line))

    def lines(self) -> list[tuple[str, str]]:
        return [(src, line) for _ts, src, line in sorted(self.out, key=lambda x: x[0])]

    # -------------------------------------------------------- raw formats
    def win(self, ts: datetime, event_id: int, computer: str, data: dict, channel: str = "Security") -> None:
        provider = "Microsoft-Windows-Sysmon" if channel.startswith("Microsoft-Windows-Sysmon") else "Microsoft-Windows-Security-Auditing"
        doc = {"@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z",
               "winlog": {"event_id": event_id, "channel": channel, "provider_name": provider,
                          "computer_name": f"{computer}.{DOMAIN}", "record_id": self._next(), "event_data": data}}
        if self.run_id:
            doc["labels"] = {"exercise_run_id": self.run_id, "attack_stage": self.stage}
        self.emit(ts, "windows", json.dumps(doc, separators=(",", ":")))

    def _next(self) -> int:
        self.seq += 1
        return self.seq

    def fortigate_dns(self, ts: datetime, src_ip: str, qname: str, qtype: str = "A") -> None:
        self.emit(ts, "fortigate", (
            f'<190>date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="fw-edge01" devid="FGT60FTK2209ABCD" '
            f'eventtime={int(ts.timestamp() * 1000)} tz="+0000" logid="1501054802" type="dns" subtype="dns-query" '
            f'level="information" srcip={src_ip} srcport={self.rng.randint(1025, 65000)} dstip=10.20.0.53 dstport=53 '
            f'qname="{qname}" qtype="{qtype}" qclass="IN" action="pass"{self._tag()}'))

    def fortigate_traffic(self, ts: datetime, src_ip: str, dst_ip: str, dst_port: int, action: str = "accept",
                          sent: int = 600, rcvd: int = 2400) -> None:
        self.emit(ts, "fortigate", (
            f'<189>date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="fw-edge01" devid="FGT60FTK2209ABCD" '
            f'eventtime={int(ts.timestamp() * 1000)} tz="+0000" logid="0000000013" type="traffic" subtype="forward" '
            f'level="notice" srcip={src_ip} srcport={self.rng.randint(1025, 65000)} dstip={dst_ip} dstport={dst_port} '
            f'sessionid={self._next()} proto=6 action="{action}" service="tcp/{dst_port}" sentbyte={sent} rcvdbyte={rcvd}{self._tag()}'))

    def asa(self, ts: datetime, msg_id: str, severity: int, text: str) -> None:
        self.emit(ts, "cisco", f"<{160 + severity}>{ts:%b %d %Y %H:%M:%S} asa-core01 : %ASA-{severity}-{msg_id}: {text}{self._tag()}")

    def asa_conn(self, ts: datetime, src_ip: str, dst_ip: str, dst_port: int, outbound: bool = False) -> None:
        direction, a, b = ("outbound", "inside", "outside") if outbound else ("inbound", "inside", "inside")
        sport = self.rng.randint(1025, 65000)
        self.asa(ts, "302013", 6, f"Built {direction} TCP connection {self._next()} for {a}:{src_ip}/{sport} ({src_ip}/{sport}) "
                                  f"to {b}:{dst_ip}/{dst_port} ({dst_ip}/{dst_port})")

    def switch_dai(self, ts: datetime, mac: str, claimed_ip: str, port: str = "Gi1/0/14", vlan: int = 30) -> None:
        self.emit(ts, "cisco", (
            f"<188>{ts:%b %d %H:%M:%S} sw-access01 {self._next()}: %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on {port}, "
            f"vlan {vlan}.([{mac}/{claimed_ip}/0000.0000.0000/10.20.30.107/{ts:%H:%M:%S} UTC {ts:%a %b %d %Y}]){self._tag()}"))

    def linux(self, ts: datetime, host: str, proc: str, message: str) -> None:
        self.emit(ts, "linux", f"{ts:%b %d %H:%M:%S} {host} {proc}[{self.rng.randint(300, 30000)}]: {message}{self._tag()}")

    def auditd(self, ts: datetime, host: str, key: str, comm: str, exe: str, uid: int, extra: str = "") -> None:
        self.emit(ts, "linux", (
            f"node={host} type=SYSCALL msg=audit({ts.timestamp():.3f}:{self._next()}): arch=c000003e syscall=257 success=yes "
            f"exit=3 ppid={self.rng.randint(1, 900)} pid={self.rng.randint(1000, 30000)} auid=1001 uid={uid} "
            f'comm="{comm}" exe="{exe}" key="{key}"{(" " + extra) if extra else ""}{self._tag()}'))

    # ============================================================ benign
    def benign_office_user(self, t0: datetime, span: float = 55) -> str:
        user, ip = self.rng.choice(USERS), self.rng.choice(WORKSTATIONS)
        ws = next((h for h, addr in HOSTS.items() if addr == ip), "ws-" + ip.split(".")[-1])
        at = lambda: t0 + timedelta(seconds=self.rng.uniform(0, span))
        if self.rng.random() < 0.6:
            self.win(at(), 4624, "dc01", {"TargetUserName": user, "IpAddress": ip, "LogonType": 2 if self.rng.random() < 0.5 else 3,
                                         "WorkstationName": ws.upper()})
        if self.rng.random() < 0.25:                     # the odd mistyped password
            for _ in range(self.rng.randint(1, 2)):
                self.win(at(), 4625, "dc01", {"TargetUserName": user, "IpAddress": ip, "LogonType": 2, "Status": "0xC000006D"})
        for _ in range(self.rng.randint(0, 3)):
            self.win(at(), 4769, "dc01", {"TargetUserName": f"{user}@{DOMAIN.upper()}", "ServiceName": self.rng.choice(SERVICES[:5]).split("/")[0] + "$",
                                         "TicketEncryptionType": "0x12", "IpAddress": ip, "Status": "0x0"})
        for _ in range(self.rng.randint(1, 6)):
            self.fortigate_dns(at(), ip, self.rng.choice(BENIGN_DOMAINS))
        for _ in range(self.rng.randint(0, 3)):
            self.win(at(), 4688, ws if ws in HOSTS else "ws-fin-07", {"SubjectUserName": user, "NewProcessName": self.rng.choice([
                r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", r"C:\Windows\explorer.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Windows\System32\notepad.exe"]),
                "CommandLine": "", "ParentProcessName": r"C:\Windows\explorer.exe"})
        return ip

    def benign_typo_burst(self, t0: datetime) -> str:
        """One person locked out after a password change: many failures, ONE username."""
        user, ip = self.rng.choice(USERS), self.rng.choice(WORKSTATIONS)
        for i in range(self.rng.randint(4, 8)):
            self.win(t0 + timedelta(seconds=i * self.rng.uniform(2, 6)), 4625, "dc01",
                     {"TargetUserName": user, "IpAddress": ip, "LogonType": 2, "Status": "0xC000006A"})
        self.win(t0 + timedelta(seconds=50), 4624, "dc01", {"TargetUserName": user, "IpAddress": ip, "LogonType": 2})
        return ip

    def benign_backup_fanout(self, t0: datetime) -> str:
        """The backup server legitimately logs on to several servers in a row."""
        ip = HOSTS["backup01"]
        for i, host in enumerate(self.rng.sample(["fs01", "db01", "web01", "app-batch01", "dc01"], self.rng.randint(3, 5))):
            ts = t0 + timedelta(seconds=i * self.rng.uniform(4, 10))
            self.win(ts, 4624, host, {"TargetUserName": "svc_backup", "IpAddress": ip, "LogonType": 3})
            self.asa_conn(ts, ip, HOSTS[host], 445)
        self.win(t0 + timedelta(seconds=2), 4769, "dc01", {"TargetUserName": f"svc_backup@{DOMAIN.upper()}", "ServiceName": "cifs$",
                                                          "TicketEncryptionType": "0x12", "IpAddress": ip, "Status": "0x0"})
        return ip

    def benign_cdn_dns(self, t0: datetime) -> str:
        """Software updater resolving hashed CDN names: long-ish labels, modest volume."""
        ip = self.rng.choice(WORKSTATIONS + [HOSTS["app-batch01"]])
        for _ in range(self.rng.randint(6, 16)):
            label = "".join(self.rng.choice("abcdef0123456789") for _ in range(self.rng.randint(10, 18)))
            self.fortigate_dns(t0 + timedelta(seconds=self.rng.uniform(0, 55)), ip, f"{label}.dl.vendor-cdn.test")
        return ip

    def benign_admin_linux(self, t0: datetime) -> str:
        host = self.rng.choice(["web01", "app-batch01"])
        self.linux(t0, host, "sshd", f"Accepted publickey for it.admin01 from {HOSTS['ws-fin-07']} port {self.rng.randint(40000, 60000)} ssh2")
        self.linux(t0 + timedelta(seconds=8), host, "sudo", "it.admin01 : TTY=pts/0 ; PWD=/home/it.admin01 ; USER=root ; COMMAND=/usr/bin/systemctl status nginx")
        if self.rng.random() < 0.4:
            self.linux(t0 + timedelta(seconds=20), host, "CRON", "(root) CMD (/usr/local/bin/rotate-logs.sh)")
        return host

    def benign_web_visitor(self, t0: datetime, host_ip: str = "10.20.10.11") -> str:
        ip = f"198.51.100.{self.rng.randint(2, 250)}"
        for _ in range(self.rng.randint(3, 14)):
            ts = t0 + timedelta(seconds=self.rng.uniform(0, 55))
            path = self.rng.choice(["/", "/search?q=reader", "/product?id=3", "/track?ref=MD-1001", "/login", "/static/app.js",
                                    "/product?id=5", "/search?q=terminal+roll"])
            status = 404 if self.rng.random() < 0.04 else 200
            self.emit(ts, "nginx", f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} {self.rng.randint(300, 4000)} "-" "Mozilla/5.0" host=web01')
            self.fortigate_traffic(ts, ip, host_ip, 443)
        return ip

    def benign_scanner(self, t0: datetime) -> str:
        """The authorised internal vulnerability scanner: noisy 404s, labelled BENIGN on purpose (a hard case)."""
        ip = "10.20.40.99"
        for i in range(self.rng.randint(15, 30)):
            ts = t0 + timedelta(seconds=i * 1.7)
            path = self.rng.choice(["/admin", "/.git/config", "/backup.zip", "/phpinfo.php", "/server-status", "/wp-login.php"])
            self.emit(ts, "nginx", f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" 404 180 "-" "AuthorisedScanner/3" host=web01')
        return ip

    # ========================================================= malicious
    def kerberoasting(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1558.003: request service tickets for many SPNs, then crack them offline."""
        src = HOSTS["ws-fin-07"]
        count = max(3, int(self.rng.randint(8, 16) * intensity))
        gap, etype = (self.rng.uniform(0.5, 3.0), "0x17") if variant == "classic" else (self.rng.uniform(35, 70), "0x12")
        for i in range(count):
            self.win(t0 + timedelta(seconds=i * gap), 4769, "dc01", {
                "TargetUserName": f"fin.analyst02@{DOMAIN.upper()}", "ServiceName": self.rng.choice(SERVICES).split("/")[0] + f"{i % 7}",
                "TicketEncryptionType": etype, "IpAddress": src, "Status": "0x0", "TicketOptions": "0x40810000"})
        return src

    def password_spraying(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1110.003: one or two passwords tried against many accounts."""
        src = "10.20.30.250"
        names = USERS + [f"user{n:02d}" for n in range(30)]
        self.rng.shuffle(names)
        count = max(6, int(self.rng.randint(14, 28) * intensity))
        gap = self.rng.uniform(0.3, 2.0) if variant == "classic" else self.rng.uniform(40, 90)
        sources = [src] if variant == "classic" else [src, "10.20.30.251", "10.20.30.252"]
        for i, user in enumerate(names[:count]):
            self.win(t0 + timedelta(seconds=i * gap), 4625, "dc01", {"TargetUserName": user, "IpAddress": sources[i % len(sources)],
                                                                     "LogonType": 3, "Status": "0xC000006D", "SubStatus": "0xC000006A"})
        if self.rng.random() < 0.5:
            self.win(t0 + timedelta(seconds=count * gap + 2), 4624, "dc01", {"TargetUserName": names[0], "IpAddress": src, "LogonType": 3})
        return src

    def arp_spoofing(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1557.002: an access-port device claims the gateway's IP address."""
        mac = "0050.56%02x.%04x" % (self.rng.randint(0, 255), self.rng.randint(0, 65535))
        count = max(2, int(self.rng.randint(4, 10) * intensity))
        gap = 2.0 if variant == "classic" else 45.0
        for i in range(count):
            self.switch_dai(t0 + timedelta(seconds=i * gap), mac, GATEWAY)
        return mac

    def dns_tunneling(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1071.004: data smuggled out inside DNS query names."""
        src = HOSTS["app-batch01"]
        count = max(8, int(self.rng.randint(40, 90) * intensity))
        if variant == "classic":
            alphabet, length, gap, qtype = "abcdefghijklmnopqrstuvwxyz0123456789", (38, 60), 0.6, "TXT"
        else:                                     # dictionary-word encoding, slower: lower entropy per label
            alphabet, length, gap, qtype = None, (3, 5), 9.0, "A"
        words = ["alpha", "bravo", "delta", "ember", "frost", "grove", "haven", "ivory", "jolly", "karma", "lemon", "mango"]
        for i in range(count):
            if alphabet:
                label = "".join(self.rng.choice(alphabet) for _ in range(self.rng.randint(*length)))
            else:
                label = "-".join(self.rng.choice(words) for _ in range(self.rng.randint(*length)))
            self.fortigate_dns(t0 + timedelta(seconds=i * gap), src, f"{label}.t.sync-telemetry.test", qtype)
        return src

    def lateral_movement(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1021.002: one host logs on to many others over SMB in quick succession."""
        src = HOSTS["ws-fin-07"]
        targets = self.rng.sample(["fs01", "db01", "web01", "app-batch01", "dc01", "backup01"], max(3, int(6 * min(intensity, 1))))
        gap = self.rng.uniform(1, 4) if variant == "classic" else self.rng.uniform(50, 90)
        for i, host in enumerate(targets):
            ts = t0 + timedelta(seconds=i * gap)
            self.win(ts, 4624, host, {"TargetUserName": "fin.analyst02", "IpAddress": src, "LogonType": 3, "AuthenticationPackageName": "NTLM"})
            self.asa_conn(ts, src, HOSTS[host], 445)
        return src

    def linux_privesc_persistence(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1548.003 -> T1053.003 -> T1059.004: sudo abuse, cron persistence, outbound shell."""
        host, user = "app-batch01", "dev.lead01"
        c2 = "203.0.113.9"
        port = 4444 if variant == "classic" else 443
        self.linux(t0, host, "sshd", f"Accepted password for {user} from {HOSTS['ws-fin-07']} port {self.rng.randint(40000, 60000)} ssh2")
        shell = "/bin/bash" if variant == "classic" else "/usr/bin/python3 -c import pty;pty.spawn('/bin/sh')"
        self.linux(t0 + timedelta(seconds=6), host, "sudo", f"{user} : TTY=pts/1 ; PWD=/home/{user} ; USER=root ; COMMAND={shell}")
        persist = ("cron_persist", "tee", "/usr/bin/tee", 'path="/etc/cron.d/backup-sync"') if variant == "classic" else \
                  ("systemd_persist", "cp", "/usr/bin/cp", 'path="/etc/systemd/system/sync-agent.service"')
        self.auditd(t0 + timedelta(seconds=18), host, persist[0], persist[1], persist[2], 0, persist[3])
        self.auditd(t0 + timedelta(seconds=26), host, "outbound_conn", "bash" if variant == "classic" else "python3",
                    "/usr/bin/bash" if variant == "classic" else "/usr/bin/python3", 0, f"daddr={c2} dport={port}")
        self.asa_conn(t0 + timedelta(seconds=26), HOSTS[host], c2, port, outbound=True)
        return host

    def wmi_persistence(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1546.003 (+ T1059.001): a WMI event subscription that re-launches a payload."""
        host, user = "ws-hr-03", "hr.officer02"
        ch = "Microsoft-Windows-Sysmon/Operational"
        cmd = ("powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA" if variant == "classic"
               else "mshta.exe vbscript:Execute(\"CreateObject(\"\"Wscript.Shell\"\").Run \"\"cmd /c sync.cmd\"\"\")")
        self.win(t0, 4688, host, {"SubjectUserName": user, "NewProcessName": r"C:\Windows\System32\wbem\WMIC.exe" if variant == "classic" else r"C:\Windows\System32\mshta.exe",
                                  "CommandLine": cmd, "ParentProcessName": r"C:\Windows\System32\cmd.exe"})
        if variant == "classic":
            self.win(t0 + timedelta(seconds=3), 19, host, {"EventType": "WmiFilterEvent", "User": user, "Name": "SyncFilter",
                                                           "Query": "SELECT * FROM __InstanceModificationEvent WITHIN 60"}, ch)
            self.win(t0 + timedelta(seconds=4), 20, host, {"EventType": "WmiConsumerEvent", "User": user, "Name": "SyncConsumer", "Destination": cmd[:60]}, ch)
            self.win(t0 + timedelta(seconds=5), 21, host, {"EventType": "WmiBindingEvent", "User": user, "Consumer": "SyncConsumer", "Filter": "SyncFilter"}, ch)
        else:
            self.win(t0 + timedelta(seconds=4), 13, host, {"EventType": "SetValue", "User": user, "Image": r"C:\Windows\System32\reg.exe",
                                                           "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SyncAgent",
                                                           "Details": r"C:\Users\Public\sync.cmd"}, ch)
        return host

    def web_attack(self, t0: datetime, variant: str = "classic", intensity: float = 1.0) -> str:
        """T1190: injection probing against the payments portal (used for training; live traffic comes from Red)."""
        ip = f"203.0.113.{self.rng.randint(20, 200)}"
        plain = ["/search?q=%3Cscript%3Efetch(1)%3C/script%3E", "/product?id=0%20UNION%20SELECT%201,2,3,4,5", "/product?id=1'",
                 "/api/stock?sku=zz'%20UNION%20SELECT%20sleep(350)--", "/preview?url=http://127.0.0.1:8439/x/ab12",
                 "/track?ref=';fetch('//x')//", "/search?q=reader%25'%20AND%201=1%20AND%20'%25'='", "/debug/config"]
        evasive = ["/search?q=%3Cdetails%20open%20ontoggle=window['fe'%2B'tch'](1)%3E", "/product?id=0/**/UNION/**/SELECT/**/1,2,3,4,5",
                   "/api/stock?sku=zz'/**/UNION/**/SELECT/**/sleep%20(350)", "/legacy/search?q=reader%25'%20AND%202%3E1%20AND%20'%25'='",
                   "/track?ref=';%5Cu0066etch('//x')//", "/go?next=%252Finternal"]
        pool = plain if variant == "classic" else evasive
        count = max(4, int(self.rng.randint(12, 40) * intensity))
        gap = self.rng.uniform(0.05, 0.6) if variant == "classic" else self.rng.uniform(4, 9)
        for i in range(count):
            ts = t0 + timedelta(seconds=i * gap)
            path = self.rng.choice(pool) if self.rng.random() < 0.75 else self.rng.choice(["/", "/login", "/product?id=2"])
            status = self.rng.choice([200, 200, 500, 404, 403])
            self.emit(ts, "nginx", f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} {self.rng.randint(150, 3000)} "-" "python-client/1" host=web01{self._tag()}')
            self.fortigate_traffic(ts, ip, "10.20.10.11", 443)
        return ip


SCENARIOS = {
    "kerberoasting": {"technique": "T1558.003", "platform": "windows", "title": "Kerberoasting"},
    "password_spraying": {"technique": "T1110.003", "platform": "windows", "title": "Password spraying"},
    "arp_spoofing": {"technique": "T1557.002", "platform": "network", "title": "ARP spoofing"},
    "dns_tunneling": {"technique": "T1071.004", "platform": "network", "title": "DNS tunnelling"},
    "lateral_movement": {"technique": "T1021.002", "platform": "windows", "title": "Lateral movement over SMB"},
    "linux_privesc_persistence": {"technique": "T1053.003", "platform": "linux", "title": "Linux sudo abuse and cron persistence"},
    "wmi_persistence": {"technique": "T1546.003", "platform": "windows", "title": "WMI event-subscription persistence"},
    "web_attack": {"technique": "T1190", "platform": "web", "title": "Web application attack"},
}
BENIGN = ["benign_office_user", "benign_office_user", "benign_office_user", "benign_typo_burst", "benign_backup_fanout",
          "benign_cdn_dns", "benign_admin_linux", "benign_web_visitor", "benign_web_visitor", "benign_scanner"]
BENIGN_PLATFORM = {"benign_office_user": "windows", "benign_typo_burst": "windows", "benign_backup_fanout": "windows",
                   "benign_cdn_dns": "network", "benign_admin_linux": "linux", "benign_web_visitor": "web", "benign_scanner": "web"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
