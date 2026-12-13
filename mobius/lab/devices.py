"""Simulated security devices: the things the Blue Team's SOAR talks to.

Each simulator speaks its vendor's real management dialect closely enough
that the SOAR drivers (mobius/blue/soar.py) build realistic calls:

  /fortigate/api/v2/...   FortiOS REST API (address objects, address groups, WAF)
  /cisco/cli              Cisco ASA command lines (shun, access-list)
  /host/{name}/exec       a host agent running iptables / PowerShell firewall commands
  /ad/exec                Active Directory PowerShell (Disable-ADAccount ...)

What makes this more than a mock: every accepted command changes the shared
Perimeter state, and the Perimeter really enforces it on the next request.
Block an IP here and the Red agent's next request is refused.
"""
from __future__ import annotations

import hashlib
import hmac
import re

from .base import LabApp, Req, Resp, as_json

BLOCK_GROUP = "Mobius_Blocklist"


def device_key(secret: bytes) -> str:
    """Management API key, derived from the platform secret so separate containers agree on it."""
    return hmac.new(secret, b"lab-device-management", hashlib.sha256).hexdigest()[:40]


class DevicesApp(LabApp):
    name = "devices"
    asset_host = "fw-edge01"
    server_host = "fw-edge01"
    asset_ip = "10.20.255.1"
    brand = "Device management"
    log_requests = False

    def __init__(self, runtime, port: int) -> None:
        super().__init__(runtime, port)
        self.key = device_key(runtime.settings.secret)
        self.addresses: dict[str, str] = {}          # FortiGate address objects: name -> ip

    def dispatch(self, req: Req) -> Resp:
        if req.path == "/state" and req.method == "GET":
            return as_json(self.perimeter.state())
        if req.headers.get("authorization") != f"Bearer {self.key}":
            return as_json({"error": "management API key required"}, 401)
        by = req.headers.get("x-mobius-actor", "soar")
        body = req.json if isinstance(req.json, dict) else {}
        p = self.perimeter

        # ---------------------------------------------------- FortiGate REST
        if req.path == "/fortigate/api/v2/cmdb/firewall/address" and req.method == "POST":
            name, subnet = body.get("name", ""), body.get("subnet", "")
            ip = subnet.split()[0].split("/")[0]
            if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                return as_json({"status": "error", "http_status": 400, "error": "invalid subnet"}, 400)
            self.addresses[name] = ip
            p.record_command("fw-edge01", f"POST firewall/address name={name} subnet={subnet}", by, "address object created")
            return as_json({"status": "success", "http_status": 200, "mkey": name})
        m = re.match(rf"^/fortigate/api/v2/cmdb/firewall/addrgrp/{BLOCK_GROUP}/member(?:/(.+))?$", req.path)
        if m:
            name = m.group(1) or body.get("name", "")
            ip = self.addresses.get(name)
            if not ip:
                return as_json({"status": "error", "http_status": 404, "error": "unknown address object"}, 404)
            if req.method == "POST":
                with p.lock:
                    p.blocked_ips[ip] = {"device": "fw-edge01", "by": by, "object": name}
                p.record_command("fw-edge01", f"POST firewall/addrgrp/{BLOCK_GROUP}/member name={name}", by, f"{ip} denied at the edge")
                return as_json({"status": "success", "http_status": 200})
            if req.method == "DELETE":
                with p.lock:
                    p.blocked_ips.pop(ip, None)
                p.record_command("fw-edge01", f"DELETE firewall/addrgrp/{BLOCK_GROUP}/member/{name}", by, f"{ip} unblocked")
                return as_json({"status": "success", "http_status": 200})
        if req.path == "/fortigate/api/v2/cmdb/waf/signature" and req.method == "POST":
            try:
                re.compile(body["pattern"])
                p.add_patch(body["id"], body["path"], body.get("param", "*"), body["pattern"], by)
            except (KeyError, re.error) as exc:
                return as_json({"status": "error", "http_status": 400, "error": f"bad signature: {exc}"}, 400)
            p.record_command("fw-edge01", f"POST waf/signature id={body['id']} path={body['path']}", by, "virtual patch active")
            return as_json({"status": "success", "http_status": 200, "mkey": body["id"]})
        m = re.match(r"^/fortigate/api/v2/cmdb/waf/signature/(.+)$", req.path)
        if m and req.method == "DELETE":
            with p.lock:
                p.virtual_patches.pop(m.group(1), None)
            p.record_command("fw-edge01", f"DELETE waf/signature/{m.group(1)}", by, "virtual patch removed")
            return as_json({"status": "success", "http_status": 200})
        if req.path == "/fortigate/api/v2/cmdb/waf/profile" and req.method == "PUT":
            app_name, enabled = body.get("app", "shop"), bool(body.get("signatures"))
            with p.lock:
                p.waf_mode[app_name] = enabled
            p.record_command("fw-edge01", f"PUT waf/profile app={app_name} signatures={'enable' if enabled else 'disable'}", by,
                             f"WAF signatures {'on' if enabled else 'off'} for {app_name}")
            return as_json({"status": "success", "http_status": 200})

        # --------------------------------------------------------- Cisco ASA
        if req.path == "/cisco/cli" and req.method == "POST":
            results, interface = [], None
            for line in body.get("commands", []):
                port = re.match(r"^interface (\S+)$", line.strip())
                if port:
                    interface = port.group(1)
                    results.append({"command": line, "result": "ok"})
                    continue
                if line.strip() in ("shutdown", "no shutdown") and interface:
                    with p.lock:
                        if line.strip() == "shutdown":
                            p.isolated_hosts[f"port:{interface}"] = {"by": by, "command": f"interface {interface} / shutdown"}
                        else:
                            p.isolated_hosts.pop(f"port:{interface}", None)
                    effect = f"switch port {interface} {'shut down' if line.strip() == 'shutdown' else 're-enabled'}"
                    p.record_command("sw-access01", f"interface {interface} ; {line.strip()}", by, effect)
                    results.append({"command": line, "result": effect})
                    continue
                shun = re.match(r"^(no )?shun (\d{1,3}(?:\.\d{1,3}){3})$", line.strip())
                acl = re.match(r"^access-list (\S+) line 1 extended deny ip host (\d{1,3}(?:\.\d{1,3}){3}) any$", line.strip())
                if shun:
                    with p.lock:
                        if shun.group(1):
                            p.blocked_ips.pop(shun.group(2), None)
                        else:
                            p.blocked_ips[shun.group(2)] = {"device": "asa-core01", "by": by, "object": "shun"}
                    effect = f"{shun.group(2)} {'unshunned' if shun.group(1) else 'shunned'}"
                elif acl:
                    with p.lock:
                        p.blocked_ips[acl.group(2)] = {"device": "asa-core01", "by": by, "object": acl.group(1)}
                    effect = f"{acl.group(2)} denied by {acl.group(1)}"
                elif line.strip() in ("configure terminal", "end", "write memory"):
                    effect = "ok"
                else:
                    results.append({"command": line, "result": "% Invalid input detected"})
                    continue
                p.record_command("asa-core01", line, by, effect)
                results.append({"command": line, "result": effect})
            return as_json({"results": results})

        # ----------------------------------------------- host agents and AD
        m = re.match(r"^/host/([\w.-]+)/exec$", req.path)
        if m and req.method == "POST":
            host, command = m.group(1), body.get("command", "")
            if re.search(r"iptables -P INPUT DROP|Set-NetFirewallProfile .*-DefaultInboundAction Block", command):
                with p.lock:
                    p.isolated_hosts[host] = {"by": by, "command": command}
                effect = f"{host} isolated from the network"
            elif re.search(r"iptables -P INPUT ACCEPT|-DefaultInboundAction Allow", command):
                with p.lock:
                    p.isolated_hosts.pop(host, None)
                effect = f"{host} released from isolation"
            elif re.search(r"iptables -I INPUT -s (\S+) -j DROP|New-NetFirewallRule .*-RemoteAddress (\S+) .*-Action Block", command):
                ip = next(g for g in re.search(r"-s (\S+) -j DROP|-RemoteAddress (\S+) ", command).groups() if g)
                with p.lock:
                    p.blocked_ips[ip] = {"device": host, "by": by, "object": "host-firewall"}
                effect = f"{ip} dropped on {host}"
            elif re.search(r"^(kill -9 \d+|Stop-Process -Id \d+ -Force)$", command):
                effect = "process terminated"
            else:
                return as_json({"error": "command not recognised by the host agent", "command": command}, 400)
            p.record_command(host, command, by, effect)
            return as_json({"host": host, "exit_code": 0, "effect": effect})
        if req.path == "/ad/exec" and req.method == "POST":
            command = body.get("command", "")
            m = re.match(r"^(Disable|Enable)-ADAccount -Identity (\S+)$", command)
            if not m:
                return as_json({"error": "command not recognised"}, 400)
            with p.lock:
                if m.group(1) == "Disable":
                    p.disabled_users[m.group(2)] = {"by": by}
                else:
                    p.disabled_users.pop(m.group(2), None)
            p.record_command("dc01", command, by, f"account {m.group(2)} {m.group(1).lower()}d")
            return as_json({"exit_code": 0, "effect": f"{m.group(2)} {m.group(1).lower()}d"})
        if req.path == "/reset" and req.method == "POST":
            p.reset()
            self.addresses.clear()
            return as_json({"reset": True})
        return as_json({"error": "unknown management endpoint"}, 404)
