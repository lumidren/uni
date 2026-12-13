"""Vendor-neutral SOAR with safe automation (M07-01, M07-02, M07-03, OQ-03).

Three layers, each with one job:

  1. INTENT    what the analyst means, in plain words:
               block_ip, isolate_host, disable_user, shut_port, virtual_patch
  2. DRIVER    how one vendor does it. Each driver turns an intent into that
               vendor's real management call (FortiOS REST, Cisco CLI,
               iptables, PowerShell, Active Directory cmdlets).
  3. GUARD     whether it may run at all, and whether a human must approve.

Adding a new firewall vendor means writing one Driver class. Playbooks and
the decision logic do not change, because they only speak in intents.

The decision for every proposed action, in this order:
  a. protected infrastructure?            -> REFUSED (never, even if approved)
  b. detector uncertain (drift)?          -> ESCALATE to a human, no action
  c. too many automatic actions lately?   -> human approval (blast-radius limit)
  d. asset tier 1 or 2?                   -> human approval, XAI rationale shown
  e. confidence below the threshold?      -> human approval
  f. otherwise (tier 3/4, confident)      -> automatic
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request

from ..core.ids import new_id, now_utc
from ..lab.devices import BLOCK_GROUP, device_key
from ..red.allowlist import TargetNotAllowed, resolve_allowed

IMPACT = {"block_ip": "low", "virtual_patch": "low", "disable_user": "medium", "shut_port": "medium", "isolate_host": "high"}
UNDO = {"block_ip": "unblock_ip", "isolate_host": "release_host", "disable_user": "enable_user", "virtual_patch": "remove_patch"}
PROTECTED_ACCOUNTS = {"administrator", "krbtgt", "svc_sql", "svc_backup", "svc_web"}
MAX_AUTO_PER_10_MIN = 6


def is_internal(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.") or bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip))


# ------------------------------------------------------------------ drivers
class Driver:
    name = "driver"
    vendor = ""
    intents: tuple = ()

    def calls(self, intent: str, target: str, ctx: dict) -> list[dict]:
        raise NotImplementedError


class FortiGateDriver(Driver):
    name, vendor = "FortiGate REST API (FortiOS)", "fortinet"
    intents = ("block_ip", "unblock_ip", "virtual_patch", "remove_patch")

    def calls(self, intent, target, ctx):
        obj = "mobius_block_" + target.replace(".", "_")
        if intent == "block_ip":
            return [{"method": "POST", "path": "/fortigate/api/v2/cmdb/firewall/address", "body": {"name": obj, "subnet": f"{target} 255.255.255.255"},
                     "display": f"POST /api/v2/cmdb/firewall/address  {{\"name\":\"{obj}\",\"subnet\":\"{target}/32\"}}"},
                    {"method": "POST", "path": f"/fortigate/api/v2/cmdb/firewall/addrgrp/{BLOCK_GROUP}/member", "body": {"name": obj},
                     "display": f"POST /api/v2/cmdb/firewall/addrgrp/{BLOCK_GROUP}/member  {{\"name\":\"{obj}\"}}"}]
        if intent == "unblock_ip":
            return [{"method": "DELETE", "path": f"/fortigate/api/v2/cmdb/firewall/addrgrp/{BLOCK_GROUP}/member/{obj}", "body": None,
                     "display": f"DELETE /api/v2/cmdb/firewall/addrgrp/{BLOCK_GROUP}/member/{obj}"}]
        if intent == "virtual_patch":
            sig = ctx["signature"]
            return [{"method": "POST", "path": "/fortigate/api/v2/cmdb/waf/signature", "body": sig,
                     "display": f"POST /api/v2/cmdb/waf/signature  {json.dumps(sig)}"}]
        return [{"method": "DELETE", "path": f"/fortigate/api/v2/cmdb/waf/signature/{target}", "body": None,
                 "display": f"DELETE /api/v2/cmdb/waf/signature/{target}"}]


class CiscoDriver(Driver):
    name, vendor = "Cisco ASA / IOS command line", "cisco"
    intents = ("block_ip", "unblock_ip", "shut_port")

    def calls(self, intent, target, ctx):
        if intent == "block_ip":
            lines = ["configure terminal", f"shun {target}", f"access-list OUTSIDE_IN line 1 extended deny ip host {target} any", "end", "write memory"]
        elif intent == "unblock_ip":
            lines = ["configure terminal", f"no shun {target}", "end"]
        else:
            lines = ["configure terminal", f"interface {target}", "shutdown", "end"]
        return [{"method": "POST", "path": "/cisco/cli", "body": {"commands": lines}, "display": "\n".join(lines)}]


class LinuxHostDriver(Driver):
    name, vendor = "Linux host agent (iptables)", "linux"
    intents = ("isolate_host", "release_host")

    def calls(self, intent, target, ctx):
        cmd = "iptables -P INPUT DROP" if intent == "isolate_host" else "iptables -P INPUT ACCEPT"
        return [{"method": "POST", "path": f"/host/{target}/exec", "body": {"command": cmd}, "display": f"{target}$ {cmd}"}]


class WindowsHostDriver(Driver):
    name, vendor = "Windows host agent (PowerShell firewall)", "microsoft"
    intents = ("isolate_host", "release_host")

    def calls(self, intent, target, ctx):
        action = "Block" if intent == "isolate_host" else "Allow"
        cmd = f"Set-NetFirewallProfile -All -DefaultInboundAction {action} -DefaultOutboundAction {action}"
        return [{"method": "POST", "path": f"/host/{target}/exec", "body": {"command": cmd}, "display": f"PS {target}> {cmd}"}]


class ActiveDirectoryDriver(Driver):
    name, vendor = "Active Directory (PowerShell)", "microsoft"
    intents = ("disable_user", "enable_user")

    def calls(self, intent, target, ctx):
        cmd = f"{'Disable' if intent == 'disable_user' else 'Enable'}-ADAccount -Identity {target}"
        return [{"method": "POST", "path": "/ad/exec", "body": {"command": cmd}, "display": f"PS dc01> {cmd}"}]


DRIVERS = [FortiGateDriver(), CiscoDriver(), LinuxHostDriver(), WindowsHostDriver(), ActiveDirectoryDriver()]


# -------------------------------------------------------------------- engine
class Soar:
    def __init__(self, blue) -> None:
        self.blue, self.app, self.store, self.settings = blue, blue.app, blue.app.store, blue.app.settings
        self._auto_times: list[float] = []

    # -- which driver ---------------------------------------------------------
    def pick_driver(self, intent: str, target: str) -> Driver:
        if intent in ("block_ip", "unblock_ip"):
            return DRIVERS[1] if is_internal(target) else DRIVERS[0]     # internal -> core ASA, external -> edge FortiGate
        if intent in ("isolate_host", "release_host"):
            asset = self.blue.asset_by_host(target) or {}
            return DRIVERS[3] if asset.get("asset_type", "").startswith("windows") else DRIVERS[2]
        return next(d for d in DRIVERS if intent in d.intents)

    # -- guardrails (M07-03) ----------------------------------------------------
    def protected(self) -> dict:
        assets = [a for a in self.blue.assets if a.get("protected_infrastructure")]
        return {"hosts": sorted(a["hostname"] for a in assets),
                "ips": sorted({a["ip"] for a in assets if a.get("ip")} | set(self.app.company.get("protected_ips", []))),
                "accounts": sorted(PROTECTED_ACCOUNTS)}

    def guardrail(self, intent: str, target: str) -> str | None:
        p = self.protected()
        if intent == "isolate_host" and target in p["hosts"]:
            return f"{target} is protected infrastructure. Isolating it would cut a service every other system depends on."
        if intent == "block_ip" and target in p["ips"]:
            owner = next((a["hostname"] for a in self.blue.assets if a.get("ip") == target), "a gateway")
            return (f"{target} belongs to protected infrastructure ({owner}). Blocking it would be a self-inflicted outage; "
                    "the source address may also be spoofed to provoke exactly that.")
        if intent == "disable_user" and target.lower() in p["accounts"]:
            return f"account '{target}' is a protected service or break-glass account."
        return None

    # -- decision (M07-02) ------------------------------------------------------
    def decide(self, action: dict, incident: dict) -> dict:
        refusal = self.guardrail(action["intent"], action["target"])
        if refusal:
            return {"decision": "blocked", "reason": refusal}
        if incident["xai"].get("uncertain"):
            return {"decision": "escalate", "reason": "the detector is uncertain about this activity (possible unseen variant), "
                                                      "so no automatic action is allowed: " + "; ".join(incident["xai"].get("uncertain_reasons", []))}
        now = time.time()
        self._auto_times = [t for t in self._auto_times if now - t < 600]
        if len(self._auto_times) >= MAX_AUTO_PER_10_MIN:
            return {"decision": "needs_approval", "reason": f"blast-radius limit: {MAX_AUTO_PER_10_MIN} automatic actions already ran in the last 10 minutes"}
        tier = action["target_tier"]
        threshold = self.store.setting("auto_contain_confidence", self.settings.auto_contain_confidence)
        if tier in (1, 2):
            return {"decision": "needs_approval",
                    "reason": f"the affected asset {action['target_asset']} is Tier {tier} (critical): a human must approve containment"}
        if incident["confidence"] < threshold:
            return {"decision": "needs_approval", "reason": f"confidence {incident['confidence']:.2f} is below the automation threshold {threshold:.2f}"}
        return {"decision": "auto", "reason": f"Tier {tier} asset, confidence {incident['confidence']:.2f} >= {threshold:.2f}, "
                                              f"{action['impact']}-impact action, not protected infrastructure"}

    # -- planning ---------------------------------------------------------------
    def action(self, intent: str, target: str, why: str, asset: dict | None, ctx: dict | None = None) -> dict:
        driver = self.pick_driver(intent, target)
        calls = driver.calls(intent, target, ctx or {})
        return {"action_id": new_id(), "intent": intent, "target": target, "why": why, "impact": IMPACT.get(intent, "low"),
                "driver": driver.name, "vendor": driver.vendor, "commands": [c["display"] for c in calls], "calls": calls,
                "target_asset": asset["hostname"] if asset else "external", "target_tier": asset["criticality_tier"] if asset else 4,
                "status": "proposed", "result": None, "executed_utc": None, "executed_by": None}

    def playbook(self, incident: dict) -> list[dict]:
        """Technique -> proposed containment intents. Pure data transformation; nothing runs here."""
        tech, entity, user = incident["technique"], incident["entity"], incident.get("user")
        victim = self.app.asset(incident["asset_id"])
        entity_asset = self.blue.asset_by_host(entity)
        out = []
        ip_like = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", entity))
        if tech in ("T1190", "T1110.003", "T1110", "T1071.001") and ip_like:
            out.append(self.action("block_ip", entity, "stop the source address at the firewall", victim))
        elif tech == "T1557.002":
            port = incident.get("switch_port") or "Gi1/0/14"
            out.append(self.action("shut_port", port, "disconnect the device that is forging ARP replies", self.blue.asset_by_host("sw-access01")))
        elif tech == "T1552.005":
            pass       # isolating a payment server for an SSRF symptom is worse than the attack: recommend, do not act
        elif entity_asset:
            out.append(self.action("isolate_host", entity, "cut the compromised host off from the network", entity_asset))
        if user and tech in ("T1558.003", "T1021.002", "T1053.003", "T1548.003", "T1059.004"):
            out.append(self.action("disable_user", user, "stop further use of the compromised account", entity_asset or victim))
        return out

    # -- execution ----------------------------------------------------------------
    def _send(self, call: dict, actor: str) -> dict:
        url = self.settings.lab_url("devices") + call["path"]
        try:
            resolve_allowed(url)                                  # SOAR may only ever talk to lab devices
        except TargetNotAllowed as exc:
            return {"ok": False, "status": 0, "response": f"refused by allowlist: {exc}"}
        data = json.dumps(call["body"]).encode() if call["body"] is not None else None
        req = urllib.request.Request(url, data=data, method=call["method"], headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {device_key(self.settings.secret)}",
            "X-Mobius-Actor": actor})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {"ok": True, "status": resp.status, "response": json.loads(resp.read() or b"{}")}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": exc.code, "response": exc.read().decode("utf-8", "replace")[:200]}
        except (urllib.error.URLError, OSError) as exc:
            return {"ok": False, "status": 0, "response": f"device unreachable: {exc}"}

    def execute(self, action: dict, actor: str, automatic: bool) -> dict:
        refusal = self.guardrail(action["intent"], action["target"])       # checked again at the last moment
        if refusal:
            action.update(status="blocked_by_guardrail", result={"ok": False, "response": refusal})
            return action
        results = [self._send(call, actor) for call in action["calls"]]
        ok = all(r["ok"] for r in results)
        action.update(status="executed" if ok else "failed", result={"ok": ok, "steps": results},
                      executed_utc=now_utc(), executed_by=actor, automatic=automatic)
        if ok and automatic:
            self._auto_times.append(time.time())
        self.app.audit.record(actor, "service" if automatic else "soc_analyst", f"soar.{action['intent']}", action["target"],
                              {"driver": action["driver"], "automatic": automatic, "ok": ok})
        return action

    def undo(self, action: dict, actor: str) -> dict | None:
        intent = UNDO.get(action["intent"])
        if not intent or action["status"] != "executed":
            return None
        reverse = self.action(intent, action["target"], f"undo {action['intent']}", None)
        reverse["target_asset"], reverse["target_tier"] = action["target_asset"], action["target_tier"]
        return self.execute(reverse, actor, automatic=False)

    def device_state(self) -> dict:
        try:
            with urllib.request.urlopen(self.settings.lab_url("devices") + "/state", timeout=4) as resp:
                return json.loads(resp.read())
        except (urllib.error.URLError, OSError) as exc:
            return {"error": f"devices unreachable: {exc}"}

    def catalogue(self) -> dict:
        return {"intents": IMPACT, "drivers": [{"name": d.name, "vendor": d.vendor, "intents": list(d.intents)} for d in DRIVERS],
                "protected": self.protected(), "max_auto_actions_per_10_min": MAX_AUTO_PER_10_MIN,
                "auto_contain_confidence": self.store.setting("auto_contain_confidence", self.settings.auto_contain_confidence)}
