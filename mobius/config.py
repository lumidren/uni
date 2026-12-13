"""All Mobius settings in one place.

Every value has a safe default so `py mobius.py` works with no setup.
Environment variables (MOBIUS_*) override the defaults, which is how the
Docker containers are configured.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = Path(__file__).resolve().parent


def _env(name: str, default: str) -> str:
    return os.environ.get(f"MOBIUS_{name}", default)


def _env_int(name: str, default: int) -> int:
    return int(_env(name, str(default)))


def _env_float(name: str, default: float) -> float:
    return float(_env(name, str(default)))


@dataclass
class Settings:
    # --- where things live -------------------------------------------------
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA", str(ROOT / "data" / "runtime"))))

    # --- network -----------------------------------------------------------
    bind: str = field(default_factory=lambda: _env("BIND", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("PORT", 8418))
    # Which subsystem this process serves: all | red | blue | grc | lab
    service: str = field(default_factory=lambda: _env("SERVICE", "all"))
    # integrated = live HTTP between subsystems, standalone = mock JSON fixtures
    mode: str = field(default_factory=lambda: _env("MODE", "integrated"))

    # Peer base URLs. In the all-in-one process they all point at ourselves.
    grc_url: str = field(default_factory=lambda: _env("GRC_URL", ""))
    red_url: str = field(default_factory=lambda: _env("RED_URL", ""))
    blue_url: str = field(default_factory=lambda: _env("BLUE_URL", ""))

    # --- lab (the deliberately vulnerable targets) ---------------------------
    lab_host: str = field(default_factory=lambda: _env("LAB_HOST", "127.0.0.1"))
    lab_bind: str = field(default_factory=lambda: _env("LAB_BIND", "127.0.0.1"))
    shop_port: int = field(default_factory=lambda: _env_int("SHOP_PORT", 8431))
    chatbot_port: int = field(default_factory=lambda: _env_int("CHATBOT_PORT", 8432))
    mobile_port: int = field(default_factory=lambda: _env_int("MOBILE_PORT", 8433))
    devices_port: int = field(default_factory=lambda: _env_int("DEVICES_PORT", 8434))
    oob_port: int = field(default_factory=lambda: _env_int("OOB_PORT", 8439))
    # Host name the LAB uses to call back to Red's out-of-band listener (differs from lab_host when Red has its own container).
    oob_host: str = field(default_factory=lambda: _env("OOB_HOST", ""))
    syslog_port: int = field(default_factory=lambda: _env_int("SYSLOG_PORT", 5514))
    lab_variant: str = field(default_factory=lambda: _env("LAB_VARIANT", "alpha"))
    start_lab: bool = field(default_factory=lambda: _env("START_LAB", "1") == "1")

    # --- red team guardrails (M03-04) ----------------------------------------
    red_max_steps: int = field(default_factory=lambda: _env_int("RED_MAX_STEPS", 2500))
    red_max_rps: float = field(default_factory=lambda: _env_float("RED_MAX_RPS", 40.0))
    red_attacker_ip: str = field(default_factory=lambda: _env("RED_ATTACKER_IP", "203.0.113.66"))

    # --- blue team thresholds (M06 / M07) ------------------------------------
    detect_threshold: float = field(default_factory=lambda: _env_float("DETECT_THRESHOLD", 0.50))
    auto_contain_confidence: float = field(default_factory=lambda: _env_float("AUTO_CONTAIN_CONF", 0.85))
    drift_z_limit: float = field(default_factory=lambda: _env_float("DRIFT_Z", 6.0))

    # --- AI routing and FinOps (M08-04, E05, E06) ----------------------------
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "local"))  # local | ollama | anthropic
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://127.0.0.1:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "llama3.2"))
    anthropic_model: str = field(default_factory=lambda: _env("ANTHROPIC_MODEL", "claude-opus-5-5"))
    llm_timeout_sec: float = field(default_factory=lambda: _env_float("LLM_TIMEOUT", 8.0))
    token_budget_per_run: int = field(default_factory=lambda: _env_int("TOKEN_BUDGET_RUN", 120_000))
    token_budget_daily: int = field(default_factory=lambda: _env_int("TOKEN_BUDGET_DAY", 2_000_000))

    # --- security ------------------------------------------------------------
    demo_login: bool = field(default_factory=lambda: _env("DEMO_LOGIN", "1") == "1")
    session_hours: int = 12

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "uploads").mkdir(exist_ok=True)
        (self.data_dir / "exports").mkdir(exist_ok=True)
        me = f"http://127.0.0.1:{self.port}"
        self.oob_host = self.oob_host or self.lab_host
        self.grc_url = self.grc_url or me
        self.red_url = self.red_url or me
        self.blue_url = self.blue_url or me

    # Signing key for session tokens, signatures and service calls.
    # Generated once per data directory, or shared through MOBIUS_SECRET so
    # that three containers trust each other's tokens (the SSO simulation).
    @property
    def secret(self) -> bytes:
        env = os.environ.get("MOBIUS_SECRET")
        if env:
            return env.encode()
        key_file = self.data_dir / "secret.key"
        if not key_file.exists():
            key_file.write_text(secrets.token_hex(32))
        return key_file.read_text().strip().encode()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "mobius.db"

    def lab_url(self, app: str) -> str:
        port = {"shop": self.shop_port, "chatbot": self.chatbot_port, "mobile": self.mobile_port,
                "devices": self.devices_port, "oob": self.oob_port}[app]
        return f"http://{self.lab_host}:{port}"

    def serves(self, service: str) -> bool:
        return self.service == "all" or self.service == service
