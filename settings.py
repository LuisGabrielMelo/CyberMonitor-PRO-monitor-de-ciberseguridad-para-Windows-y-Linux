"""Configuración persistente, rutas de datos y utilidades de plataforma."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

APP_NAME = "CyberMonitor PRO"
APP_VERSION = "1.0.0"
IS_WINDOWS = sys.platform == "win32"
SEVERITIES = ("INFO", "WARNING", "HIGH", "CRITICAL")

log = logging.getLogger("cybermonitor")


def data_dir() -> Path:
    """Carpeta propia de la aplicación: es lo único que escribe (además de los informes)."""
    override = os.environ.get("CYBERMONITOR_HOME")
    if override:
        base = Path(override)
    elif IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CyberMonitorPRO"
    else:
        base = Path.home() / ".local" / "share" / "cybermonitor_pro"
    base.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        os.chmod(base, 0o700)
    return base


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0


def system_tool(name: str) -> str | None:
    """Ruta absoluta de una herramienta del sistema.

    No se usa el PATH del usuario: si la app corre como administrador, un ejecutable
    falso colocado en el PATH obtendría esos privilegios.
    """
    if IS_WINDOWS:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        path = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        return str(path) if name == "powershell" and path.exists() else None
    return shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")


def run_command(args: list[str], timeout: int = 45) -> subprocess.CompletedProcess:
    """Ejecuta una consulta local de solo lectura, sin shell y sin ventana."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, creationflags=flags)


def run_powershell(script: str, timeout: int = 60) -> str:
    exe = system_tool("powershell")
    if not exe:
        raise RuntimeError("PowerShell no está disponible")
    result = run_command([exe, "-NoProfile", "-NonInteractive", "-Command", script], timeout)
    if result.returncode != 0 and not result.stdout.strip():
        raise RuntimeError(result.stderr.strip()[:300] or "PowerShell devolvió un error")
    return result.stdout.strip().lstrip("\ufeff")


def default_rules() -> list[dict]:
    return [
        {"name": "Puerto habitual de backdoor/C2", "severity": "HIGH",
         "ports": [1337, 4444, 5555, 31337], "external_only": True},
        {"name": "IRC hacia Internet", "severity": "WARNING",
         "ports": [6667, 6697], "direction": "saliente", "external_only": True},
        {"name": "Telnet o FTP sin cifrar", "severity": "WARNING",
         "ports": [21, 23], "external_only": True},
        {"name": "Escritorio remoto desde Internet", "severity": "HIGH",
         "ports": [3389, 5900], "direction": "entrante", "external_only": True},
        {"name": "Intérprete de comandos conectado a Internet", "severity": "HIGH",
         "process": r"^(powershell|pwsh|cmd|wscript|cscript|mshta|bash|sh|nc|ncat)(\.exe)?$",
         "external_only": True},
    ]


def validate_rules(rules: object) -> list[str]:
    """Devuelve la lista de errores de un conjunto de reglas de conexión."""
    if not isinstance(rules, list):
        return ["Las reglas deben ser una lista JSON."]
    errors = []
    for i, rule in enumerate(rules, 1):
        tag = f"Regla {i}"
        if not isinstance(rule, dict):
            errors.append(f"{tag}: debe ser un objeto.")
            continue
        if not isinstance(rule.get("name"), str) or not rule["name"].strip():
            errors.append(f"{tag}: falta 'name'.")
        if rule.get("severity") not in SEVERITIES:
            errors.append(f"{tag}: 'severity' debe ser {', '.join(SEVERITIES)}.")
        if rule.get("direction", "any") not in ("any", "entrante", "saliente", "escucha"):
            errors.append(f"{tag}: 'direction' inválida.")
        ports = rule.get("ports", [])
        if not isinstance(ports, list) or any(
                not isinstance(p, int) or not 0 < p < 65536 for p in ports):
            errors.append(f"{tag}: 'ports' debe ser una lista de números 1-65535.")
        process = rule.get("process", "")
        try:
            re.compile(process)
        except (re.error, TypeError):
            errors.append(f"{tag}: 'process' no es una expresión regular válida.")
        cidr = rule.get("cidr", "")
        if cidr:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except (ValueError, TypeError):
                errors.append(f"{tag}: 'cidr' inválido.")
        if not (ports or process or cidr):
            errors.append(f"{tag}: necesita 'ports', 'process' o 'cidr'.")
    return errors


def parse_networks(lines: list[str]) -> tuple[list, list[str]]:
    """Convierte IPs/CIDR en objetos de red. Devuelve (redes, líneas inválidas)."""
    networks, invalid = [], []
    for line in lines:
        text = str(line).split("#")[0].strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            invalid.append(text)
    return networks, invalid


@dataclass
class Settings:
    fast_interval: int = 3          # red y procesos (segundos)
    slow_interval: int = 20         # usuarios y registros del sistema
    cpu_threshold: float = 80.0     # % del equipo completo
    memory_threshold: float = 25.0  # % de la RAM total
    sustained_samples: int = 3
    failed_login_count: int = 5
    failed_login_window: int = 10   # minutos
    alert_cooldown: int = 15        # minutos
    quiet_hours_start: int = 0      # inicios de sesión en esta franja son inusuales
    quiet_hours_end: int = 6
    spike_factor: float = 3.0
    spike_minimum: int = 40
    retention_days: int = 30
    notify_new_external: bool = True
    desktop_notifications: bool = True
    blocklist: list[str] = field(default_factory=list)
    trusted_processes: list[str] = field(default_factory=list)
    rules: list[dict] = field(default_factory=default_rules)

    LIMITS = {
        "fast_interval": (1, 60), "slow_interval": (5, 600), "cpu_threshold": (5, 100),
        "memory_threshold": (1, 100), "sustained_samples": (1, 100),
        "failed_login_count": (2, 1000), "failed_login_window": (1, 1440),
        "alert_cooldown": (1, 1440), "quiet_hours_start": (0, 23), "quiet_hours_end": (0, 23),
        "spike_factor": (1.5, 100), "spike_minimum": (1, 100000), "retention_days": (1, 3650),
    }

    @staticmethod
    def path() -> Path:
        return data_dir() / "settings.json"

    @classmethod
    def load(cls) -> "Settings":
        settings = cls()
        try:
            raw = json.loads(cls.path().read_text(encoding="utf-8"))
        except FileNotFoundError:
            return settings
        except (OSError, ValueError) as exc:
            log.warning("No se pudo leer la configuración (%s); se usan valores por defecto", exc)
            return settings
        if isinstance(raw, dict):
            settings.update(raw)
        return settings

    def update(self, raw: dict) -> None:
        """Aplica valores validando tipo y rango; lo inválido se ignora."""
        for f in fields(self):
            if f.name not in raw:
                continue
            value, current = raw[f.name], getattr(self, f.name)
            if f.name in self.LIMITS:
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    low, high = self.LIMITS[f.name]
                    setattr(self, f.name, type(current)(min(max(value, low), high)))
            elif f.name == "rules":
                if not validate_rules(value):
                    self.rules = value
            elif isinstance(current, bool):
                if isinstance(value, bool):
                    setattr(self, f.name, value)
            elif isinstance(value, list):
                setattr(self, f.name, [str(v).strip() for v in value if str(v).strip()])

    def save(self) -> None:
        tmp = self.path().with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path())
