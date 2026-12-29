"""Registros: auditoría propia, eventos del sistema operativo y exportación."""
from __future__ import annotations

import csv
import html
import json
import logging
import os
import re
import socket
import time
from datetime import datetime
from pathlib import Path

from database import Database
from settings import (APP_NAME, IS_WINDOWS, is_admin, run_command, run_powershell, system_tool)

log = logging.getLogger("cybermonitor")

CATEGORIES = {
    "LOGIN": "Inicios y cierres de sesión",
    "AUTH_FAIL": "Autenticación fallida",
    "USER": "Actividad de usuarios",
    "SYSTEM_CHANGE": "Cambios en el sistema",
    "NETWORK": "Conexiones de red",
    "SYSTEM_ERROR": "Errores del sistema",
    "SECURITY": "Eventos de seguridad",
    "AUDIT": "Acciones de CyberMonitor",
}

_SECRET = re.compile(
    r"(?i)(pass(?:word|wd)?|pwd|token|secret|api[_-]?key|authorization)(\s*[=:]\s*)(\S+)")
_URL_CRED = re.compile(r"(\w+://[^/\s:@]+:)[^@\s]+@")


def redact(text: str, limit: int = 400) -> str:
    """Oculta posibles credenciales antes de guardar texto de terceros."""
    text = _URL_CRED.sub(r"\1***@", str(text))
    text = _SECRET.sub(r"\1\2***", text)
    return " ".join(text.split())[:limit]


def fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _event(ts, category, severity, source, message, username="", ip="", kind="", dedup=None):
    return {"ts": ts, "category": category, "severity": severity, "source": source,
            "message": message, "username": username, "ip": ip, "kind": kind, "dedup": dedup}


# --------------------------------------------------------------------- Windows
INTERACTIVE_LOGONS = {"2", "7", "10", "11"}
WINDOWS_SECURITY_IDS = (1102, 4624, 4625, 4634, 4647, 4697, 4698, 4719, 4720, 4722,
                        4723, 4724, 4725, 4726, 4732, 4733, 4740)
ADMIN_GROUP_SID = "S-1-5-32-544"

WINDOWS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$keep = 'TargetUserName','SubjectUserName','IpAddress','LogonType','ServiceName','MemberSid','TargetSid','TaskName'
$queries = @(__QUERIES__)
$out = @{}
foreach ($q in $queries) {
  $filter = @{ LogName = $q.log; StartTime = [DateTimeOffset]::FromUnixTimeMilliseconds($q.since).LocalDateTime }
  if ($q.ids) { $filter.Id = $q.ids }
  if ($q.levels) { $filter.Level = $q.levels }
  try {
    $found = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 500 -Oldest)
    $items = @(foreach ($e in $found) {
      $data = @{}
      $xml = [xml]$e.ToXml()
      foreach ($n in $xml.Event.EventData.Data) {
        if ($n.Name -and ($keep -contains $n.Name)) { $data[$n.Name] = [string]$n.'#text' }
      }
      $msg = ''
      if ($q.message) { $msg = [string]$e.Message; if ($msg.Length -gt 400) { $msg = $msg.Substring(0,400) } }
      @{ id = $e.Id; record = $e.RecordId; level = $e.Level; provider = $e.ProviderName
         ts = ([DateTimeOffset]$e.TimeCreated).ToUnixTimeMilliseconds(); data = $data; message = $msg }
    })
    $out[$q.name] = @{ status = 'ok'; events = $items }
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
      $out[$q.name] = @{ status = 'ok'; events = @() }
    } else {
      $out[$q.name] = @{ status = [string]$_.Exception.Message; events = @() }
    }
  }
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def map_windows_event(query: str, raw: dict) -> dict | None:
    """Traduce un evento de Windows al formato interno. None = ruido descartado."""
    event_id = raw.get("id")
    data = raw.get("data") or {}
    ts = raw.get("ts", 0) / 1000
    user = data.get("TargetUserName") or data.get("SubjectUserName") or ""
    actor = data.get("SubjectUserName", "")
    ip = data.get("IpAddress", "")
    ip = "" if ip in ("-", "::1", "127.0.0.1") else ip
    dedup = f"win:{query}:{raw.get('record')}:{raw.get('ts')}"
    source = f"Windows/{query}"

    def make(category, severity, message, kind="", username=user):
        return _event(ts, category, severity, source, message, username, ip, kind, dedup)

    if query == "errors":
        severity = "HIGH" if raw.get("level") == 1 else "WARNING"
        return make("SYSTEM_ERROR", severity,
                    redact(f"[{raw.get('provider')}] id {event_id}: {raw.get('message', '')}"))
    if query == "services":
        return make("SYSTEM_CHANGE", "WARNING",
                    f"Servicio instalado: {redact(data.get('ServiceName', '?'), 120)}", "service")

    if event_id in (4624, 4634):
        noise = (not user or user.endswith("$") or user == "SYSTEM"
                 or user.startswith(("DWM-", "UMFD-")))
        if noise or data.get("LogonType") not in INTERACTIVE_LOGONS:
            return None
    if event_id == 4624:
        origin = f" desde {ip}" if ip else ""
        return make("LOGIN", "INFO", f"Inicio de sesión (tipo {data['LogonType']}){origin}", "login")
    if event_id in (4634, 4647):
        return make("LOGIN", "INFO", "Cierre de sesión", "logout")
    if event_id == 4625:
        origin = f" desde {ip}" if ip else ""
        return make("AUTH_FAIL", "WARNING", f"Intento fallido de autenticación{origin}", "auth_fail")

    by = f" (por {actor})" if actor else ""
    simple = {
        1102: ("SECURITY", "CRITICAL", "Se borró el registro de seguridad"),
        4697: ("SYSTEM_CHANGE", "WARNING", f"Servicio instalado: {data.get('ServiceName', '?')}"),
        4698: ("SYSTEM_CHANGE", "WARNING", f"Tarea programada creada: {data.get('TaskName', '?')}"),
        4719: ("SECURITY", "HIGH", "Cambió la directiva de auditoría"),
        4720: ("USER", "HIGH", f"Cuenta creada: {user}"),
        4722: ("USER", "WARNING", f"Cuenta habilitada: {user}"),
        4723: ("USER", "INFO", f"Cambio de contraseña solicitado: {user}"),
        4724: ("USER", "WARNING", f"Restablecimiento de contraseña: {user}"),
        4725: ("USER", "WARNING", f"Cuenta deshabilitada: {user}"),
        4726: ("USER", "WARNING", f"Cuenta eliminada: {user}"),
        4740: ("SECURITY", "HIGH", f"Cuenta bloqueada: {user}"),
    }
    if event_id in simple:
        category, severity, message = simple[event_id]
        return make(category, severity, message + by, "security")
    if event_id in (4732, 4733):
        sid = data.get("TargetSid", "")
        action = "agregado al" if event_id == 4732 else "quitado del"
        severity = "CRITICAL" if sid == ADMIN_GROUP_SID and event_id == 4732 else "WARNING"
        member = data.get("MemberSid", "?")
        return make("USER", severity, f"Miembro {member} {action} grupo {user}{by}", "security")
    return None


class WindowsCollector:
    def __init__(self, db: Database):
        self.db = db

    def collect(self) -> tuple[list[dict], dict[str, str]]:
        cursors = self.db.get_meta("win_cursors", {})
        default = int((time.time() - 86400) * 1000)
        specs = {
            "security": ("Security", ",".join(map(str, WINDOWS_SECURITY_IDS)), "", False),
            "services": ("System", "7045", "", False),
            "errors": ("System", "", "1,2", True),
            "app_errors": ("Application", "", "1,2", True),
        }
        queries = []
        for name, (logname, ids, levels, message) in specs.items():
            queries.append(
                f"@{{name='{name}';log='{logname}';ids=@({ids});levels=@({levels});"
                f"message=${str(message).lower()};since={int(cursors.get(name, default))}}}")
        try:
            output = run_powershell(WINDOWS_SCRIPT.replace("__QUERIES__", ",".join(queries)), 90)
            payload = json.loads(output)
        except Exception as exc:  # fallo externo: se informa, no se cae la app
            log.warning("Lectura de eventos de Windows: %s", exc)
            return [], {"Eventos de Windows": redact(exc, 150)}

        events, status = [], {}
        for name, result in payload.items():
            state = result.get("status", "error")
            raws = result.get("events") or []
            if name == "security" and not raws and not is_admin():
                state = "requiere ejecutar como administrador"
            status[f"Windows/{name}"] = "ok" if state == "ok" else redact(state, 150)
            kind = "errors" if name == "app_errors" else name
            for raw in raws:
                cursors[name] = max(int(cursors.get(name, default)), int(raw.get("ts", 0)))
                mapped = map_windows_event(kind, raw)
                if mapped:
                    mapped["dedup"] = f"win:{name}:{raw.get('record')}:{raw.get('ts')}"
                    events.append(mapped)
        self.db.set_meta("win_cursors", cursors)
        return events, status


# ----------------------------------------------------------------------- Linux
AUTH_PROGRAMS = {"sshd", "sshd-session", "sudo", "su", "login", "gdm-password", "lightdm",
                 "sddm-helper", "useradd", "userdel", "usermod", "passwd", "groupadd",
                 "polkit-agent-he", "unix_chkpwd"}

_FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(?::.*)?$")
_ACCEPTED = re.compile(r"^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh2)?(?::.*)?$")
_PAM_FAIL = re.compile(r"^pam_unix\((?!sshd)([\w-]+):auth\): authentication failure;.*?\buser=(\S+)")
_SESSION = re.compile(r"session (opened|closed) for user ([\w.$-]+)")
_SUDO = re.compile(r"^\s*(\S+) : .*?\bUSER=(\S+) ; COMMAND=(\S+)")
_ACCOUNT = re.compile(r"^(new user|delete user|new group|add '.+' to group|password changed)", re.I)


def map_auth_message(program: str, message: str, ts: float, dedup: str) -> dict | None:
    """Interpreta una línea de autenticación de un programa de confianza."""
    def make(category, severity, text, kind="", user="", ip=""):
        return _event(ts, category, severity, f"Linux/{program}", redact(text), user, ip, kind, dedup)

    if m := _FAILED.match(message):
        return make("AUTH_FAIL", "WARNING", f"Intento SSH fallido desde {m[2]}",
                    "auth_fail", m[1], m[2])
    if m := _ACCEPTED.match(message):
        return make("LOGIN", "INFO", f"Inicio de sesión SSH desde {m[2]}", "login", m[1], m[2])
    if m := _PAM_FAIL.match(message):
        return make("AUTH_FAIL", "WARNING", f"Autenticación fallida ({m[1]})", "auth_fail", m[2])
    if program == "sudo" and (m := _SUDO.match(message)):
        # Solo el ejecutable: los argumentos pueden contener contraseñas.
        return make("USER", "INFO", f"sudo como {m[2]}: {m[3]}", "sudo", m[1])
    if m := _SESSION.search(message):
        verb = "Sesión abierta" if m[1] == "opened" else "Sesión cerrada"
        return make("LOGIN", "INFO", f"{verb} ({program})", "session", m[2])
    if _ACCOUNT.match(message):
        return make("USER", "WARNING", message, "security")
    return None


class LinuxCollector:
    def __init__(self, db: Database):
        self.db = db

    def collect(self) -> tuple[list[dict], dict[str, str]]:
        journal = system_tool("journalctl")
        if journal:
            return self._journal(journal)
        return self._auth_file(Path("/var/log/auth.log"))

    def _journal(self, journal: str) -> tuple[list[dict], dict[str, str]]:
        cursors = self.db.get_meta("journal_cursors", {})
        events, status = [], {}
        for name, extra in (("auth", ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]),
                            ("errors", ["-p", "err"])):
            since = cursors.get(name, time.time() - 86400)
            try:
                result = run_command([journal, "--no-pager", "-o", "json", "-n", "1000",
                                      f"--since=@{int(since)}", *extra], 30)
            except Exception as exc:
                status[f"journal/{name}"] = redact(exc, 120)
                continue
            status[f"journal/{name}"] = "ok" if result.returncode == 0 else redact(result.stderr, 120)
            for line in result.stdout.splitlines():
                try:
                    item = json.loads(line)
                    ts = int(item["__REALTIME_TIMESTAMP"]) / 1e6
                except (ValueError, KeyError, TypeError):
                    continue
                message = item.get("MESSAGE")
                if not isinstance(message, str):
                    continue
                cursors[name] = max(cursors.get(name, since), ts)
                dedup = f"journal:{name}:{item.get('__CURSOR')}"
                # _COMM lo completa journald: evita mensajes falsificados con `logger`.
                program = item.get("_COMM", "")
                if name == "auth":
                    if program in AUTH_PROGRAMS:
                        mapped = map_auth_message(program, message, ts, dedup)
                        if mapped:
                            events.append(mapped)
                else:
                    ident = item.get("SYSLOG_IDENTIFIER", program or "sistema")
                    events.append(_event(ts, "SYSTEM_ERROR", "WARNING", "Linux/journal",
                                         redact(f"[{ident}] {message}"), dedup=dedup))
        self.db.set_meta("journal_cursors", cursors)
        if not is_admin():
            status["journal"] = "lectura parcial sin root ni grupo systemd-journal"
        return events, status

    def _auth_file(self, path: Path) -> tuple[list[dict], dict[str, str]]:
        try:
            size = path.stat().st_size
            offset = self.db.get_meta("auth_offset", max(0, size - 262144))
            offset = 0 if offset > size else offset  # rotación del archivo
            with path.open("rb") as handle:
                handle.seek(offset)
                chunk = handle.read(1_000_000)
        except OSError as exc:
            return [], {"auth.log": f"no disponible ({exc.strerror})"}
        complete = chunk.rfind(b"\n") + 1
        events = []
        line_start = offset
        for raw in chunk[:complete].splitlines(keepends=True):
            text = raw.decode("utf-8", "replace").rstrip()
            m = re.match(r"^(\S+|\w{3}\s+\d+ [\d:]{8}) \S+ ([\w-]+)(?:\[\d+\])?: (.*)$", text)
            if m and m[2] in AUTH_PROGRAMS:
                mapped = map_auth_message(m[2], m[3], self._parse_ts(m[1]),
                                          f"auth:{line_start}:{m[1]}")
                if mapped:
                    events.append(mapped)
            line_start += len(raw)
        self.db.set_meta("auth_offset", offset + complete)
        return events, {"auth.log": "ok"}

    @staticmethod
    def _parse_ts(text: str) -> float:
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError:
            pass
        try:
            now = datetime.now()
            parsed = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
            if parsed > now:
                parsed = parsed.replace(year=now.year - 1)
            return parsed.timestamp()
        except ValueError:
            return time.time()


# ------------------------------------------------------------------- Gestor
def _safe_cell(value):
    """Evita inyección de fórmulas al abrir el CSV en Excel."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


class LogsManager:
    def __init__(self, db: Database):
        self.db = db
        self.collector = WindowsCollector(db) if IS_WINDOWS else LinuxCollector(db)

    def log(self, category: str, severity: str, source: str, message: str,
            username: str = "", details: dict | None = None,
            ts: float | None = None, dedup: str | None = None) -> bool:
        return self.db.add_event(category, severity, source, message, username, details, ts, dedup)

    def audit(self, message: str) -> None:
        """Deja constancia de cada acción de la propia herramienta."""
        user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
        self.log("AUDIT", "INFO", APP_NAME, message, user)

    def collect_system_events(self) -> tuple[list[dict], dict[str, str]]:
        """Devuelve solo los eventos nuevos (los repetidos se descartan)."""
        events, status = self.collector.collect()
        fresh = [e for e in sorted(events, key=lambda e: e["ts"])
                 if self.log(e["category"], e["severity"], e["source"], e["message"],
                             e["username"], {"ip": e["ip"]} if e["ip"] else None,
                             e["ts"], e["dedup"])]
        return fresh, status

    # ------------------------------------------------------------ exportación
    @staticmethod
    def _prepare(rows: list[dict]) -> list[dict]:
        prepared = []
        for row in rows:
            item = dict(row)
            for key in ("ts", "last_ts", "started", "first_seen"):
                if isinstance(item.get(key), (int, float)) and item[key]:
                    item[key] = fmt_time(item[key])
            prepared.append(item)
        return prepared

    def export(self, rows: list[dict], path: str | Path, what: str = "datos") -> int:
        path = Path(path)
        data = self._prepare(rows)
        if path.suffix.lower() == ".json":
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str),
                            encoding="utf-8")
        else:
            columns = list(dict.fromkeys(k for row in data for k in row))
            with path.open("w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(handle, fieldnames=columns)
                writer.writeheader()
                writer.writerows({k: _safe_cell(v) for k, v in row.items()} for row in data)
        self.audit(f"Exportó {len(data)} registros de {what} a {path.name}")
        return len(data)

    def export_report(self, path: str | Path, sections: dict[str, list[dict]]) -> None:
        """Informe completo en HTML (todo el contenido externo se escapa) o JSON."""
        path = Path(path)
        prepared = {title: self._prepare(rows) for title, rows in sections.items()}
        meta = {"equipo": socket.gethostname(), "generado": fmt_time(time.time())}
        if path.suffix.lower() == ".json":
            path.write_text(json.dumps({**meta, "secciones": prepared}, indent=2,
                                       ensure_ascii=False, default=str), encoding="utf-8")
        else:
            esc = lambda v: html.escape("" if v is None else str(v))
            parts = [
                "<!doctype html><html lang='es'><meta charset='utf-8'>",
                f"<title>Informe {APP_NAME}</title><style>body{{font:13px Segoe UI,sans-serif;"
                "margin:32px;color:#14202b}table{border-collapse:collapse;width:100%;"
                "margin-bottom:28px}td,th{border:1px solid #ccd6e0;padding:4px 8px;"
                "text-align:left;word-break:break-word}th{background:#10202f;color:#fff}</style>",
                f"<h1>{APP_NAME} — Informe de auditoría</h1>",
                f"<p>Equipo: <b>{esc(meta['equipo'])}</b> · Generado: {esc(meta['generado'])}</p>",
            ]
            for title, rows in prepared.items():
                parts.append(f"<h2>{esc(title)} ({len(rows)})</h2>")
                if not rows:
                    parts.append("<p>Sin datos.</p>")
                    continue
                columns = list(rows[0])
                parts.append("<table><tr>" + "".join(f"<th>{esc(c)}</th>" for c in columns) + "</tr>")
                parts += ["<tr>" + "".join(f"<td>{esc(r.get(c))}</td>" for c in columns) + "</tr>"
                          for r in rows]
                parts.append("</table>")
            path.write_text("".join(parts), encoding="utf-8")
        self.audit(f"Generó el informe {path.name}")
