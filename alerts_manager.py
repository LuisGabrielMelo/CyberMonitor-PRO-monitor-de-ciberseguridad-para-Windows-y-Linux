"""Motor de alertas: decide qué es relevante y con qué nivel."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from datetime import datetime

from database import Database
from logs_manager import LogsManager
from settings import SEVERITIES, Settings


class AlertsManager:
    def __init__(self, db: Database, settings: Settings, logs: LogsManager):
        self.db, self.settings, self.logs = db, settings, logs
        self._lock = threading.RLock()
        self._failures: dict[str, deque] = defaultdict(deque)
        self._external_history: deque[int] = deque(maxlen=60)
        self._pending: list[dict] = []
        self._reported: set[tuple] = set()

    def raise_alert(self, severity: str, rule: str, title: str, message: str, key: str,
                    details: dict | None = None) -> bool:
        with self._lock:
            _, notify = self.db.upsert_alert(
                severity, rule, title, message, key, details or {},
                self.settings.alert_cooldown * 60, time.time())
            if notify:
                self.logs.log("SECURITY", severity, "Alertas", f"{title}: {message}")
                self._pending.append({"severity": severity, "title": title, "message": message})
            return notify

    def drain(self) -> list[dict]:
        """Alertas nuevas aún no notificadas en pantalla."""
        with self._lock:
            pending, self._pending = self._pending, []
            return pending

    # ------------------------------------------------------------- autenticación
    def on_auth_failure(self, username: str, ip: str, ts: float) -> None:
        with self._lock:
            window = self.settings.failed_login_window * 60
            source = ip or username or "desconocido"
            queue = self._failures[source]
            queue.append(ts)
            while queue and queue[0] < ts - window:
                queue.popleft()
            threshold = self.settings.failed_login_count
            if len(queue) < threshold or time.time() - ts > window:
                return
            severity = "CRITICAL" if len(queue) >= threshold * 3 else "HIGH"
            self.raise_alert(
                severity, "auth_bruteforce", "Múltiples intentos fallidos",
                f"{len(queue)} fallos en {self.settings.failed_login_window} min desde {source}"
                + (f" (usuario {username})" if username and ip else ""),
                f"auth:{source}")

    def on_login(self, username: str, ts: float) -> None:
        start, end = self.settings.quiet_hours_start, self.settings.quiet_hours_end
        if start == end or time.time() - ts > 900:
            return
        hour = datetime.fromtimestamp(ts).hour
        unusual = start <= hour < end if start < end else hour >= start or hour < end
        if unusual:
            self.raise_alert("WARNING", "unusual_hour", "Inicio de sesión fuera de horario",
                             f"{username or 'usuario'} a las {datetime.fromtimestamp(ts):%H:%M}",
                             f"hour:{username}")

    # ------------------------------------------------------------------ usuarios
    def on_user_change(self, change: dict) -> None:
        name, kind = change["name"], change["kind"]
        table = {
            "created": ("HIGH", "Usuario nuevo", f"Se creó la cuenta {name}"),
            "removed": ("WARNING", "Usuario eliminado", f"Ya no existe la cuenta {name}"),
            "admin_granted": ("CRITICAL", "Privilegios de administrador",
                              f"{name} ahora es administrador"),
            "admin_revoked": ("WARNING", "Privilegios retirados", f"{name} ya no es administrador"),
            "status": ("WARNING", "Estado de cuenta modificado",
                       f"{name}: {change.get('before')} → {change.get('after')}"),
        }
        severity, title, message = table[kind]
        self.logs.log("USER", severity, "Monitor de usuarios", message, name)
        self.raise_alert(severity, f"user_{kind}", title, message, f"user:{kind}:{name}")

    # ----------------------------------------------------------------------- red
    def on_connection(self, conn: dict, new_ip: bool, learning: bool) -> None:
        where = f"{conn['process'] or 'proceso desconocido'} ↔ {conn['raddr']}:{conn['rport']}"
        if conn["blocked"]:
            self.raise_alert("CRITICAL", "blocklist", "Conexión a IP bloqueada", where,
                             f"block:{conn['raddr']}:{conn['process']}", conn)
        elif conn["rule"]:
            target = where if conn["raddr"] else f"{conn['process']} en puerto {conn['lport']}"
            self.raise_alert(conn["severity"], "connection_rule", conn["rule"], target,
                             f"rule:{conn['rule']}:{conn['raddr']}:{conn['process']}", conn)
        if new_ip and not learning and self.settings.notify_new_external:
            self.raise_alert("INFO", "new_external", "Nueva conexión externa", where,
                             f"newip:{conn['raddr']}", conn)

    def on_external_count(self, count: int) -> None:
        history = self._external_history
        if len(history) >= 20:
            average = sum(history) / len(history)
            if (count >= self.settings.spike_minimum
                    and count > max(average, 1) * self.settings.spike_factor):
                self.raise_alert("WARNING", "traffic_spike", "Actividad de red inusual",
                                 f"{count} conexiones externas (promedio {average:.0f})", "spike")
        history.append(count)

    # ------------------------------------------------------------------- procesos
    def on_process(self, proc: dict, is_new: bool, learning: bool) -> None:
        label = f"{proc['name']} (PID {proc['pid']})"
        identity = proc["exe"] or proc["name"]
        for code, severity, text in proc["findings"]:
            seen = (proc["pid"], proc["started"], code, severity)
            if seen in self._reported:
                continue
            self._reported.add(seen)
            self.raise_alert(severity, f"process_{code}", "Proceso anómalo",
                             f"{label}: {text}", f"proc:{code}:{identity}",
                             {"exe": proc["exe"], "user": proc["user"]})
        if is_new and not learning:
            self.raise_alert("INFO", "new_process", "Ejecutable no visto antes",
                             f"{label} — {proc['exe']}", f"newproc:{proc['exe']}")

    def on_high_usage(self, proc: dict, resource: str, value: float) -> None:
        self.raise_alert("WARNING", f"high_{resource}", f"Consumo elevado de {resource.upper()}",
                         f"{proc['name']} (PID {proc['pid']}): {value:.0f}%",
                         f"{resource}:{proc['pid']}:{proc['started']:.0f}")

    def health(self) -> str:
        counts = self.db.open_alert_counts(time.time() - 86400)
        labels = {"CRITICAL": "CRÍTICO", "HIGH": "EN RIESGO", "WARNING": "ATENCIÓN"}
        for severity in reversed(SEVERITIES):
            if counts[severity] and severity in labels:
                return labels[severity]
        return "NORMAL"
