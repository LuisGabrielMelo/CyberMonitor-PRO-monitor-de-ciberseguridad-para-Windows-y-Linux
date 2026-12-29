"""Une monitores, registros y alertas. No depende de la interfaz gráfica."""
from __future__ import annotations

import threading
import time

import psutil

from alerts_manager import AlertsManager
from database import Database
from logs_manager import LogsManager
from network_monitor import NetworkMonitor, PacketCapture
from process_monitor import ProcessMonitor
from settings import Settings, data_dir, is_admin
from users_monitor import UsersMonitor


class Engine:
    def __init__(self, settings: Settings | None = None, db: Database | None = None):
        self.settings = settings or Settings.load()
        self.db = db or Database(data_dir() / "cybermonitor.db")
        self.logs = LogsManager(self.db)
        self.alerts = AlertsManager(self.db, self.settings, self.logs)
        self.users = UsersMonitor()
        self.network = NetworkMonitor(self.settings)
        self.processes = ProcessMonitor(self.settings)
        self.capture = PacketCapture()
        self._net_lock = threading.Lock()
        self._learning = not self.db.get_meta("baseline_done", False)
        self._first_net = True
        self.db.purge(self.settings.retention_days)
        self.logs.audit("Aplicación iniciada " +
                        ("con" if is_admin() else "sin") + " privilegios de administrador")

    def apply_settings(self, values: dict) -> None:
        with self._net_lock:
            self.settings.update(values)
            self.settings.save()
            self.network.reload()
        self.logs.audit("Cambió la configuración")

    # -------------------------------------------------------- ciclo rápido
    def fast_tick(self) -> dict:
        with self._net_lock:
            processes = self.processes.snapshot()
            names = {p["pid"]: p["name"] for p in processes}
            connections, new, gone = self.network.snapshot(names)
            self.processes.annotate(processes, connections)
            learning = self._learning

            for conn in new:
                new_ip = conn["external"] and self.db.remember("ip", conn["raddr"])
                self.alerts.on_connection(conn, new_ip, learning)
                if conn["external"]:
                    self.logs.log("NETWORK", "INFO", "Monitor de red",
                                  f"Conexión {conn['direction'].lower()} {conn['proto']} "
                                  f"{conn['process'] or '?'} ↔ {conn['raddr']}:{conn['rport']}")
                elif conn["status"] == "LISTEN" and conn["proto"] == "TCP":
                    first = self.db.remember("listen", f"{conn['process']}:{conn['lport']}")
                    if first and not learning:
                        self.logs.log("SYSTEM_CHANGE", "WARNING", "Monitor de red",
                                      f"Nuevo puerto en escucha: {conn['lport']} "
                                      f"({conn['process'] or '?'})")
            if not self._first_net:
                for conn in gone:
                    if conn["external"]:
                        self.logs.log("NETWORK", "INFO", "Monitor de red",
                                      f"Conexión cerrada {conn['process'] or '?'} ↔ "
                                      f"{conn['raddr']}:{conn['rport']}")
            external = [c for c in connections if c["external"]]
            self.alerts.on_external_count(len(external))

            for proc in processes:
                is_new = bool(proc["exe"]) and self.db.remember("exe", proc["exe"])
                if is_new and not learning:
                    proc["state"] = "Anómalo" if proc["findings"] else "Nuevo"
                if is_new or proc["findings"]:
                    self.alerts.on_process(proc, is_new, learning)
            for proc, resource, value in self.processes.high_usage(processes):
                self.alerts.on_high_usage(proc, resource, value)

            if self._learning:
                self.db.set_meta("baseline_done", True)
                self._learning = False
            self._first_net = False

            since = time.time() - 86400
            open_counts = self.db.open_alert_counts(since)
            return {
                "ts": time.time(), "processes": processes, "connections": connections,
                "closed": list(self.network.closed), "traffic": self.network.traffic(),
                "cpu": psutil.cpu_percent(None), "memory": psutil.virtual_memory().percent,
                "external_ips": sorted({c["raddr"] for c in external}),
                "security_events": self.db.count_events(("SECURITY", "AUTH_FAIL"), since),
                "alert_counts": open_counts, "health": self.alerts.health(),
                "recent_alerts": self.db.alerts(status="nueva", limit=50),
                "notifications": self.alerts.drain(), "network_error": self.network.error,
                "capture": self.capture.stats(),
            }

    # --------------------------------------------------------- ciclo lento
    def slow_tick(self) -> dict:
        users = self.users.list_users()
        if users is not None:
            previous = self.db.get_meta("users")
            if previous is not None:
                for change in self.users.diff_users(previous, users):
                    self.alerts.on_user_change(change)
            self.db.set_meta("users", users)
        sessions = self.users.list_sessions()
        self._track_sessions(sessions)

        events, sources = self.logs.collect_system_events()
        for event in events:
            if event["kind"] == "auth_fail":
                self.alerts.on_auth_failure(event["username"], event["ip"], event["ts"])
            elif event["kind"] == "login":
                self.alerts.on_login(event["username"], event["ts"])
            elif event["severity"] in ("HIGH", "CRITICAL") and time.time() - event["ts"] < 3600:
                self.alerts.raise_alert(
                    event["severity"], "os_event", "Evento del sistema operativo",
                    f"{event['message']}", f"os:{event['category']}:{event['message'][:120]}")
        return {"users": users, "users_error": self.users.error, "sessions": sessions,
                "sources": sources}

    def _track_sessions(self, sessions: list[dict]) -> None:
        previous = self.db.get_meta("sessions", {})
        current = {self.users.session_key(s): s for s in sessions}
        for key, s in current.items():
            if key not in previous:
                origin = f" desde {s['host']}" if s["host"] else ""
                self.logs.log("LOGIN", "INFO", "Monitor de sesiones",
                              f"Sesión iniciada en {s['terminal'] or 'consola'}{origin}",
                              s["name"], ts=s["started"], dedup=f"session-in:{key}")
                self.alerts.on_login(s["name"], s["started"])
        for key, s in previous.items():
            if key not in current:
                self.logs.log("LOGIN", "INFO", "Monitor de sesiones",
                              f"Sesión cerrada en {s['terminal'] or 'consola'} "
                              "(hora de detección)", s["name"], dedup=f"session-out:{key}")
        self.db.set_meta("sessions", current)

    def shutdown(self) -> None:
        self.capture.stop()
        self.logs.audit("Aplicación cerrada")
        self.db.close()
