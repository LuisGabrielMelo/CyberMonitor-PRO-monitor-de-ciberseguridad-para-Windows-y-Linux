"""Procesos activos y heurísticas de comportamiento anómalo.

No se leen líneas de comandos ni variables de entorno: suelen contener credenciales.
"""
from __future__ import annotations

import os

import psutil

from settings import IS_WINDOWS, Settings

ATTRS = ["pid", "name", "username", "exe", "memory_info", "memory_percent", "create_time", "ppid"]
TEMP_MARKERS_WINDOWS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\",
                        "\\$recycle.bin\\")
TEMP_MARKERS_UNIX = ("/tmp/", "/var/tmp/", "/dev/shm/")
WINDOWS_SYSTEM = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
                  "smss.exe", "wininit.exe", "spoolsv.exe", "explorer.exe", "taskhostw.exe"}


def analyze(name: str, exe: str, deleted: bool = False, windows: bool = IS_WINDOWS,
            system_root: str | None = None) -> list[tuple[str, str, str]]:
    """Lista de hallazgos (código, severidad, descripción)."""
    findings = []
    path = exe.lower() if windows else exe
    markers = TEMP_MARKERS_WINDOWS if windows else TEMP_MARKERS_UNIX
    if path and any(m in path for m in markers):
        findings.append(("temp_path", "WARNING", f"se ejecuta desde una carpeta temporal: {exe}"))
    if windows and path and name.lower() in WINDOWS_SYSTEM:
        root = (system_root or os.environ.get("SystemRoot", r"C:\Windows")).lower()
        folder = path.rsplit("\\", 1)[0]
        allowed = {root} if name.lower() == "explorer.exe" else {root + r"\system32",
                                                                 root + r"\syswow64"}
        if folder not in allowed:
            findings.append(("masquerade", "HIGH",
                             f"usa nombre de proceso del sistema fuera de su carpeta: {exe}"))
    if deleted:
        findings.append(("deleted_exe", "WARNING", "su ejecutable fue eliminado del disco"))
    return findings


def _deleted(pid: int) -> bool:
    if IS_WINDOWS:
        return False
    try:
        return os.readlink(f"/proc/{pid}/exe").endswith(" (deleted)")
    except OSError:
        return False


class ProcessMonitor:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.cpus = psutil.cpu_count() or 1
        self._streak: dict[tuple, int] = {}

    def snapshot(self) -> list[dict]:
        trusted = {t.lower() for t in self.settings.trusted_processes}
        processes = []
        for proc in psutil.process_iter(ATTRS):
            info = proc.info
            try:
                # psutil conserva el objeto entre iteraciones, así el % de CPU es real.
                cpu = proc.cpu_percent(None) / self.cpus
            except (psutil.Error, OSError):
                cpu = 0.0
            pid = info["pid"]
            if pid == 0:
                continue
            memory = info["memory_info"]
            name, exe = info["name"] or "?", info["exe"] or ""
            findings = [] if name.lower() in trusted else analyze(name, exe, _deleted(pid))
            processes.append({
                "pid": pid, "ppid": info["ppid"] or 0, "name": name,
                "user": info["username"] or "", "exe": exe, "cpu": round(min(cpu, 100.0), 1),
                "mem_mb": round(memory.rss / 1048576, 1) if memory else 0.0,
                "mem_pct": round(info["memory_percent"] or 0.0, 1),
                "started": info["create_time"] or 0.0, "findings": findings,
                "connections": 0, "external": 0})
        return processes

    def high_usage(self, processes: list[dict]) -> list[tuple[dict, str, float]]:
        """Solo avisa cuando el consumo se sostiene varias muestras seguidas."""
        results, alive = [], set()
        limits = (("cpu", "cpu", self.settings.cpu_threshold),
                  ("memoria", "mem_pct", self.settings.memory_threshold))
        trusted = {t.lower() for t in self.settings.trusted_processes}
        for proc in processes:
            for resource, field, limit in limits:
                key = (proc["pid"], proc["started"], resource)
                if proc[field] >= limit and proc["name"].lower() not in trusted:
                    alive.add(key)
                    self._streak[key] = self._streak.get(key, 0) + 1
                    if self._streak[key] == self.settings.sustained_samples:
                        results.append((proc, resource, proc[field]))
        self._streak = {k: v for k, v in self._streak.items() if k in alive}
        return results

    @staticmethod
    def annotate(processes: list[dict], connections: list[dict]) -> None:
        by_pid: dict[int, list[dict]] = {}
        for conn in connections:
            by_pid.setdefault(conn["pid"], []).append(conn)
        for proc in processes:
            mine = by_pid.get(proc["pid"], [])
            proc["connections"] = len(mine)
            proc["external"] = sum(c["external"] for c in mine)
            # Carpeta temporal y además hablando con Internet: sube el nivel.
            if proc["external"]:
                proc["findings"] = [(c, "HIGH" if c == "temp_path" else s, t)
                                    for c, s, t in proc["findings"]]
            if proc["findings"]:
                proc["state"] = "Anómalo"
            else:
                proc["state"] = "Normal" if proc["exe"] else "Sin ruta"
