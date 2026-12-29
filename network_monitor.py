"""Conexiones TCP/UDP, tráfico y captura opcional de paquetes propios."""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from collections import defaultdict, deque

import psutil

from settings import SEVERITIES, Settings, parse_networks

log = logging.getLogger("cybermonitor")


def clean_ip(ip: str):
    """Objeto IP normalizado (sin zona y sin el prefijo IPv4-en-IPv6)."""
    address = ipaddress.ip_address(ip.split("%")[0])
    return getattr(address, "ipv4_mapped", None) or address


def is_external(ip: str) -> bool:
    if not ip:
        return False
    try:
        address = clean_ip(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def match_rule(conn: dict, rules: list[dict]) -> tuple[str, str]:
    """Devuelve (nombre, severidad) de la regla más grave que coincide."""
    best = ("", "")
    for rule in rules:
        direction = rule.get("direction", "any")
        if direction != "any" and direction != conn["direction"].lower():
            continue
        if rule.get("external_only") and not conn["external"]:
            continue
        if ports := rule.get("ports"):
            port = conn["rport"] if conn["direction"] == "Saliente" else conn["lport"]
            if port not in ports:
                continue
        if pattern := rule.get("process"):
            if not re.search(pattern, conn["process"], re.IGNORECASE):
                continue
        if cidr := rule.get("cidr"):
            if not conn["raddr"] or clean_ip(conn["raddr"]) not in ipaddress.ip_network(cidr, False):
                continue
        if not best[1] or SEVERITIES.index(rule["severity"]) > SEVERITIES.index(best[1]):
            best = (rule["name"], rule["severity"])
    return best


class NetworkMonitor:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.error = ""
        self.closed: deque[dict] = deque(maxlen=500)
        self._previous: dict[tuple, dict] = {}
        self._last_io = None
        self._blocked: list = []
        self.reload()

    def reload(self) -> None:
        self._blocked, invalid = parse_networks(self.settings.blocklist)
        if invalid:
            log.warning("Entradas inválidas en la lista de bloqueo: %s", invalid[:5])

    def is_blocked(self, ip: str) -> bool:
        if not ip or not self._blocked:
            return False
        address = clean_ip(ip)
        return any(address.version == n.version and address in n for n in self._blocked)

    def _raw_connections(self) -> list:
        try:
            self.error = ""
            return psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            self.error = "Se necesitan permisos de administrador para ver todas las conexiones."
            own = []
            for proc in psutil.process_iter(["pid"]):
                try:
                    getter = getattr(proc, "net_connections", None) or proc.connections
                    own += [_WithPid(c, proc.pid) for c in getter(kind="inet")]
                except (psutil.Error, OSError):
                    continue
            return own

    def snapshot(self, names: dict[int, str] | None = None) -> tuple[list[dict], list[dict], list[dict]]:
        """Devuelve (activas, nuevas, recién cerradas)."""
        names = dict(names or {})
        raw = self._raw_connections()
        listening = {(c.type, c.laddr.port) for c in raw
                     if c.laddr and (c.status == psutil.CONN_LISTEN
                                     or (c.type == socket.SOCK_DGRAM and not c.raddr))}
        current: dict[tuple, dict] = {}
        now = time.time()
        for c in raw:
            if not c.laddr:
                continue
            udp = c.type == socket.SOCK_DGRAM
            laddr, lport = c.laddr.ip, c.laddr.port
            raddr, rport = (c.raddr.ip, c.raddr.port) if c.raddr else ("", 0)
            status = ("ESTABLISHED" if raddr else "LISTEN") if udp else c.status
            if status == "LISTEN":
                direction = "Escucha"
            elif (c.type, lport) in listening:
                direction = "Entrante"
            else:
                direction = "Saliente"
            # Sin PID en la clave si hay destino: al cerrarse (TIME_WAIT) el SO lo pierde.
            key = ("UDP" if udp else "TCP", laddr, lport, raddr, rport, None if raddr else c.pid)
            old = self._previous.get(key)
            pid = c.pid or (old["pid"] if old else 0)
            if pid and pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name()
                except (psutil.Error, OSError):
                    names[pid] = old["process"] if old else ""
            conn = {"proto": key[0], "laddr": laddr, "lport": lport, "raddr": raddr,
                    "rport": rport, "status": status, "direction": direction,
                    "pid": pid, "process": names.get(pid, "") if pid else "",
                    "external": is_external(raddr), "first_seen": old["first_seen"] if old else now}
            conn["blocked"] = self.is_blocked(raddr)
            conn["rule"], conn["severity"] = match_rule(conn, self.settings.rules)
            if conn["blocked"]:
                conn["rule"] = conn["rule"] or "IP en lista de bloqueo"
                conn["severity"] = "CRITICAL"
            current[key] = conn
        new = [c for k, c in current.items() if k not in self._previous]
        gone = [{**c, "status": "CLOSED", "closed_at": now}
                for k, c in self._previous.items() if k not in current]
        self.closed.extendleft(gone)
        self._previous = current
        return list(current.values()), new, gone

    def traffic(self) -> dict:
        """Velocidad total de entrada y salida (bytes por segundo)."""
        io, now = psutil.net_io_counters(), time.monotonic()
        rates = {"in": 0.0, "out": 0.0, "total_in": 0, "total_out": 0}
        if io:
            rates.update(total_in=io.bytes_recv, total_out=io.bytes_sent)
            if self._last_io:
                then, last = self._last_io
                elapsed = max(now - then, 0.001)
                rates["in"] = max(io.bytes_recv - last.bytes_recv, 0) / elapsed
                rates["out"] = max(io.bytes_sent - last.bytes_sent, 0) / elapsed
            self._last_io = (now, io)
        return rates


class _WithPid:
    def __init__(self, conn, pid):
        self.laddr, self.raddr, self.status = conn.laddr, conn.raddr, conn.status
        self.type, self.pid = conn.type, pid


class PacketCapture:
    """Contabiliza bytes por IP remota con Scapy.

    Modo no promiscuo (solo tráfico de este equipo), sin guardar contenido y
    siempre iniciado a mano. Requiere administrador y, en Windows, Npcap.
    """

    def __init__(self):
        self._sniffer = None
        self._lock = threading.Lock()
        self._totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # paquetes, in, out
        self._local: set[str] = set()

    @property
    def running(self) -> bool:
        return self._sniffer is not None and self._sniffer.running

    def start(self) -> None:
        if self.running:
            return
        from scapy.all import IP, AsyncSniffer, IPv6
        self._local = {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values()
                       for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)}

        def handle(packet):
            layer = packet.getlayer(IP) or packet.getlayer(IPv6)
            if layer is None:
                return
            outgoing = layer.src in self._local
            remote = layer.dst if outgoing else layer.src
            with self._lock:
                if remote not in self._totals and len(self._totals) >= 5000:
                    return
                entry = self._totals[remote]
                entry[0] += 1
                entry[2 if outgoing else 1] += len(packet)

        # Interfaz principal del equipo (la de la ruta por defecto).
        sniffer = AsyncSniffer(prn=handle, store=False, promisc=False)
        sniffer.start()
        time.sleep(0.6)
        if not sniffer.running:
            error = getattr(sniffer, "exception", None)
            raise RuntimeError(str(error or "no se pudo abrir la interfaz de captura"))
        self._sniffer = sniffer

    def stop(self) -> None:
        if self._sniffer is not None:
            try:
                if self._sniffer.running:
                    self._sniffer.stop(join=False)
            except Exception as exc:
                log.warning("Al detener la captura: %s", exc)
            self._sniffer = None

    def stats(self) -> list[dict]:
        with self._lock:
            rows = [{"ip": ip, "external": is_external(ip), "packets": v[0],
                     "bytes_in": v[1], "bytes_out": v[2]} for ip, v in self._totals.items()]
        return sorted(rows, key=lambda r: r["bytes_in"] + r["bytes_out"], reverse=True)[:200]
