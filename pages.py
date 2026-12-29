"""Vistas de usuarios, red, procesos, registros, alertas y configuración."""
from __future__ import annotations

import json
import time

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QDoubleSpinBox, QFormLayout, QHBoxLayout, QLabel,
                               QMessageBox, QPlainTextEdit, QPushButton, QSpinBox, QSplitter,
                               QTabWidget, QVBoxLayout, QWidget)

from logs_manager import CATEGORIES, fmt_time
from settings import SEVERITIES, Settings, is_admin, parse_networks, validate_rules
from ui_common import Column, DataTable, human_bytes, panel, time_or_dash, yes_no

CONNECTION_COLUMNS = [
    Column("proto", "Proto", 55), Column("status", "Estado", 110), Column("direction", "Sentido", 80),
    Column("laddr", "IP local", 140), Column("lport", "Puerto", 65),
    Column("raddr", "IP remota", 160), Column("rport", "Puerto", 65,
                                              lambda v: str(v) if v else ""),
    Column("external", "Externa", 70, yes_no), Column("process", "Proceso", 160),
    Column("pid", "PID", 70), Column("rule", "Regla / riesgo", 220),
]
SEVERITY_FILTER = [("Todos los niveles", None)] + [(s, s) for s in SEVERITIES]


class Page(QWidget):
    def __init__(self):
        super().__init__(objectName="page")
        self.layout_ = QVBoxLayout(self)
        self.notice = QLabel(objectName="muted", wordWrap=True)
        self.notice.setTextFormat(Qt.PlainText)
        self.notice.hide()
        self.layout_.addWidget(self.notice)

    def set_notice(self, text: str) -> None:
        self.notice.setText(text)
        self.notice.setVisible(bool(text))


class UsersPage(Page):
    def __init__(self, engine):
        super().__init__()
        self.users = DataTable(
            [Column("name", "Usuario", 170), Column("uid", "UID / SID", 290),
             Column("status", "Estado", 140), Column("admin", "Administrador", 110, yes_no),
             Column("connected", "Conectado", 90, yes_no), Column("groups", "Grupos / permisos", 260),
             Column("last_logon", "Último inicio", 150, time_or_dash),
             Column("info", "Shell / descripción", 200)],
            "usuarios", engine.logs, ("name",))
        self.sessions = DataTable(
            [Column("name", "Usuario", 170), Column("terminal", "Terminal", 140),
             Column("host", "Origen", 180), Column("started", "Inicio", 170, time_or_dash),
             Column("pid", "PID", 80)], "sesiones", engine.logs, ("name", "terminal", "started"))
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(panel("Usuarios locales", self.users))
        splitter.addWidget(panel("Sesiones activas", self.sessions))
        splitter.setSizes([480, 220])
        self.layout_.addWidget(splitter)

    def update_slow(self, snap: dict) -> None:
        connected = {s["name"].lower() for s in snap["sessions"]}
        if snap["users"] is not None:
            self.users.set_rows([{**u, "connected": u["name"].lower() in connected}
                                 for u in snap["users"]])
        self.sessions.set_rows(snap["sessions"])
        self.set_notice(f"No se pudo consultar usuarios: {snap['users_error']}"
                        if snap["users_error"] else "")


class NetworkPage(Page):
    def __init__(self, engine):
        super().__init__()
        self.engine = engine
        self.table = DataTable(CONNECTION_COLUMNS, "conexiones", engine.logs,
                               ("proto", "laddr", "lport", "raddr", "rport", "pid"))
        self.table.add_filter(
            [("Activas", None), ("Establecidas", "ESTABLISHED"), ("Escuchando", "LISTEN"),
             ("Cerradas", "CLOSED"), ("Otros estados", "OTHER")],
            lambda r, v: (r["status"] not in ("ESTABLISHED", "LISTEN", "CLOSED"))
            if v == "OTHER" else r["status"] == v)
        self.table.add_filter([("TCP + UDP", None), ("TCP", "TCP"), ("UDP", "UDP")],
                              lambda r, v: r["proto"] == v)
        self.table.add_filter(
            [("Cualquier destino", None), ("Solo externas", "ext"), ("Sospechosas", "risk")],
            lambda r, v: r["external"] if v == "ext" else bool(r["rule"]))
        self.closed: list[dict] = []
        self.active: list[dict] = []
        self.table.filters[0][0].currentIndexChanged.connect(lambda _: self._feed())

        self.capture_table = DataTable(
            [Column("ip", "IP remota", 240), Column("external", "Externa", 80, yes_no),
             Column("packets", "Paquetes", 100), Column("bytes_in", "Entrada", 130, human_bytes),
             Column("bytes_out", "Salida", 130, human_bytes)],
            "trafico_por_ip", engine.logs, ("ip",), ("bytes_in", Qt.DescendingOrder))
        capture_page = QWidget(objectName="page")
        capture_layout = QVBoxLayout(capture_page)
        controls = QHBoxLayout()
        self.capture_button = QPushButton("Iniciar captura")
        self.capture_button.clicked.connect(self.toggle_capture)
        self.capture_status = QLabel(
            "Cuenta bytes por IP (solo este equipo, sin guardar contenido). "
            "Requiere administrador; en Windows, además Npcap.", objectName="muted")
        controls.addWidget(self.capture_button)
        controls.addWidget(self.capture_status, 1)
        capture_layout.addLayout(controls)
        capture_layout.addWidget(self.capture_table)

        tabs = QTabWidget()
        tabs.addTab(self.table, "Conexiones")
        tabs.addTab(capture_page, "Tráfico por IP (Scapy)")
        self.traffic = QLabel(objectName="muted")
        self.layout_.addWidget(self.traffic)
        self.layout_.addWidget(tabs)

    def _feed(self) -> None:
        closed = self.table.filters[0][0].currentData() == "CLOSED"
        self.table.set_rows(self.closed if closed else self.active)

    def update_fast(self, snap: dict) -> None:
        self.active, self.closed = snap["connections"], snap["closed"]
        self._feed()
        t = snap["traffic"]
        self.traffic.setText(
            f"Entrada {human_bytes(t['in'])}/s · Salida {human_bytes(t['out'])}/s · "
            f"Total recibido {human_bytes(t['total_in'])} · enviado {human_bytes(t['total_out'])}")
        self.capture_table.set_rows(snap["capture"])
        self.set_notice(snap["network_error"])

    def toggle_capture(self) -> None:
        capture = self.engine.capture
        if capture.running:
            capture.stop()
            self.engine.logs.audit("Detuvo la captura de paquetes")
            self.capture_button.setText("Iniciar captura")
            return
        if not is_admin():
            QMessageBox.information(self, "Captura", "La captura necesita ejecutar CyberMonitor "
                                    "como administrador.")
            return
        answer = QMessageBox.question(
            self, "Autorización",
            "¿Confirmás que tenés autorización para analizar el tráfico de este equipo y su red?")
        if answer != QMessageBox.Yes:
            return
        try:
            capture.start()
        except Exception as exc:
            QMessageBox.warning(self, "Captura", f"No se pudo iniciar: {exc}\n\n"
                                "En Windows instalá Npcap desde npcap.com.")
            return
        self.engine.logs.audit("Inició la captura de paquetes (autorización confirmada)")
        self.capture_button.setText("Detener captura")


class ProcessesPage(Page):
    def __init__(self, engine):
        super().__init__()
        self.table = DataTable(
            [Column("pid", "PID", 75), Column("name", "Proceso", 200), Column("user", "Usuario", 160),
             Column("cpu", "CPU %", 75), Column("mem_mb", "RAM MB", 90),
             Column("mem_pct", "RAM %", 75), Column("connections", "Conex.", 70),
             Column("external", "Externas", 75), Column("state", "Estado", 100),
             Column("started", "Inicio", 150, time_or_dash), Column("exe", "Ejecutable", 360)],
            "procesos", engine.logs, ("pid",), ("cpu", Qt.DescendingOrder))
        self.table.add_filter(
            [("Todos", None), ("Anómalos o nuevos", "bad"), ("Con conexiones externas", "ext")],
            lambda r, v: r["state"] in ("Anómalo", "Nuevo") if v == "bad" else r["external"] > 0)
        self.detail = DataTable(CONNECTION_COLUMNS, "conexiones_del_proceso", engine.logs,
                                ("proto", "laddr", "lport", "raddr", "rport"))
        self.info = QLabel("Seleccioná un proceso.", objectName="muted", wordWrap=True)
        self.info.setTextFormat(Qt.PlainText)
        self.connections: list[dict] = []
        bottom = QWidget()
        box = QVBoxLayout(bottom)
        box.setContentsMargins(0, 0, 0, 0)
        box.addWidget(self.info)
        box.addWidget(self.detail)
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(panel("Proceso seleccionado", bottom))
        splitter.setSizes([500, 220])
        self.layout_.addWidget(splitter)
        self.table.view.clicked.connect(lambda _: self.show_detail())

    def update_fast(self, snap: dict) -> None:
        self.connections = snap["connections"]
        rows = [{**p, "severity": max((f[1] for f in p["findings"]),
                                      key=SEVERITIES.index, default="")}
                for p in snap["processes"]]
        self.table.set_rows(rows)
        self.show_detail()

    def show_detail(self) -> None:
        selected = self.table.selected_rows()
        if not selected:
            self.info.setText("Seleccioná un proceso.")
            self.detail.set_rows([])
            return
        proc = selected[0]
        findings = "; ".join(f[2] for f in proc["findings"]) or "sin hallazgos"
        self.info.setText(f"{proc['name']} · PID {proc['pid']} · padre {proc['ppid']} · {findings}")
        self.detail.set_rows([c for c in self.connections if c["pid"] == proc["pid"]])


class LogsPage(Page):
    def __init__(self, engine):
        super().__init__()
        self.engine = engine
        self.table = DataTable(
            [Column("ts", "Fecha y hora", 160, fmt_time), Column("severity", "Nivel", 85),
             Column("category", "Categoría", 190, lambda v: CATEGORIES.get(v, v)),
             Column("source", "Origen", 170), Column("username", "Usuario", 130),
             Column("message", "Mensaje", 600)], "registros", engine.logs, ("id",))
        self.category = self.table.add_filter(
            [("Todas las categorías", None)] + [(v, k) for k, v in CATEGORIES.items()],
            lambda r, v: True)
        self.severity = self.table.add_filter(SEVERITY_FILTER, lambda r, v: True)
        self.period = self.table.add_filter(
            [("Últimas 24 h", 86400), ("Última hora", 3600), ("Últimos 7 días", 604800),
             ("Todo", 0)], lambda r, v: True)
        # La consulta se resuelve en SQLite, así cubre todo el historial.
        for widget in (self.category, self.severity, self.period):
            widget.currentIndexChanged.connect(lambda _: self.reload())
        self.table.search.textChanged.connect(lambda _: self.reload())
        self.layout_.addWidget(self.table)

    def reload(self) -> None:
        period = self.period.currentData()
        self.table.set_rows(self.engine.db.events(
            self.category.currentData(), self.severity.currentData(),
            since=time.time() - period if period else None,
            search=self.table.search.text().strip(), limit=5000))

    def set_sources(self, sources: dict[str, str]) -> None:
        problems = [f"{k}: {v}" for k, v in sources.items() if v != "ok"]
        self.set_notice("Fuentes con limitaciones → " + " · ".join(problems) if problems else "")


class AlertsPage(Page):
    changed = Signal()

    def __init__(self, engine):
        super().__init__()
        self.engine = engine
        self.table = DataTable(
            [Column("last_ts", "Última vez", 155, fmt_time), Column("severity", "Nivel", 85),
             Column("status", "Estado", 90), Column("title", "Alerta", 260),
             Column("message", "Detalle", 520), Column("count", "Veces", 60),
             Column("ts", "Primera vez", 155, fmt_time)], "alertas", engine.logs, ("id",))
        self.status = self.table.add_filter(
            [("Todos los estados", None), ("Nuevas", "nueva"), ("Reconocidas", "reconocida"),
             ("Cerradas", "cerrada")], lambda r, v: r["status"] == v)
        self.table.add_filter(SEVERITY_FILTER, lambda r, v: r["severity"] == v)
        buttons = QHBoxLayout()
        for label, status, everything in (("Reconocer", "reconocida", False),
                                          ("Cerrar", "cerrada", False),
                                          ("Reconocer todas las visibles", "reconocida", True)):
            button = QPushButton(label)
            button.clicked.connect(lambda _, s=status, a=everything: self.mark(s, a))
            buttons.addWidget(button)
        buttons.addStretch()
        self.layout_.addWidget(self.table)
        self.layout_.addLayout(buttons)

    def reload(self) -> None:
        self.table.set_rows(self.engine.db.alerts(limit=5000))

    def mark(self, status: str, everything: bool) -> None:
        rows = self.table.visible_rows() if everything else self.table.selected_rows()
        if not rows:
            return
        self.engine.db.set_alert_status([r["id"] for r in rows], status)
        self.engine.logs.audit(f"Marcó {len(rows)} alertas como {status}")
        self.reload()
        self.changed.emit()


class SettingsPage(Page):
    FIELDS = (
        ("fast_interval", "Actualizar red y procesos cada (s)"),
        ("slow_interval", "Actualizar usuarios y registros cada (s)"),
        ("cpu_threshold", "Umbral de CPU (%)"), ("memory_threshold", "Umbral de RAM (%)"),
        ("sustained_samples", "Muestras seguidas antes de alertar"),
        ("failed_login_count", "Intentos fallidos para alertar"),
        ("failed_login_window", "Ventana de intentos (min)"),
        ("alert_cooldown", "Agrupar alertas repetidas (min)"),
        ("quiet_hours_start", "Horario inusual: desde (hora)"),
        ("quiet_hours_end", "Horario inusual: hasta (hora)"),
        ("retention_days", "Conservar historial (días)"),
    )

    def __init__(self, engine):
        super().__init__()
        self.engine = engine
        settings = engine.settings
        form = QFormLayout()
        self.inputs = {}
        for name, label in self.FIELDS:
            value = getattr(settings, name)
            spin = QDoubleSpinBox() if isinstance(value, float) else QSpinBox()
            low, high = Settings.LIMITS[name]
            spin.setRange(low, high)
            spin.setValue(value)
            self.inputs[name] = spin
            form.addRow(label, spin)
        self.notify_new = QCheckBox("Alertar (INFO) por cada IP externa nueva")
        self.notify_new.setChecked(settings.notify_new_external)
        self.desktop = QCheckBox("Notificaciones de escritorio para HIGH y CRITICAL")
        self.desktop.setChecked(settings.desktop_notifications)
        form.addRow(self.notify_new)
        form.addRow(self.desktop)
        left = QWidget(objectName="page")
        left.setLayout(form)

        self.blocklist = QPlainTextEdit("\n".join(settings.blocklist))
        self.blocklist.setPlaceholderText("Una IP o red por línea, ej:\n203.0.113.7\n198.51.100.0/24")
        self.trusted = QPlainTextEdit("\n".join(settings.trusted_processes))
        self.trusted.setPlaceholderText("Nombre exacto de proceso, uno por línea")
        self.rules = QPlainTextEdit(json.dumps(settings.rules, indent=2, ensure_ascii=False))
        lists = QTabWidget()
        lists.addTab(self.rules, "Reglas de conexión (JSON)")
        lists.addTab(self.blocklist, "Lista de bloqueo")
        lists.addTab(self.trusted, "Procesos de confianza")

        body = QHBoxLayout()
        body.addWidget(left, 2)
        body.addWidget(lists, 3)
        save = QPushButton("Guardar configuración")
        save.clicked.connect(self.save)
        self.layout_.addLayout(body)
        self.layout_.addWidget(save, alignment=Qt.AlignRight)

    def save(self) -> None:
        try:
            rules = json.loads(self.rules.toPlainText() or "[]")
        except ValueError as exc:
            QMessageBox.warning(self, "Configuración", f"El JSON de reglas no es válido: {exc}")
            return
        errors = validate_rules(rules)
        blocklist = self.blocklist.toPlainText().splitlines()
        invalid = parse_networks(blocklist)[1]
        if invalid:
            errors.append("IP/red inválida en la lista de bloqueo: " + ", ".join(invalid[:5]))
        if errors:
            QMessageBox.warning(self, "Configuración", "\n".join(errors[:10]))
            return
        values = {name: spin.value() for name, spin in self.inputs.items()}
        values.update(rules=rules, blocklist=blocklist,
                      trusted_processes=self.trusted.toPlainText().splitlines(),
                      notify_new_external=self.notify_new.isChecked(),
                      desktop_notifications=self.desktop.isChecked())
        try:
            self.engine.apply_settings(values)
        except OSError as exc:
            QMessageBox.warning(self, "Configuración", f"No se pudo guardar: {exc}")
            return
        QMessageBox.information(self, "Configuración", "Guardada y aplicada.")
