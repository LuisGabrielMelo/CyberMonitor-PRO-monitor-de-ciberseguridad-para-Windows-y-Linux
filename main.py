"""CyberMonitor PRO — punto de entrada."""
from __future__ import annotations

import ctypes
import logging
import subprocess
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from PySide6.QtCore import QLockFile, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QButtonGroup, QFileDialog, QFrame, QHBoxLayout,
                               QLabel, QMainWindow, QMessageBox, QPushButton, QStackedWidget,
                               QSystemTrayIcon, QVBoxLayout, QWidget)

from dashboard import Dashboard
from engine import Engine
from pages import AlertsPage, LogsPage, NetworkPage, ProcessesPage, SettingsPage, UsersPage
from settings import APP_NAME, APP_VERSION, IS_WINDOWS, data_dir, is_admin
from ui_common import ACCENT, apply_theme

log = logging.getLogger("cybermonitor")


class Worker(QThread):
    """Repite una tarea de monitorización fuera del hilo de la interfaz."""
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, task, interval):
        super().__init__()
        self.task, self.interval = task, interval
        self.paused = False
        self._wake = threading.Event()
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            if not self.paused:
                try:
                    self.result.emit(self.task())
                except Exception as exc:  # un fallo puntual no detiene la monitorización
                    log.exception("Error en la monitorización")
                    self.failed.emit(str(exc))
            self._wake.wait(self.interval())
            self._wake.clear()

    def refresh(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()


def app_icon() -> QIcon:
    pixmap = QPixmap(64, 64)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setBrush(QColor(ACCENT))
    painter.setPen(QColor(ACCENT))
    painter.drawEllipse(6, 6, 52, 52)
    painter.setBrush(QColor("#0a0f16"))
    painter.drawEllipse(18, 18, 28, 28)
    painter.end()
    return QIcon(pixmap)


class MainWindow(QMainWindow):
    def __init__(self, engine: Engine, start: bool = True):
        super().__init__()
        self.engine = engine
        self.setWindowTitle(f"{APP_NAME} {APP_VERSION}")
        self.resize(1440, 900)
        self.setWindowIcon(app_icon())

        self.dashboard = Dashboard(engine.logs)
        self.users = UsersPage(engine)
        self.network = NetworkPage(engine)
        self.processes = ProcessesPage(engine)
        self.logs_page = LogsPage(engine)
        self.alerts_page = AlertsPage(engine)
        self.settings_page = SettingsPage(engine)

        sidebar = QFrame(objectName="sidebar")
        sidebar.setFixedWidth(232)
        side = QVBoxLayout(sidebar)
        side.addWidget(QLabel("◉ CyberMonitor PRO", objectName="brand"))
        self.stack = QStackedWidget()
        self.title = QLabel(objectName="title")
        group = QButtonGroup(self)
        self.nav = []
        pages = (("Panel SOC", self.dashboard), ("Usuarios", self.users), ("Red", self.network),
                 ("Procesos", self.processes), ("Registros", self.logs_page),
                 ("Alertas", self.alerts_page), ("Configuración", self.settings_page))
        for index, (name, page) in enumerate(pages):
            self.stack.addWidget(page)
            button = QPushButton(name, objectName="nav", checkable=True)
            button.clicked.connect(lambda _, i=index, n=name: self.show_page(i, n))
            group.addButton(button)
            side.addWidget(button)
            self.nav.append(button)
        side.addStretch()
        side.addWidget(QLabel("Modo solo lectura", objectName="muted"))
        side.addWidget(QLabel("Administrador" if is_admin() else "Usuario estándar",
                              objectName="muted"))
        if IS_WINDOWS and not is_admin():
            elevate = QPushButton("Reiniciar como admin")
            elevate.clicked.connect(self.relaunch_as_admin)
            side.addWidget(elevate)

        header = QHBoxLayout()
        header.addWidget(self.title)
        header.addStretch()
        self.pause_button = QPushButton("Pausar", checkable=True)
        self.pause_button.toggled.connect(self.set_paused)
        refresh = QPushButton("Actualizar ahora")
        refresh.clicked.connect(self.refresh_now)
        report = QPushButton("Informe completo")
        report.clicked.connect(self.export_report)
        for widget in (self.pause_button, refresh, report):
            header.addWidget(widget)

        right = QVBoxLayout()
        right.addLayout(header)
        right.addWidget(self.stack)
        root = QWidget(objectName="root")
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 10, 0)
        layout.addWidget(sidebar)
        layout.addLayout(right)
        self.setCentralWidget(root)

        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(app_icon(), self)
            self.tray.setToolTip(APP_NAME)
            self.tray.show()

        self.last_fast: dict | None = None
        self.last_slow: dict | None = None
        self.fast = Worker(engine.fast_tick, lambda: engine.settings.fast_interval)
        self.slow = Worker(engine.slow_tick, lambda: engine.settings.slow_interval)
        self.fast.result.connect(self.on_fast)
        self.slow.result.connect(self.on_slow)
        for worker in (self.fast, self.slow):
            worker.failed.connect(
                lambda m: self.statusBar().showMessage(f"Error de monitorización: {m}", 10000))
        self.alerts_page.changed.connect(self.fast.refresh)
        self.history_timer = QTimer(self, interval=5000)
        self.history_timer.timeout.connect(self.reload_history)
        self.nav[0].setChecked(True)
        self.show_page(0, "Panel SOC")
        if start:
            self.fast.start()
            self.slow.start()
            self.history_timer.start()
            self.statusBar().showMessage("Recopilando datos del equipo…")

    def show_page(self, index: int, name: str) -> None:
        self.stack.setCurrentIndex(index)
        self.title.setText(name)
        self.reload_history()

    def reload_history(self) -> None:
        current = self.stack.currentWidget()
        if current in (self.logs_page, self.alerts_page):
            current.reload()

    def on_fast(self, snap: dict) -> None:
        self.last_fast = snap
        for page in (self.dashboard, self.network, self.processes):
            page.update_fast(snap)
        self.statusBar().showMessage(
            f"Actualizado · {len(snap['processes'])} procesos · "
            f"{len(snap['connections'])} conexiones · estado {snap['health']}")
        serious = [n for n in snap["notifications"] if n["severity"] in ("HIGH", "CRITICAL")]
        if serious and self.tray and self.engine.settings.desktop_notifications:
            first = serious[0]
            extra = f" (+{len(serious) - 1} más)" if len(serious) > 1 else ""
            self.tray.showMessage(f"{first['severity']}: {first['title']}{extra}", first["message"])

    def on_slow(self, snap: dict) -> None:
        self.last_slow = snap
        self.users.update_slow(snap)
        self.dashboard.set_sessions(snap["sessions"])
        self.logs_page.set_sources(snap["sources"])

    def set_paused(self, paused: bool) -> None:
        self.fast.paused = self.slow.paused = paused
        self.pause_button.setText("Reanudar" if paused else "Pausar")
        self.engine.logs.audit("Pausó la monitorización" if paused else "Reanudó la monitorización")
        if not paused:
            self.refresh_now()

    def refresh_now(self) -> None:
        self.fast.refresh()
        self.slow.refresh()

    def export_report(self) -> None:
        path, chosen = QFileDialog.getSaveFileName(
            self, "Informe completo", "informe_cybermonitor.html", "HTML (*.html);;JSON (*.json)")
        if not path:
            return
        if not path.lower().endswith((".html", ".json")):
            path += ".json" if "json" in chosen else ".html"
        fast, slow = self.last_fast or {}, self.last_slow or {}
        processes = [{k: v for k, v in p.items() if k != "findings"}
                     for p in fast.get("processes", [])]
        try:
            self.engine.logs.export_report(path, {
                "Alertas": self.engine.db.alerts(limit=500),
                "Usuarios": slow.get("users") or [],
                "Sesiones": slow.get("sessions") or [],
                "Conexiones": fast.get("connections", []),
                "Procesos": processes,
                "Eventos recientes": self.engine.db.events(limit=1000),
            })
        except OSError as exc:
            QMessageBox.warning(self, "Informe", f"No se pudo guardar: {exc}")
            return
        QMessageBox.information(self, "Informe", "Informe generado.")

    def relaunch_as_admin(self) -> None:
        """Pide elevación (UAC) solo cuando el usuario lo solicita."""
        args = [] if getattr(sys, "frozen", False) else [str(Path(__file__).resolve())]
        args.append("--elevated")
        self.engine.logs.audit("Solicitó reiniciar como administrador")
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, subprocess.list2cmdline(args), None, 1)
        if result > 32:  # valores menores: el usuario canceló el UAC
            self.close()

    def closeEvent(self, event) -> None:
        self.hide()
        self.history_timer.stop()
        for worker in (self.fast, self.slow):
            worker.stop()
        for worker in (self.fast, self.slow):
            worker.wait(95000)
        if self.tray:
            self.tray.hide()
        self.engine.shutdown()
        event.accept()


def main() -> int:
    folder = data_dir()
    handler = RotatingFileHandler(folder / "app.log", maxBytes=1_000_000, backupCount=3,
                                  encoding="utf-8")
    logging.basicConfig(level=logging.INFO, handlers=[handler, logging.StreamHandler()],
                        format="%(asctime)s %(levelname)s %(message)s")
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    apply_theme(app)
    lock = QLockFile(str(folder / "app.lock"))
    if not lock.tryLock(90000 if "--elevated" in sys.argv else 500):
        QMessageBox.information(None, APP_NAME, "CyberMonitor PRO ya está en ejecución.")
        return 0
    window = MainWindow(Engine())
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
