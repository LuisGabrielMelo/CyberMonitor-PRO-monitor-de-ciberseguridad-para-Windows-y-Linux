"""Panel principal: indicadores, gráficos y alertas recientes."""
from __future__ import annotations

from collections import Counter, deque

import pyqtgraph as pg
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QScrollArea, QVBoxLayout, QWidget

from settings import SEVERITIES
from ui_common import (ACCENT, MUTED, PANEL, SEVERITY_COLORS, TEXT, Column, DataTable, StatCard,
                       panel, time_or_dash)

HEALTH_COLORS = {"NORMAL": "#34d399", "ATENCIÓN": "#facc15", "EN RIESGO": "#fb923c",
                 "CRÍTICO": "#f43f5e"}
HISTORY = 100


def make_plot(series: list[tuple[str, str]], unit: str = "") -> tuple[pg.PlotWidget, list]:
    plot = pg.PlotWidget(background=PANEL)
    plot.setMinimumHeight(180)
    plot.setMouseEnabled(False, False)
    plot.setMenuEnabled(False)
    plot.hideButtons()
    plot.showGrid(y=True, alpha=0.15)
    plot.getAxis("bottom").setStyle(showValues=False)
    for axis in ("left", "bottom"):
        plot.getAxis(axis).setPen(MUTED)
        plot.getAxis(axis).setTextPen(MUTED)
    plot.getAxis("left").enableAutoSIPrefix(False)
    if unit:
        plot.setLabel("left", unit)
    plot.addLegend(offset=(8, 4), colCount=len(series), labelTextColor=TEXT)
    curves = [plot.plot([], [], pen=pg.mkPen(color, width=2), name=name) for name, color in series]
    return plot, curves


class Dashboard(QWidget):
    def __init__(self, logs):
        super().__init__(objectName="page")
        self.cards = {key: StatCard(title) for key, title in (
            ("health", "Estado del equipo"), ("users", "Usuarios conectados"),
            ("processes", "Procesos activos"), ("external", "Conexiones externas"),
            ("ips", "IP externas"), ("events", "Eventos seguridad 24 h"),
            ("critical", "Alertas críticas"))}
        cards = QHBoxLayout()
        for card in self.cards.values():
            cards.addWidget(card)

        self.history = {k: deque(maxlen=HISTORY) for k in ("cpu", "ram", "in", "out", "est", "ext")}
        res_plot, self.res_curves = make_plot([("CPU", ACCENT), ("RAM", "#a78bfa")], "%")
        res_plot.setYRange(0, 135, padding=0)
        net_plot, self.net_curves = make_plot([("Entrada", "#34d399"), ("Salida", "#fb923c")],
                                              "KB/s")
        conn_plot, self.conn_curves = make_plot([("Establecidas", ACCENT), ("Externas", "#f43f5e")])
        self.auto_plots = ((net_plot, ("in", "out")), (conn_plot, ("est", "ext")))

        self.sev_plot = pg.PlotWidget(background=PANEL)
        self.sev_plot.setMouseEnabled(False, False)
        self.sev_plot.setMenuEnabled(False)
        self.sev_plot.hideButtons()
        self.sev_plot.getAxis("bottom").setTicks([list(enumerate(SEVERITIES))])
        for axis in ("left", "bottom"):
            self.sev_plot.getAxis(axis).setPen(MUTED)
            self.sev_plot.getAxis(axis).setTextPen(MUTED)
        self.bars = pg.BarGraphItem(x=list(range(4)), height=[0] * 4, width=0.6,
                                    brushes=[SEVERITY_COLORS[s] for s in SEVERITIES])
        self.sev_plot.addItem(self.bars)

        charts = QGridLayout()
        charts.addWidget(panel("CPU y memoria", res_plot), 0, 0)
        charts.addWidget(panel("Tráfico de red", net_plot), 0, 1)
        charts.addWidget(panel("Conexiones", conn_plot), 1, 0)
        charts.addWidget(panel("Alertas abiertas por nivel (24 h)", self.sev_plot), 1, 1)

        self.alerts = DataTable(
            [Column("last_ts", "Fecha", 145, time_or_dash), Column("severity", "Nivel", 80),
             Column("title", "Alerta", 180), Column("message", "Detalle", 500)],
            "alertas_recientes", logs, ("id",))
        self.ips = DataTable(
            [Column("ip", "IP externa", 140), Column("count", "Conexiones", 100),
             Column("processes", "Procesos", 220)],
            "ip_externas", logs, ("ip",), ("count", Qt.DescendingOrder))
        tables = QHBoxLayout()
        alerts_panel, ips_panel = panel("Alertas recientes", self.alerts), panel(
            "IP externas activas", self.ips)
        alerts_panel.setMinimumHeight(300)
        tables.addWidget(alerts_panel, 3)
        tables.addWidget(ips_panel, 2)

        content = QWidget(objectName="page")
        layout = QVBoxLayout(content)
        layout.addLayout(cards)
        layout.addLayout(charts)
        layout.addLayout(tables)
        scroll = QScrollArea(widgetResizable=True)
        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def set_sessions(self, sessions: list[dict]) -> None:
        names = {s["name"] for s in sessions}
        self.cards["users"].set(len(names))
        self.cards["users"].setToolTip(", ".join(sorted(names)) or "Sin sesiones interactivas")

    def update_fast(self, snap: dict) -> None:
        connections = snap["connections"]
        external = [c for c in connections if c["external"]]
        critical = snap["alert_counts"]["CRITICAL"]
        self.cards["health"].set(snap["health"], HEALTH_COLORS[snap["health"]])
        self.cards["processes"].set(len(snap["processes"]))
        self.cards["external"].set(len(external))
        self.cards["ips"].set(len(snap["external_ips"]))
        self.cards["events"].set(snap["security_events"])
        self.cards["critical"].set(critical, SEVERITY_COLORS["CRITICAL"] if critical else TEXT)

        values = {"cpu": snap["cpu"], "ram": snap["memory"], "in": snap["traffic"]["in"] / 1024,
                  "out": snap["traffic"]["out"] / 1024,
                  "est": sum(c["status"] == "ESTABLISHED" for c in connections),
                  "ext": len(external)}
        for key, value in values.items():
            self.history[key].append(value)
        for curves, keys in ((self.res_curves, ("cpu", "ram")), (self.net_curves, ("in", "out")),
                             (self.conn_curves, ("est", "ext"))):
            for curve, key in zip(curves, keys):
                curve.setData(list(self.history[key]))
        for plot, keys in self.auto_plots:  # margen superior para que la leyenda no tape datos
            top = max(max(self.history[k]) for k in keys)
            plot.setYRange(0, max(top * 1.35, 5), padding=0)
        heights = [snap["alert_counts"][s] for s in SEVERITIES]
        self.bars.setOpts(height=heights)
        self.sev_plot.setYRange(0, max(max(heights) * 1.15, 4))

        self.alerts.set_rows(snap["recent_alerts"])
        counts = Counter(c["raddr"] for c in external)
        names: dict[str, set] = {}
        for c in external:
            names.setdefault(c["raddr"], set()).add(c["process"] or "?")
        self.ips.set_rows([{"ip": ip, "count": n, "processes": ", ".join(sorted(names[ip]))}
                           for ip, n in counts.items()])
