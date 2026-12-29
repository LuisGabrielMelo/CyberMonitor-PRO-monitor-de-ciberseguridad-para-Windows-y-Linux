"""Tema oscuro y componentes reutilizables de la interfaz."""
from __future__ import annotations

import html

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFileDialog, QFrame, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QMenu, QMessageBox, QPushButton,
                               QTableView, QVBoxLayout, QWidget)

from logs_manager import fmt_time

BG, PANEL, PANEL2, BORDER = "#0a0f16", "#111925", "#172232", "#243349"
TEXT, MUTED, ACCENT = "#dbe6f3", "#7f93ad", "#22d3ee"
SEVERITY_COLORS = {"INFO": "#60a5fa", "WARNING": "#facc15", "HIGH": "#fb923c",
                   "CRITICAL": "#f43f5e"}

STYLE = f"""
* {{ font-family: 'Segoe UI', 'Inter', 'DejaVu Sans'; font-size: 13px; color: {TEXT}; }}
QMainWindow, QWidget#root, QStackedWidget, QWidget#page {{ background: {BG}; }}
QFrame#sidebar {{ background: {PANEL}; border-right: 1px solid {BORDER}; }}
QFrame#panel, QFrame#card {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 8px; }}
QLabel {{ background: transparent; }}
QLabel#brand {{ font-size: 17px; font-weight: 700; color: {ACCENT}; padding: 6px 10px; }}
QLabel#title {{ font-size: 20px; font-weight: 600; }}
QLabel#muted, QLabel#cardTitle {{ color: {MUTED}; }}
QLabel#cardValue {{ font-size: 26px; font-weight: 700; }}
QPushButton {{ background: {PANEL2}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px 14px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton#nav {{ text-align: left; border: none; background: transparent; padding: 10px 14px; }}
QPushButton#nav:checked {{ background: {PANEL2}; border-left: 3px solid {ACCENT}; color: {ACCENT}; }}
QLineEdit, QComboBox, QPlainTextEdit {{
  background: {PANEL2}; border: 1px solid {BORDER}; border-radius: 6px; padding: 5px 8px;
  selection-background-color: #155e75; }}
QPlainTextEdit {{ font-family: 'Cascadia Mono', 'Consolas', 'DejaVu Sans Mono'; }}
QComboBox QAbstractItemView, QMenu {{ background: {PANEL2}; border: 1px solid {BORDER}; }}
QMenu::item:selected {{ background: #155e75; }}
QTableView {{ background: {PANEL}; alternate-background-color: #141e2c; border: 1px solid {BORDER};
  gridline-color: transparent; selection-background-color: #155e75; }}
QHeaderView::section {{ background: {PANEL2}; color: {MUTED}; border: none;
  border-bottom: 1px solid {BORDER}; padding: 6px; font-weight: 600; }}
QScrollBar:vertical {{ background: {BG}; width: 10px; }}
QScrollBar:horizontal {{ background: {BG}; height: 10px; }}
QScrollBar::handle {{ background: {BORDER}; border-radius: 5px; min-height: 30px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QTabWidget::pane {{ border: none; }}
QTabBar::tab {{ background: {PANEL}; padding: 7px 18px; border: 1px solid {BORDER}; }}
QTabBar::tab:selected {{ background: {PANEL2}; color: {ACCENT}; }}
QStatusBar {{ background: {PANEL}; color: {MUTED}; }}
QScrollArea {{ border: none; background: {BG}; }}
QSplitter::handle {{ background: {BG}; }}
"""


def apply_theme(app) -> None:
    """Fusion con paleta oscura (para controles nativos) más la hoja de estilos."""
    app.setStyle("Fusion")
    palette = QPalette()
    for role, color in ((QPalette.Window, BG), (QPalette.WindowText, TEXT), (QPalette.Base, PANEL2),
                        (QPalette.AlternateBase, PANEL), (QPalette.Text, TEXT),
                        (QPalette.Button, PANEL2), (QPalette.ButtonText, TEXT),
                        (QPalette.ToolTipBase, PANEL2), (QPalette.ToolTipText, TEXT),
                        (QPalette.Highlight, "#155e75"), (QPalette.HighlightedText, TEXT),
                        (QPalette.PlaceholderText, MUTED)):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)


def human_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def time_or_dash(value) -> str:
    return fmt_time(value) if value else "—"


def yes_no(value) -> str:
    return "?" if value is None else ("Sí" if value else "No")


class Column:
    def __init__(self, key: str, title: str, width: int = 120, fmt=None):
        self.key, self.title, self.width, self.fmt = key, title, width, fmt


class DictModel(QAbstractTableModel):
    def __init__(self, columns: list[Column]):
        super().__init__()
        self.columns, self.rows = columns, []

    def set_rows(self, rows: list[dict]) -> None:
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.columns[section].title
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row, column = self.rows[index.row()], self.columns[index.column()]
        value = row.get(column.key)
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            if column.fmt:
                text = column.fmt(value)
            else:
                text = "" if value is None else str(value)
            return f"<qt>{html.escape(text)}</qt>" if role == Qt.ToolTipRole and text else text
        if role == Qt.UserRole:  # valor crudo para ordenar
            if isinstance(value, (int, float)):
                return float(value)
            return str(value or "").lower()
        if role == Qt.ForegroundRole and row.get("severity") in SEVERITY_COLORS:
            if row["severity"] != "INFO" or column.key == "severity":
                return QBrush(QColor(SEVERITY_COLORS[row["severity"]]))
        return None


class DataTable(QWidget):
    """Tabla con búsqueda, filtros, orden, copia y exportación de lo visible."""

    def __init__(self, columns: list[Column], name: str, logs, key_fields: tuple[str, ...],
                 sort: tuple[str, Qt.SortOrder] | None = None):
        super().__init__()
        self.name, self.logs, self.key_fields = name, logs, key_fields
        self.all_rows: list[dict] = []
        self.filters: list[tuple[QComboBox, object]] = []
        self.model = DictModel(columns)
        self.proxy = QSortFilterProxyModel()
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.UserRole)

        self.search = QLineEdit(placeholderText="Buscar…", clearButtonEnabled=True)
        self.search.textChanged.connect(lambda _: self.refresh())
        self.count = QLabel(objectName="muted")
        export = QPushButton("Exportar")
        export.clicked.connect(self.export)
        self.bar = QHBoxLayout()
        self.bar.addWidget(self.search, 1)
        self.bar.addWidget(self.count)
        self.bar.addWidget(export)

        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setAlternatingRowColors(True)
        self.view.setShowGrid(False)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(26)
        header = self.view.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for i, column in enumerate(columns):
            self.view.setColumnWidth(i, column.width)
        if sort:
            index = next(i for i, c in enumerate(columns) if c.key == sort[0])
            self.view.sortByColumn(index, sort[1])
        else:
            header.setSortIndicator(-1, Qt.AscendingOrder)
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._menu)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(self.bar)
        layout.addWidget(self.view)

    def add_filter(self, options: list[tuple[str, object]], predicate) -> QComboBox:
        """predicate(fila, valor) decide si la fila se muestra."""
        combo = QComboBox()
        for label, value in options:
            combo.addItem(label, value)
        combo.currentIndexChanged.connect(lambda _: self.refresh())
        self.filters.append((combo, predicate))
        self.bar.insertWidget(self.bar.count() - 2, combo)
        return combo

    def set_rows(self, rows: list[dict]) -> None:
        self.all_rows = rows
        self.refresh()

    def _key(self, row: dict) -> tuple:
        return tuple(row.get(k) for k in self.key_fields)

    def refresh(self) -> None:
        selected = {self._key(r) for r in self.selected_rows()}
        scroll = self.view.verticalScrollBar().value()
        needle = self.search.text().strip().lower()
        rows = self.all_rows
        for combo, predicate in self.filters:
            value = combo.currentData()
            if value is not None:
                rows = [r for r in rows if predicate(r, value)]
        if needle:
            keys = [c.key for c in self.model.columns]
            formats = {c.key: c.fmt for c in self.model.columns}
            rows = [r for r in rows if any(
                needle in str(formats[k](r.get(k)) if formats[k] else r.get(k, "")).lower()
                for k in keys)]
        self.model.set_rows(rows)
        self.count.setText(f"{len(rows)} de {len(self.all_rows)}")
        if selected:
            selection = self.view.selectionModel()
            for i, row in enumerate(rows):
                if self._key(row) in selected:
                    index = self.proxy.mapFromSource(self.model.index(i, 0))
                    selection.select(index, selection.SelectionFlag.Select
                                     | selection.SelectionFlag.Rows)
        self.view.verticalScrollBar().setValue(scroll)

    def selected_rows(self) -> list[dict]:
        selection = self.view.selectionModel()
        if selection is None:
            return []
        return [self.model.rows[self.proxy.mapToSource(i).row()] for i in selection.selectedRows()]

    def visible_rows(self) -> list[dict]:
        return [self.model.rows[self.proxy.mapToSource(self.proxy.index(i, 0)).row()]
                for i in range(self.proxy.rowCount())]

    def _menu(self, position) -> None:
        index = self.view.indexAt(position)
        if not index.isValid():
            return
        row = self.model.rows[self.proxy.mapToSource(index).row()]
        menu = QMenu(self)
        cell = menu.addAction("Copiar celda")
        line = menu.addAction("Copiar fila")
        chosen = menu.exec(self.view.viewport().mapToGlobal(position))
        if chosen == cell:
            QGuiApplication.clipboard().setText(str(index.data() or ""))
        elif chosen == line:
            QGuiApplication.clipboard().setText(
                "\t".join(str(row.get(c.key, "")) for c in self.model.columns))

    def export(self) -> None:
        path, chosen = QFileDialog.getSaveFileName(
            self, "Exportar", f"{self.name}.csv", "CSV (*.csv);;JSON (*.json)")
        if not path:
            return
        if not path.lower().endswith((".csv", ".json")):
            path += ".json" if "json" in chosen else ".csv"
        rows = [{k: v for k, v in r.items() if k != "findings"} for r in self.visible_rows()]
        try:
            total = self.logs.export(rows, path, self.name)
        except OSError as exc:
            QMessageBox.warning(self, "Exportar", f"No se pudo guardar: {exc}")
            return
        QMessageBox.information(self, "Exportar", f"{total} filas guardadas.")


def panel(title: str, widget: QWidget) -> QFrame:
    frame = QFrame(objectName="panel")
    layout = QVBoxLayout(frame)
    layout.addWidget(QLabel(title, objectName="cardTitle"))
    layout.addWidget(widget, 1)
    return frame


class StatCard(QFrame):
    def __init__(self, title: str):
        super().__init__(objectName="card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.addWidget(QLabel(title, objectName="cardTitle"))
        self.value = QLabel("—", objectName="cardValue")
        layout.addWidget(self.value)

    def set(self, value, color: str = TEXT) -> None:
        self.value.setText(str(value))
        self.value.setStyleSheet(f"color: {color};")
