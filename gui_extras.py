# gui_extras.py
"""
Timestomping + Suspicious Paths tabs and the Intel menu. Kept in its own module so
window.py only needs:   from gui_extras import attach_extra_tabs   and one call at
the end of MainWindow.__init__:   attach_extra_tabs(self)
"""
import os
from datetime import datetime

from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex, QSortFilterProxyModel
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QMessageBox,
    QPlainTextEdit, QPushButton, QSpinBox, QSplitter, QTableView, QVBoxLayout, QWidget,
)

import path_intel
from correlator import dict_to_witness_event
from mft_parser import MftFormatError, parse_mft_csv
from store import get_all_events
from timestomp_detector import detect_timestomping

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE_LIST = os.path.join(HERE, "blog_sources.txt")

TIMESTOMP_COLUMNS = ["severity", "host", "path", "indicators", "si_created", "fn_created"]
INTEL_COLUMNS = ["severity", "host", "path", "tier", "source_count", "artifact_types", "sources"]


class DictTableModel(QAbstractTableModel):
    """Read-only table over a list of dicts. Numbers sort as numbers (UserRole)."""

    def __init__(self, rows, columns):
        super().__init__()
        self.rows, self.columns = rows, columns

    def rowCount(self, parent=QModelIndex()):
        return len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.columns)

    @staticmethod
    def _text(value):
        if value is None:
            return ""
        if isinstance(value, (list, tuple, set)):
            return ", ".join(str(v) for v in value)
        if isinstance(value, datetime):
            return value.isoformat(sep=" ", timespec="seconds")
        return str(value)

    def data(self, index, role=Qt.DisplayRole):
        value = self.rows[index.row()].get(self.columns[index.column()])
        if role == Qt.DisplayRole:
            return self._text(value)
        if role == Qt.UserRole:
            return value if isinstance(value, (int, float)) else self._text(value)
        return None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.columns[section]
        return None


def _table_with_detail(model, detail_placeholder):
    """A sortable table over `model` with a read-only detail pane underneath."""
    proxy = QSortFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.setSortRole(Qt.UserRole)
    table = QTableView()
    table.setModel(proxy)
    table.setSortingEnabled(True)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QTableView.SelectRows)
    table.setEditTriggers(QTableView.NoEditTriggers)
    detail = QPlainTextEdit()
    detail.setReadOnly(True)
    detail.setPlaceholderText(detail_placeholder)
    return table, proxy, detail


def _tab(top_widgets, table, detail):
    top = QWidget()
    row = QHBoxLayout()
    for w in top_widgets:
        row.addWidget(w)
    lay = QVBoxLayout(top)
    lay.addLayout(row)
    lay.addWidget(table)
    splitter = QSplitter(Qt.Vertical)
    splitter.addWidget(top)
    splitter.addWidget(detail)
    splitter.setSizes([450, 200])
    container = QWidget()
    QVBoxLayout(container).addWidget(splitter)
    return container


def _load_events():
    return [dict_to_witness_event(r) for r in get_all_events()]


def _set_rows(table, proxy, model_attr_owner, rows, columns):
    model = DictTableModel(rows, columns)
    setattr(model_attr_owner, "_model_keepalive", model)        # keep a Python reference alive
    proxy.setSourceModel(model)
    table.resizeColumnsToContents()
    return model


# ------------------------------------------------------------------ Timestomping tab
def _build_timestomp_tab(w):
    w.timestomp_findings = []
    w.timestomp_table, w.timestomp_proxy, w.timestomp_detail = _table_with_detail(
        DictTableModel([], TIMESTOMP_COLUMNS), "Select a finding to see why it scored what it did.")

    info = QLabel("Files whose $STANDARD_INFORMATION times disagree with $FILE_NAME, scored with execution "
                  "evidence from the other artifacts. Import an MFTECmd CSV first (Intel menu).")
    info.setWordWrap(True)
    run = QPushButton("Run Timestomp Detection")

    def on_run():
        w.timestomp_findings = detect_timestomping(_load_events())
        rows = [dict(f, indicators=f["indicators"]) for f in w.timestomp_findings]
        _set_rows(w.timestomp_table, w.timestomp_proxy, w, rows, TIMESTOMP_COLUMNS)
        w.timestomp_detail.clear()
        if not rows:
            QMessageBox.information(w, "Timestomp detection",
                                    "No findings. Import an MFTECmd CSV (Intel menu) if you haven't yet.")

    def on_select(*_):
        idx = w.timestomp_table.selectionModel().selectedRows()
        if not idx:
            return
        f = w.timestomp_findings[w.timestomp_proxy.mapToSource(idx[0]).row()]
        lines = [f["path"], f"severity {f['severity']}   indicators: {', '.join(f['indicators'])}", "",
                 "Why:"] + [f"  - {e}" for e in f["evidence"]] + ["", "Related records:"]
        lines += [f"  {m.artifact_type:9} {m.event_type:18} {m.timestamp:%Y-%m-%d %H:%M:%S}" for m in f["members"]]
        w.timestomp_detail.setPlainText("\n".join(lines))

    run.clicked.connect(on_run)
    w.timestomp_table.selectionModel().selectionChanged.connect(on_select)
    return _tab([info, run], w.timestomp_table, w.timestomp_detail)


# ------------------------------------------------------------------ Suspicious Paths tab
def _build_intel_tab(w):
    w.intel_findings = []
    w.intel_table, w.intel_proxy, w.intel_detail = _table_with_detail(
        DictTableModel([], INTEL_COLUMNS), "Select a finding to see which articles name this path.")

    info = QLabel("Execution paths seen in your logs that security blogs name as abused by malware or tools. "
                  "Refresh the blog intelligence from the Intel menu first.")
    info.setWordWrap(True)
    min_sources = QSpinBox()
    min_sources.setRange(1, 20)
    min_sources.setPrefix("min blog sources: ")
    run = QPushButton("Match Logs Against Path Intelligence")

    def on_run():
        intel = path_intel.load_intel()
        if not intel:
            QMessageBox.information(w, "Path intelligence",
                                    "No path intelligence stored yet.\nUse Intel -> Refresh path intelligence from blogs.")
            return
        w.intel_findings = path_intel.match_intel(_load_events(), intel, min_sources=min_sources.value())
        _set_rows(w.intel_table, w.intel_proxy, w, w.intel_findings, INTEL_COLUMNS)
        w.intel_detail.clear()
        QMessageBox.information(w, "Path intelligence",
                                f"{len(w.intel_findings)} suspicious path(s) matched {len(intel)} known abused paths.")

    def on_select(*_):
        idx = w.intel_table.selectionModel().selectedRows()
        if not idx:
            return
        f = w.intel_findings[w.intel_proxy.mapToSource(idx[0]).row()]
        lines = [f["path"], f"tier: {f['tier']}   severity {f['severity']}   seen in: {', '.join(f['artifact_types'])}",
                 f"matched intel pattern: {f['pattern']}", "", "Named by:"] + [f"  - {u}" for u in f["sources"]]
        lines += ["", "Context from one article (verify before acting):", f"  ...{f['snippet']}..."]
        w.intel_detail.setPlainText("\n".join(lines))

    run.clicked.connect(on_run)
    w.intel_table.selectionModel().selectionChanged.connect(on_select)
    return _tab([info, min_sources, run], w.intel_table, w.intel_detail)


# ------------------------------------------------------------------ menu actions
def _import_mft(w):
    path, _ = QFileDialog.getOpenFileName(w, "Select MFTECmd CSV", "", "CSV Files (*.csv)")
    if not path:
        return
    host = w._ask_host()
    drive, ok = QInputDialog.getText(w, "Drive", "Drive letter this $MFT came from:", text="C:")
    if not ok or not drive:
        return
    stats = {}
    QApplication.setOverrideCursor(Qt.WaitCursor)
    try:
        events = parse_mft_csv(path, host, drive.strip(), stats=stats)
    except MftFormatError as e:
        QApplication.restoreOverrideCursor()
        QMessageBox.warning(w, "Not an MFTECmd CSV", str(e))
        return
    QApplication.restoreOverrideCursor()
    w._save_and_refresh(events, (f"MFT: read {stats['rows_read']:,} rows, {stats['executable_rows']:,} executable/script "
                                 f"files; {stats['kept']:,} show timestomp indicators "
                                 f"({stats['skipped_noisy']:,} OS-servicing files skipped)."))


def _refresh_intel(w):
    source_file = DEFAULT_SOURCE_LIST
    if not os.path.exists(source_file):
        source_file, _ = QFileDialog.getOpenFileName(w, "Select blog source list (one URL per line)", "", "Text (*.txt)")
        if not source_file:
            return
    urls = path_intel.read_source_list(source_file)
    if not urls:
        QMessageBox.information(w, "Path intelligence", "The source list has no URLs.")
        return
    if QMessageBox.question(w, "Refresh path intelligence",
                            f"Fetch {len(urls)} page(s)? Requests are spaced ~2 s apart and honour robots.txt.") \
            != QMessageBox.Yes:
        return
    QApplication.setOverrideCursor(Qt.WaitCursor)
    try:
        results = path_intel.refresh_intel(urls, progress=lambda r: QApplication.processEvents())
    finally:
        QApplication.restoreOverrideCursor()
    ok = sum(1 for r in results if r["status"] == "ok")
    lines = [f"{'OK ' if r['status'] == 'ok' else 'ERR'} {r['paths']:4} paths  {r['url']}"
             + (f"  ({r['error']})" if r["error"] else "") for r in results]
    QMessageBox.information(w, "Path intelligence refreshed",
                            f"{ok}/{len(results)} pages fetched; {len(path_intel.load_intel())} distinct paths stored.\n\n"
                            + "\n".join(lines))


def attach_extra_tabs(w):
    """Call once at the end of MainWindow.__init__."""
    w.tabs.addTab(_build_timestomp_tab(w), "Timestomping")
    w.tabs.addTab(_build_intel_tab(w), "Suspicious Paths")
    menu = w.menuBar().addMenu("Intel")
    for label, fn in (("Import MFT CSV (MFTECmd)...", _import_mft),
                      ("Refresh path intelligence from blogs...", _refresh_intel)):
        action = menu.addAction(label)
        action.triggered.connect(lambda _=False, f=fn: f(w))
