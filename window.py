# gui/main_window.py

import sys
from evtx_sequence_scanner import scan_all_record_ids
from correlator import detect_recordid_gaps

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QTableView, QVBoxLayout, QWidget, QLineEdit,
    QFileDialog, QMessageBox, QInputDialog, QTabWidget, QPushButton, QHBoxLayout, QLabel, QSplitter
)
from PySide6.QtGui import QAction, QColor
from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex, QSortFilterProxyModel

from correlator import dict_to_witness_event
from store import get_all_events, save_events, init_db
from anamoly_detector import detect_anomalies

from eventlogparser import parse_evtx_file
from prefetch_parser import parse_prefetch_csv
from shimcache_parser import parse_shimcache_csv
from amcache_parser import parse_amcache_csv
from sysmon_parser import parse_sysmon_file
from gui_extras import attach_extra_tabs


EVENT_COLUMNS = ["host", "artifact_type", "event_type", "timestamp", "full_path", "filename", "sha1"]
FINDING_COLUMNS = ["severity", "entity", "host", "present_artifacts", "missing_artifacts", "evidence"]
GAP_COLUMNS = ["host", "channel", "gap_start_record_id", "gap_end_record_id", "records_missing", "before_timestamp", "after_timestamp"]

# ----------------------------------------------------------------------
# Table model for raw events
# ----------------------------------------------------------------------



class GapsTableModel(QAbstractTableModel):
    def __init__(self, gaps: list):
        super().__init__()
        self.gaps = gaps

    def rowCount(self, parent=QModelIndex()):
        return len(self.gaps)

    def columnCount(self, parent=QModelIndex()):
        return len(GAP_COLUMNS)

    def data(self, index, role=Qt.DisplayRole):
        if role != Qt.DisplayRole:
            return None
        gap = self.gaps[index.row()]
        col_name = GAP_COLUMNS[index.column()]
        value = gap.get(col_name)
        return str(value) if value is not None else ""

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role != Qt.DisplayRole:
            return None
        if orientation == Qt.Horizontal:
            return GAP_COLUMNS[section]
        return str(section)
    
class EventTableModel(QAbstractTableModel):
    def __init__(self, events: list):
        super().__init__()
        self.events = events

    def rowCount(self, parent=QModelIndex()):
        return len(self.events)

    def columnCount(self, parent=QModelIndex()):
        return len(EVENT_COLUMNS)

    def data(self, index, role=Qt.DisplayRole):
        if role != Qt.DisplayRole:
            return None
        event = self.events[index.row()]
        col_name = EVENT_COLUMNS[index.column()]
        value = getattr(event, col_name)
        return str(value) if value is not None else ""

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role != Qt.DisplayRole:
            return None
        if orientation == Qt.Horizontal:
            return EVENT_COLUMNS[section]
        return str(section)


# ----------------------------------------------------------------------
# Table model for anomaly findings, with severity-based coloring
# ----------------------------------------------------------------------
class FindingsTableModel(QAbstractTableModel):
    def __init__(self, findings: list):
        super().__init__()
        self.findings = findings

    def rowCount(self, parent=QModelIndex()):
        return len(self.findings)

    def columnCount(self, parent=QModelIndex()):
        return len(FINDING_COLUMNS)

    def data(self, index, role=Qt.DisplayRole):
        finding = self.findings[index.row()]
        col_name = FINDING_COLUMNS[index.column()]

        if role == Qt.DisplayRole:
            value = finding.get(col_name)
            if isinstance(value, (set, list)):
                value = ", ".join(sorted(str(v) for v in value))
            return str(value) if value is not None else ""

        #if role == Qt.BackgroundRole:
            #severity = finding.get("severity", 0)
            #if severity >= 50:
             #   return QColor(255, 205, 205)   # red-ish: high suspicion
            #elif severity >= 20:
             #   return QColor(255, 205, 205)   # red: worth a look
            #else:
             #   return QColor(220, 255, 220)   # green: low/explained

        return None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role != Qt.DisplayRole:
            return None
        if orientation == Qt.Horizontal:
            return FINDING_COLUMNS[section]
        return str(section)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        init_db()
        self.current_findings = []
        
        

        self.setWindowTitle("Timeline Anomaly Detector")
        self.resize(1300, 750)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_events_tab(), "All Events")
        self.tabs.addTab(self._build_findings_tab(), "Anomaly Findings")
        self.tabs.addTab(self._build_gaps_tab(), "Log Integrity")

        self.setCentralWidget(self.tabs)
        self._build_menu()
        attach_extra_tabs(self)

    # ------------------------------------------------------------------
    # Events tab
    # ------------------------------------------------------------------
    
    def _build_gaps_tab(self) -> QWidget:
        self.gaps_model = GapsTableModel([])
        self.gaps_table = QTableView()
        self.gaps_table.setModel(self.gaps_model)
        self.gaps_table.setSortingEnabled(True)
        self.gaps_table.setAlternatingRowColors(True)

        info_label = QLabel(
            "Checks whether each log channel's RecordID sequence is fully continuous.\n"
            "Any row here means records are missing from that channel — either a normal\n"
            "log rotation/export boundary, or (rarely) surgical tampering."
        )

        layout = QVBoxLayout()
        layout.addWidget(info_label)
        layout.addWidget(self.gaps_table)

        container = QWidget()
        container.setLayout(layout)
        return container
    
    def _build_events_tab(self) -> QWidget:
        rows = get_all_events()
        events = [dict_to_witness_event(r) for r in rows]

        self.event_model = EventTableModel(events)
        self.event_proxy = QSortFilterProxyModel()
        self.event_proxy.setSourceModel(self.event_model)
        self.event_proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.event_proxy.setFilterKeyColumn(-1)

        self.event_table = QTableView()
        self.event_table.setModel(self.event_proxy)
        self.event_table.setSortingEnabled(True)
        self.event_table.setAlternatingRowColors(True)

        self.event_search = QLineEdit()
        self.event_search.setPlaceholderText("Filter events (any column)...")
        self.event_search.textChanged.connect(self.event_proxy.setFilterFixedString)

        layout = QVBoxLayout()
        layout.addWidget(self.event_search)
        layout.addWidget(self.event_table)

        container = QWidget()
        container.setLayout(layout)
        return container

    def _build_findings_tab(self) -> QWidget:
        self.findings_model = FindingsTableModel([])
        self.findings_proxy = QSortFilterProxyModel()
        self.findings_proxy.setSourceModel(self.findings_model)
        self.findings_proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.findings_proxy.setFilterKeyColumn(-1)

        self.findings_table = QTableView()
        self.findings_table.setModel(self.findings_proxy)
        self.findings_table.setSortingEnabled(True)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.setSelectionBehavior(QTableView.SelectRows)
        self.findings_table.selectionModel().selectionChanged.connect(self._on_finding_selected) if self.findings_table.selectionModel() else None

        self.findings_search = QLineEdit()
        self.findings_search.setPlaceholderText("Filter findings (any column)...")
        self.findings_search.textChanged.connect(self.findings_proxy.setFilterFixedString)

        run_button = QPushButton("Run Anomaly Detection")
        run_button.clicked.connect(self._run_detection)

        top_row = QHBoxLayout()
        top_row.addWidget(self.findings_search)
        top_row.addWidget(run_button)

        top_container = QWidget()
        top_layout = QVBoxLayout()
        top_layout.addLayout(top_row)
        top_layout.addWidget(self.findings_table)
        top_container.setLayout(top_layout)

        # Detail pane: shows the raw WitnessEvents for whichever finding is selected above
        self.detail_model = EventTableModel([])
        self.detail_table = QTableView()
        self.detail_table.setModel(self.detail_model)
        self.detail_table.setAlternatingRowColors(True)

        bottom_container = QWidget()
        bottom_layout = QVBoxLayout()
        bottom_layout.addWidget(QLabel("Evidence — raw events for selected finding:"))
        bottom_layout.addWidget(self.detail_table)
        bottom_container.setLayout(bottom_layout)

        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(top_container)
        splitter.addWidget(bottom_container)
        splitter.setSizes([450, 250])

        layout = QVBoxLayout()
        layout.addWidget(splitter)

        container = QWidget()
        container.setLayout(layout)
        return container


    def _run_detection(self):
        rows = get_all_events()
        events = [dict_to_witness_event(r) for r in rows]

        self.current_findings = detect_anomalies(events)   # keep a reference for selection lookups

        self.findings_model = FindingsTableModel(self.current_findings)
        self.findings_proxy.setSourceModel(self.findings_model)
        self.findings_table.resizeColumnsToContents()


        QMessageBox.information(self, "Detection complete", f"Found {len(self.current_findings)} anomaly candidate(s)")


    def _on_finding_selected(self, selected, deselected):
        indexes = self.findings_table.selectionModel().selectedRows()
        if not indexes:
            return

        # Map from the filtered/sorted proxy row back to the real underlying finding
        proxy_index = indexes[0]
        source_index = self.findings_proxy.mapToSource(proxy_index)
        finding = self.current_findings[source_index.row()]

        member_events = finding.get("members", [])
        self.detail_model = EventTableModel(member_events)
        self.detail_table.setModel(self.detail_model)
        self.detail_table.resizeColumnsToContents()
    # ------------------------------------------------------------------
    # Import menu
    # ------------------------------------------------------------------
    def _build_menu(self):
        menu = self.menuBar().addMenu("Import")

        import_actions = [
            ("Import Event Log (.evtx)...", self._import_eventlog),
            ("Import Prefetch CSV (PECmd)...", self._import_prefetch),
            ("Import ShimCache CSV (AppCompatCacheParser)...", self._import_shimcache),
            ("Import Amcache CSV (AmcacheParser)...", self._import_amcache),
            ("Import Sysmon (.evtx)...", self._import_sysmon),
            ("Scan EVTX for RecordID Gaps...", self._scan_gaps),
              
        ]

        for label, handler in import_actions:
            action = QAction(label, self)
            action.triggered.connect(handler)
            menu.addAction(action)

    def _import_eventlog(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select .evtx file", "", "EVTX Files (*.evtx)")
        if not path:
            return
        events = parse_evtx_file(path)
        self._save_and_refresh(events, f"Imported {len(events)} event log entries")
    
    def _import_sysmon(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Sysmon .evtx file", "", "EVTX Files (*.evtx)")
        if not path:
            return
        events = parse_sysmon_file(path)
        self._save_and_refresh(events, f"Imported {len(events)} sysmon entries")

    def _import_prefetch(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select PECmd CSV", "", "CSV Files (*.csv)")
        if not path:
            return
        host = self._ask_host()
        events = parse_prefetch_csv(path, host=host)
        self._save_and_refresh(events, f"Imported {len(events)} prefetch entries")

    def _import_shimcache(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select AppCompatCacheParser CSV", "", "CSV Files (*.csv)")
        if not path:
            return
        host = self._ask_host()
        events = parse_shimcache_csv(path, host=host)
        self._save_and_refresh(events, f"Imported {len(events)} shimcache entries")

    def _import_amcache(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select AmcacheParser UnassociatedFileEntries CSV", "", "CSV Files (*.csv)"
        )
        if not path:
            return
        host = self._ask_host()
        events = parse_amcache_csv(path, host=host)
        self._save_and_refresh(events, f"Imported {len(events)} amcache entries")
    
    def _scan_gaps(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select .evtx file to scan", "", "EVTX Files (*.evtx)")
        if not path:
            return

        entries = scan_all_record_ids(path)
        gaps = detect_recordid_gaps(entries)

        self.gaps_model = GapsTableModel(gaps)
        self.gaps_table.setModel(self.gaps_model)
        self.gaps_table.resizeColumnsToContents()

        QMessageBox.information(
            self, "Scan complete",
            f"Scanned {len(entries)} total records.\nFound {len(gaps)} RecordID gap(s)."
        )

    def _ask_host(self) -> str:
        host, ok = QInputDialog.getText(self, "Host name", "Enter the hostname this artifact came from:",
                                       text="Flash")
        return host if ok and host else "UNKNOWN-HOST"

    def _save_and_refresh(self, events: list, message: str):
        inserted = save_events(events)
        skipped = len(events) - inserted

        rows = get_all_events()
        all_events = [dict_to_witness_event(r) for r in rows]
        self.event_model = EventTableModel(all_events)
        self.event_proxy.setSourceModel(self.event_model)
        self.event_table.resizeColumnsToContents()

        QMessageBox.information(self, "Import complete",
                                f"{message}\n{inserted} new rows saved, {skipped} duplicates skipped.")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())