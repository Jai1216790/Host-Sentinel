import json
import os
import socket
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class TelemetryStore:
    def __init__(
        self,
        db_path: str = "data/hostsentinel.db",
        splunk_hec_url: Optional[str] = None,
        splunk_hec_token: Optional[str] = None,
    ):
        self.db_path = db_path
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self._lock = threading.Lock()
        self.hostname = socket.gethostname()

        self.splunk_hec_url = splunk_hec_url or os.getenv("SPLUNK_HEC_URL")
        self.splunk_hec_token = splunk_hec_token or os.getenv("SPLUNK_HEC_TOKEN")
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._get_conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS fim_baselines (
                    file_path TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    uid INTEGER NOT NULL,
                    gid INTEGER NOT NULL,
                    mode INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS raw_telemetry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_raw_telemetry_ts
                ON raw_telemetry(timestamp);

                CREATE TABLE IF NOT EXISTS risk_timeline (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    risk_score REAL NOT NULL,
                    spawn_rate INTEGER NOT NULL,
                    is_anomaly INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_risk_timeline_ts
                ON risk_timeline(timestamp);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    summary TEXT NOT NULL,
                    event_context_json TEXT NOT NULL,
                    shap_drivers_json TEXT NOT NULL,
                    baseline_comparison_json TEXT NOT NULL
                );
                """
            )

    def clear_runtime_history(self) -> None:
        """Clears stale runtime telemetry, timeline ticks, and alerts on startup while preserving FIM baselines."""
        with self._lock, self._get_conn() as conn:
            conn.executescript(
                """
                DELETE FROM raw_telemetry;
                DELETE FROM risk_timeline;
                DELETE FROM alerts;
                """
            )

    def upsert_fim_baseline(
        self, file_path: str, sha256: str, file_size: int, uid: int, gid: int, mode: int
    ) -> None:
        with self._lock, self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO fim_baselines (file_path, sha256, file_size, uid, gid, mode, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    sha256=excluded.sha256,
                    file_size=excluded.file_size,
                    uid=excluded.uid,
                    gid=excluded.gid,
                    mode=excluded.mode,
                    updated_at=excluded.updated_at
                """,
                (file_path, sha256, file_size, uid, gid, mode, time.time()),
            )

    def get_fim_baseline(self, file_path: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM fim_baselines WHERE file_path = ?", (file_path,)
            ).fetchone()
            return dict(row) if row else None

    def get_watched_file_count(self) -> int:
        with self._lock, self._get_conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM fim_baselines").fetchone()
            return int(row["cnt"]) if row else 0

    def get_all_fim_baselines(self) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM fim_baselines ORDER BY file_path ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def record_telemetry(
        self,
        event_type: str,
        payload: Dict[str, Any],
        username: str = "unknown",
        timestamp: Optional[float] = None,
    ) -> int:
        ts = timestamp if timestamp is not None else time.time()
        with self._lock, self._get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO raw_telemetry (timestamp, event_type, username, payload_json) VALUES (?, ?, ?, ?)",
                (ts, event_type, username, json.dumps(payload)),
            )
            row_id = cur.lastrowid

        self._forward_to_splunk(
            {
                "sourcetype": f"hostsentinel:{event_type}",
                "host": self.hostname,
                "timestamp": ts,
                "username": username,
                **payload,
            }
        )
        return row_id

    def record_risk_tick(
        self, risk_score: float, spawn_rate: int, is_anomaly: bool, timestamp: Optional[float] = None
    ) -> None:
        ts = timestamp if timestamp is not None else time.time()
        with self._lock, self._get_conn() as conn:
            conn.execute(
                "INSERT INTO risk_timeline (timestamp, risk_score, spawn_rate, is_anomaly) VALUES (?, ?, ?, ?)",
                (ts, round(risk_score, 2), spawn_rate, int(is_anomaly)),
            )
            conn.execute(
                "DELETE FROM risk_timeline WHERE id NOT IN (SELECT id FROM risk_timeline ORDER BY id DESC LIMIT 500)"
            )

    def record_alert(
        self,
        severity: str,
        risk_score: float,
        summary: str,
        event_context: Dict[str, Any],
        shap_drivers: List[Dict[str, Any]],
        baseline_comparison: List[Dict[str, Any]],
        timestamp: Optional[float] = None,
    ) -> int:
        ts = timestamp if timestamp is not None else time.time()
        with self._lock, self._get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, severity, risk_score, summary,
                    event_context_json, shap_drivers_json, baseline_comparison_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    severity,
                    round(risk_score, 2),
                    summary,
                    json.dumps(event_context),
                    json.dumps(shap_drivers),
                    json.dumps(baseline_comparison),
                ),
            )
            alert_id = cur.lastrowid

        self._forward_to_splunk(
            {
                "sourcetype": "hostsentinel:alert",
                "host": self.hostname,
                "timestamp": ts,
                "severity": severity,
                "risk_score": risk_score,
                "summary": summary,
                "shap_drivers": shap_drivers,
            }
        )
        return alert_id

    def fetch_recent_telemetry(
        self, window_seconds: int = 30, event_type: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        cutoff = time.time() - window_seconds
        with self._lock, self._get_conn() as conn:
            if event_type:
                rows = conn.execute(
                    "SELECT * FROM raw_telemetry WHERE timestamp >= ? AND event_type = ? ORDER BY timestamp DESC",
                    (cutoff, event_type),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM raw_telemetry WHERE timestamp >= ? ORDER BY timestamp ASC",
                    (cutoff,),
                ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["payload"] = json.loads(item.pop("payload_json"))
            results.append(item)
        return results

    def fetch_risk_timeline(self, limit: int = 60) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM risk_timeline ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def fetch_recent_alerts(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["event_context"] = json.loads(item.pop("event_context_json"))
            item["shap_drivers"] = json.loads(item.pop("shap_drivers_json"))
            item["baseline_comparison"] = json.loads(item.pop("baseline_comparison_json"))
            results.append(item)
        return results

    def is_splunk_configured(self) -> bool:
        return bool(self.splunk_hec_url and self.splunk_hec_token)

    def _forward_to_splunk(self, event_data: Dict[str, Any]) -> None:
        if not self.is_splunk_configured():
            return
        headers = {"Authorization": f"Splunk {self.splunk_hec_token}"}
        body = {"time": event_data.get("timestamp", time.time()), "event": event_data}
        try:
            requests.post(self.splunk_hec_url, headers=headers, json=body, timeout=0.4, verify=False)
        except requests.RequestException:
            pass