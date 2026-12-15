import json
import math
import os
import statistics
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from engine.telemetry_store import TelemetryStore
from ml.feature_extractor import FEATURE_LABELS, FEATURE_NAMES, extract_window_features

# Domain-calibrated weights & minimum scale floors so zero-variance baseline
# features (like sensitive_fim_touches = 0) produce strong, realistic spikes
FEATURE_CONFIG: Dict[str, Dict[str, float]] = {
    "parent_child_rarity": {"weight": 34.0, "scale_floor": 0.22},
    "max_cmdline_entropy": {"weight": 22.0, "scale_floor": 0.65},
    "sensitive_fim_touches": {"weight": 36.0, "scale_floor": 0.60},
    "priv_esc_burst": {"weight": 18.0, "scale_floor": 1.00},
    "net_tool_spawns": {"weight": 20.0, "scale_floor": 0.75},
    "off_hours_score": {"weight": 2.0, "scale_floor": 0.35},
}


class UEBAEngine:
    def __init__(
        self,
        store: TelemetryStore,
        model_path: str = "models/ueba_baseline.json",
        alert_threshold: float = 70.0,
    ):
        self.store = store
        self.model_path = model_path
        self.alert_threshold = alert_threshold
        model_dir = os.path.dirname(self.model_path)
        if model_dir:
            os.makedirs(model_dir, exist_ok=True)
        self.baseline = self._load_or_default_baseline()
        self._last_alert_ts = 0.0

    def _default_baseline(self) -> Dict[str, Any]:
        return {
            "trained_at": time.time(),
            "sample_windows": 0,
            "known_pairs": {
                "systemd -> bash": 25,
                "bash -> ls": 30,
                "bash -> git": 20,
                "bash -> python3": 15,
                "bash -> cat": 15,
            },
            "normal_hours": list(range(0, 24)),
            "stats": {
                "parent_child_rarity": {"median": 0.12, "mad": 0.10},
                "max_cmdline_entropy": {"median": 2.40, "mad": 0.45},
                "sensitive_fim_touches": {"median": 0.0, "mad": 0.0},
                "priv_esc_burst": {"median": 0.0, "mad": 0.0},
                "net_tool_spawns": {"median": 0.0, "mad": 0.0},
                "off_hours_score": {"median": 0.0, "mad": 0.0},
            },
        }

    def _load_or_default_baseline(self) -> Dict[str, Any]:
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                default = self._default_baseline()
                loaded.setdefault("normal_hours", default["normal_hours"])
                loaded.setdefault("known_pairs", default["known_pairs"])
                loaded.setdefault("stats", default["stats"])
                for k, v in default["stats"].items():
                    loaded["stats"].setdefault(k, v)
                return loaded
            except (OSError, json.JSONDecodeError):
                pass
        default = self._default_baseline()
        self.save_baseline(default)
        return default

    def save_baseline(self, baseline_data: Dict[str, Any]) -> None:
        self.baseline = baseline_data
        with open(self.model_path, "w", encoding="utf-8") as f:
            json.dump(baseline_data, f, indent=2)

    def train_from_history(self, lookback_seconds: int = 900, step_seconds: int = 15) -> Dict[str, Any]:
        events = self.store.fetch_recent_telemetry(window_seconds=lookback_seconds)
        if len(events) < 5:
            return self.baseline

        known_pairs: Dict[str, int] = dict(self.baseline.get("known_pairs", {}))
        active_hours = set(self.baseline.get("normal_hours", list(range(0, 24))))

        for ev in events:
            active_hours.add(datetime.fromtimestamp(ev["timestamp"]).hour)
            if ev["event_type"] == "process":
                pair = ev["payload"].get("pair")
                if pair and not ev["payload"].get("is_web_to_shell"):
                    known_pairs[pair] = known_pairs.get(pair, 0) + 1

        start_ts = events[0]["timestamp"]
        end_ts = events[-1]["timestamp"]
        window_vectors: Dict[str, List[float]] = {k: [] for k in FEATURE_NAMES}

        cursor = start_ts + 30.0
        while cursor <= max(end_ts, start_ts + 30.0):
            slice_events = [e for e in events if (cursor - 30.0) <= e["timestamp"] <= cursor]
            extracted = extract_window_features(
                slice_events, known_pairs, sorted(active_hours), cursor
            )["features"]
            for fname in FEATURE_NAMES:
                window_vectors[fname].append(extracted[fname])
            cursor += step_seconds

        stats: Dict[str, Dict[str, float]] = {}
        for fname, vals in window_vectors.items():
            if not vals:
                stats[fname] = self.baseline["stats"][fname]
                continue
            med = statistics.median(vals)
            mad = statistics.median([abs(v - med) for v in vals])
            stats[fname] = {"median": round(med, 4), "mad": round(mad, 4)}

        updated = {
            "trained_at": time.time(),
            "sample_windows": len(window_vectors["parent_child_rarity"]),
            "known_pairs": known_pairs,
            "normal_hours": sorted(active_hours),
            "stats": stats,
        }
        self.save_baseline(updated)
        return updated

    def score_current_window(self, window_seconds: int = 30) -> Dict[str, Any]:
        now_ts = time.time()
        events = self.store.fetch_recent_telemetry(window_seconds=window_seconds)
        extracted = extract_window_features(
            events,
            self.baseline.get("known_pairs", {}),
            self.baseline.get("normal_hours", list(range(0, 24))),
            now_ts,
        )
        features = extracted["features"]
        context = extracted["context"]

        raw_contributions: Dict[str, float] = {}
        baseline_comparison: List[Dict[str, Any]] = []

        for fname in FEATURE_NAMES:
            observed = float(features.get(fname, 0.0))
            stat = self.baseline["stats"].get(fname, {"median": 0.0, "mad": 0.0})
            med = float(stat.get("median", 0.0))
            mad = float(stat.get("mad", 0.0))
            cfg = FEATURE_CONFIG[fname]

            if observed <= med or observed == 0.0:
                contrib = 0.0
            else:
                scale = max(1.4826 * mad, cfg["scale_floor"])
                positive_z = max(0.0, (observed - med) / scale)
                contrib = cfg["weight"] * (1.0 - math.exp(-0.65 * positive_z))
            raw_contributions[fname] = contrib

            baseline_comparison.append(
                {
                    "feature": fname,
                    "label": FEATURE_LABELS[fname],
                    "baseline": round(med, 2),
                    "observed": round(observed, 2),
                }
            )

        if (
            features.get("parent_child_rarity", 0.0) >= 0.75
            and features.get("max_cmdline_entropy", 0.0) >= 3.5
            and features.get("parent_child_rarity", 0.0) > 0.0
        ):
            raw_contributions["parent_child_rarity"] = max(
                raw_contributions.get("parent_child_rarity", 0.0), 26.0
            )
        if features.get("sensitive_fim_touches", 0.0) >= 1.0:
            raw_contributions["sensitive_fim_touches"] = max(
                raw_contributions.get("sensitive_fim_touches", 0.0), 46.0
            )

        total_deviation = sum(raw_contributions.values())
        risk_score = min(99.4, round(8.0 + 91.4 * (1.0 - math.exp(-total_deviation / 44.0)), 2))

        contrib_sum = sum(raw_contributions.values()) or 1.0
        shap_drivers: List[Dict[str, Any]] = []
        for fname in sorted(FEATURE_NAMES, key=lambda k: raw_contributions[k], reverse=True):
            pct = round((raw_contributions[fname] / contrib_sum) * 100.0, 1)
            detail = self._driver_detail(fname, float(features.get(fname, 0.0)), context)
            shap_drivers.append(
                {
                    "feature": fname,
                    "label": FEATURE_LABELS[fname],
                    "detail": detail,
                    "impact_pct": pct,
                    "raw_points": round(raw_contributions[fname], 2),
                }
            )

        is_anomaly = risk_score >= self.alert_threshold
        self.store.record_risk_tick(
            risk_score=risk_score,
            spawn_rate=int(context.get("process_count", 0)),
            is_anomaly=is_anomaly,
            timestamp=now_ts,
        )

        created_alert: Optional[Dict[str, Any]] = None
        if is_anomaly and (now_ts - self._last_alert_ts) >= 8.0:
            self._last_alert_ts = now_ts
            severity = "CRITICAL" if risk_score >= 85.0 else "HIGH"
            top_driver = shap_drivers[0]
            summary = f"UEBA Behavioral Anomaly ({top_driver['label']}: {top_driver['detail']})"
            alert_id = self.store.record_alert(
                severity=severity,
                risk_score=risk_score,
                summary=summary,
                event_context=context,
                shap_drivers=shap_drivers,
                baseline_comparison=baseline_comparison,
                timestamp=now_ts,
            )
            created_alert = {
                "id": alert_id,
                "timestamp": now_ts,
                "severity": severity,
                "risk_score": risk_score,
                "summary": summary,
                "event_context": context,
                "shap_drivers": shap_drivers,
                "baseline_comparison": baseline_comparison,
            }

        return {
            "timestamp": now_ts,
            "risk_score": risk_score,
            "is_anomaly": is_anomaly,
            "spawn_rate": int(context.get("process_count", 0)),
            "shap_drivers": shap_drivers,
            "baseline_comparison": baseline_comparison,
            "context": context,
            "new_alert": created_alert,
        }


    def _driver_detail(self, fname: str, val: float, context: Dict[str, Any]) -> str:
        if fname == "parent_child_rarity":
            return context.get("rarest_pair", "rare lineage") if val > 0.3 else "normal lineage"
        if fname == "max_cmdline_entropy":
            return f"entropy {val:.2f}"
        if fname == "sensitive_fim_touches":
            paths = context.get("touched_paths", [])
            return paths[0].split("/")[-1] if paths else f"{int(val)} touches"
        if fname == "priv_esc_burst":
            return f"{int(val)} privileged spawns"
        if fname == "net_tool_spawns":
            return f"{int(val)} network tools"
        return f"score {val:.2f}"