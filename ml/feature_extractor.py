import math
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List

FEATURE_NAMES = [
    "parent_child_rarity",
    "max_cmdline_entropy",
    "sensitive_fim_touches",
    "priv_esc_burst",
    "net_tool_spawns",
    "off_hours_score",
]

FEATURE_LABELS = {
    "parent_child_rarity": "Rare Process Lineage",
    "max_cmdline_entropy": "Command Line Entropy",
    "sensitive_fim_touches": "Sensitive File Touch",
    "priv_esc_burst": "Privilege Escalation Burst",
    "net_tool_spawns": "Outbound Net Tool Spawn",
    "off_hours_score": "Off-Hours Activity",
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_window_features(
    events: List[Dict[str, Any]],
    known_pairs: Dict[str, int],
    normal_hours: List[int],
    now_ts: float,
) -> Dict[str, Any]:
    proc_events = [e for e in events if e.get("event_type") == "process"]
    fim_events = [e for e in events if e.get("event_type") == "fim"]

    total_known = sum(known_pairs.values()) or 1
    rarities: List[float] = []
    entropies: List[float] = []
    priv_esc_count = 0
    net_tool_count = 0
    rarest_pair = "none"
    highest_rarity = 0.0
    highest_entropy_cmd = ""
    max_ent = 0.0

    for ev in proc_events:
        p = ev.get("payload", {})
        pair = p.get("pair", "unknown -> unknown")
        freq = known_pairs.get(pair, 0)

        if freq == 0:
            rarity = 1.0
        else:
            # Smooth inverse-frequency score between 0.0 and 0.85
            rarity = max(0.0, min(0.85, 1.0 - math.log1p(freq) / math.log1p(total_known)))

        if p.get("is_web_to_shell"):
            rarity = max(rarity, 0.98)

        rarities.append(rarity)
        if rarity >= highest_rarity:
            highest_rarity = rarity
            rarest_pair = pair

        cmd = p.get("cmdline", "")
        ent = shannon_entropy(cmd)
        entropies.append(ent)
        if ent >= max_ent:
            max_ent = ent
            highest_entropy_cmd = cmd[:120]

        if p.get("is_root"):
            priv_esc_count += 1
        if p.get("is_net_tool"):
            net_tool_count += 1

    sensitive_touches = 0
    touched_paths: List[str] = []
    for ev in fim_events:
        p = ev.get("payload", {})
        weight = 2 if p.get("is_critical_target") else 1
        sensitive_touches += weight
        if p.get("file_path"):
            touched_paths.append(p["file_path"])

    current_hour = datetime.fromtimestamp(now_ts).hour
    if not normal_hours:
        off_hours = 0.0
    elif current_hour in normal_hours:
        off_hours = 0.0
    else:
        min_dist = min(min(abs(current_hour - h), 24 - abs(current_hour - h)) for h in normal_hours)
        off_hours = round(min(1.0, min_dist / 6.0), 3)

    features = {
        "parent_child_rarity": round(max(rarities) if rarities else 0.0, 4),
        "max_cmdline_entropy": round(max_ent, 4),
        "sensitive_fim_touches": float(sensitive_touches),
        "priv_esc_burst": float(priv_esc_count),
        "net_tool_spawns": float(net_tool_count),
        "off_hours_score": off_hours,
    }

    context = {
        "process_count": len(proc_events),
        "fim_count": len(fim_events),
        "rarest_pair": rarest_pair,
        "highest_entropy_cmd": highest_entropy_cmd,
        "touched_paths": list(dict.fromkeys(touched_paths)),
    }

    return {"features": features, "context": context}