import os
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import psutil

from engine.telemetry_store import TelemetryStore

WEB_OR_APP_PARENTS = {"apache2", "nginx", "gunicorn", "uvicorn", "node", "java", "php"}
SHELL_OR_NET_CHILDREN = {"bash", "sh", "dash", "zsh", "nc", "ncat", "netcat", "socat", "curl", "wget"}
NET_UTILITIES = {"nc", "ncat", "netcat", "socat", "curl", "wget", "ssh", "scp", "nmap"}
NOISY_SYSTEM_PROCS = {
    "kthreadd",
    "kworker",
    "rcu_sched",
    "systemd-journal",
    "init",
    "systemd-udevd",
    "(udev-worker)",
    "ps",
    "cat",
    "ls",
}


class ProcessLineageMonitor:
    def __init__(self, store: TelemetryStore, poll_interval: float = 0.5):
        self.store = store
        self.poll_interval = poll_interval
        self._seen_pids: Set[Tuple[int, float]] = set()
        self._proc_cache: Dict[int, Dict[str, Any]] = {}
        self._recent_lineages: Deque[Dict[str, Any]] = deque(maxlen=40)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._self_pid = os.getpid()
        self._parent_pid = os.getppid()

    def _snapshot_processes(self) -> Dict[int, Dict[str, Any]]:
        snap: Dict[int, Dict[str, Any]] = {}
        for proc in psutil.process_iter(
            ["pid", "ppid", "name", "cmdline", "username", "create_time", "uids"]
        ):
            try:
                info = proc.info
                pid = info["pid"]
                name = info.get("name") or "unknown"
                if name in NOISY_SYSTEM_PROCS or name.startswith("kworker/"):
                    continue
                cmdline_list = info.get("cmdline") or [name]
                uids = info.get("uids")
                euid = uids.effective if uids else -1
                snap[pid] = {
                    "pid": pid,
                    "ppid": info.get("ppid", 0),
                    "name": name,
                    "cmdline": " ".join(cmdline_list)[:300],
                    "username": info.get("username") or "unknown",
                    "create_time": info.get("create_time") or 0.0,
                    "is_root": euid == 0 or name in {"sudo", "su"},
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return snap

    def _build_lineage_chain(self, pid: int, snap: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
        chain: List[Dict[str, Any]] = []
        visited = set()
        curr = pid
        while curr and curr in snap and curr not in visited and len(chain) < 4:
            visited.add(curr)
            node = snap[curr]
            chain.append({"pid": node["pid"], "name": node["name"], "username": node["username"]})
            curr = node["ppid"]
        chain.reverse()
        return chain

    def _poll_once(self, initial_seed: bool = False) -> None:
        snap = self._snapshot_processes()
        self._proc_cache = snap

        for pid, info in snap.items():
            key = (pid, info["create_time"])
            if key in self._seen_pids:
                continue
            self._seen_pids.add(key)

            if initial_seed:
                continue

            # Ignore Host Sentinel's own uvicorn/reloader process tree so startup/reload doesn't trigger alerts
            if pid in (self._self_pid, self._parent_pid) or info["ppid"] in (
                self._self_pid,
                self._parent_pid,
            ):
                continue

            parent = snap.get(info["ppid"], {"pid": info["ppid"], "name": "unknown", "cmdline": ""})
            parent_name = parent["name"]
            child_name = info["name"]
            chain = self._build_lineage_chain(pid, snap)

            is_web_to_shell = (
                parent_name in WEB_OR_APP_PARENTS and child_name in SHELL_OR_NET_CHILDREN
            )
            is_net_tool = child_name in NET_UTILITIES

            event_payload = {
                "pid": pid,
                "ppid": info["ppid"],
                "parent_name": parent_name,
                "child_name": child_name,
                "pair": f"{parent_name} -> {child_name}",
                "cmdline": info["cmdline"],
                "is_root": info["is_root"],
                "is_web_to_shell": is_web_to_shell,
                "is_net_tool": is_net_tool,
                "chain": chain,
            }
            self._recent_lineages.appendleft(
                {**event_payload, "timestamp": time.time(), "username": info["username"]}
            )

            self.store.record_telemetry(
                event_type="process",
                username=info["username"],
                payload=event_payload,
            )

        active_keys = {(p, d["create_time"]) for p, d in snap.items()}
        self._seen_pids.intersection_update(active_keys)

    def get_recent_lineages(self) -> List[Dict[str, Any]]:
        return list(self._recent_lineages)

    def start(self) -> None:
        self._poll_once(initial_seed=True)
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self._poll_once(initial_seed=False)
            time.sleep(self.poll_interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2)