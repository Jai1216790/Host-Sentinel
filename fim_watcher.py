import getpass
import hashlib
import os
import pwd
import time
from pathlib import Path
from typing import Dict, List, Optional, Set
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from engine.telemetry_store import TelemetryStore


def default_watch_targets() -> List[Path]:
    home = Path.home()
    user = getpass.getuser()
    candidates = [
        home / ".ssh" / "authorized_keys",
        home / ".ssh" / "config",
        home / ".bashrc",
        home / ".profile",
        Path("/etc/passwd"),
        Path("/etc/sudoers"),
        Path(f"/var/spool/cron/crontabs/{user}"),
    ]

    ssh_dir = home / ".ssh"
    if not ssh_dir.exists():
        ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    auth_keys = ssh_dir / "authorized_keys"
    if not auth_keys.exists():
        auth_keys.touch(mode=0o600)

    resolved: List[Path] = []
    seen: Set[str] = set()
    for p in candidates:
        try:
            if p.exists():
                rp = p.resolve()
                if str(rp) not in seen and rp.is_file():
                    seen.add(str(rp))
                    resolved.append(rp)
        except OSError:
            continue
    return resolved


def compute_sha256(path: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


class _FIMEventHandler(FileSystemEventHandler):
    def __init__(self, watched_files: Set[str], store: TelemetryStore, startup_ts: float):
        super().__init__()
        self.watched_files = watched_files
        self.store = store
        self.startup_ts = startup_ts
        self._last_event_by_target: Dict[str, tuple[str, str, float]] = {}

    def _handle_path(self, raw_path: str, action: str) -> None:
        try:
            target = str(Path(raw_path).resolve())
        except OSError:
            return

        if target not in self.watched_files:
            return

        path_obj = Path(target)
        baseline = self.store.get_fim_baseline(target)
        old_hash = baseline["sha256"] if baseline else "none"
        old_size = baseline["file_size"] if baseline else 0

        if action == "deleted" or not path_obj.exists():
            new_hash = "DELETED"
            new_size = 0
            username = getpass.getuser()
        else:
            new_hash = compute_sha256(path_obj) or "UNREADABLE"
            try:
                st = path_obj.stat()
            except OSError:
                return
            new_size = st.st_size
            uid = st.st_uid
            try:
                username = pwd.getpwuid(uid).pw_name
            except KeyError:
                username = str(uid)

            # If the file was reverted back to its original baseline hash, record restoration
            if new_hash == old_hash:
                action = "restored"

        now = time.monotonic()
        prev = self._last_event_by_target.get(target)
        if prev and prev[0] == action and prev[1] == new_hash and (now - prev[2]) < 0.5:
            return
        self._last_event_by_target[target] = (action, new_hash, now)

        size_delta = new_size - old_size
        is_critical_target = any(
            k in target for k in ("authorized_keys", "/etc/passwd", "/etc/sudoers", "crontabs")
        )

        self.store.record_telemetry(
            event_type="fim",
            username=username,
            payload={
                "action": action,
                "file_path": target,
                "old_sha256": old_hash,
                "new_sha256": new_hash,
                "size_delta": size_delta,
                "is_critical_target": is_critical_target,
            },
        )

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle_path(event.src_path, "modified")

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle_path(event.src_path, "created")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle_path(event.src_path, "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            if event.src_path:
                self._handle_path(event.src_path, "deleted")
            if event.dest_path:
                self._handle_path(event.dest_path, "modified")


class FileIntegrityMonitor:
    def __init__(self, store: TelemetryStore, targets: Optional[List[Path]] = None):
        self.store = store
        self.targets = targets or default_watch_targets()
        self._watched_files: Set[str] = set()
        self._observer: Optional[BaseObserver] = None

    def build_baseline(self) -> int:
        count = 0
        self._watched_files.clear()
        for path in self.targets:
            try:
                if not path.is_file():
                    continue
                digest = compute_sha256(path)
                if not digest:
                    continue
                st = path.stat()
                resolved_str = str(path.resolve())
                self.store.upsert_fim_baseline(
                    resolved_str, digest, st.st_size, st.st_uid, st.st_gid, st.st_mode
                )
                self._watched_files.add(resolved_str)
                count += 1
            except OSError:
                continue
        return count

    def start(self) -> None:
        self.build_baseline()
        parent_dirs = {str(Path(p).parent) for p in self._watched_files}
        handler = _FIMEventHandler(self._watched_files, self.store, time.monotonic())
        observer = Observer()
        for d in parent_dirs:
            if os.path.isdir(d):
                observer.schedule(handler, d, recursive=False)
        observer.start()
        self._observer = observer

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)