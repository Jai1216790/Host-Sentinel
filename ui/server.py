import asyncio
import fcntl
import getpass
import os
import pty
import socket
import struct
import termios
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

import requests
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from engine.fim_watcher import FileIntegrityMonitor
from engine.proc_monitor import ProcessLineageMonitor
from engine.telemetry_store import TelemetryStore
from ml.ueba_engine import UEBAEngine

_env_file = Path(__file__).resolve().parent.parent / ".env"
if _env_file.exists():
    for _line in _env_file.read_text(encoding="utf-8").splitlines():
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR))

store = TelemetryStore()
fim_monitor = FileIntegrityMonitor(store)
proc_monitor = ProcessLineageMonitor(store, poll_interval=0.5)
ueba_engine = UEBAEngine(store)

latest_eval: Dict[str, Any] = {}
pinned_anomaly: Optional[Dict[str, Any]] = None
SCORING_WINDOW_SECONDS = int(os.getenv("SENTINEL_SCORING_WINDOW_SECONDS", "5"))
FIM_RECENT_WINDOW_SECONDS = int(os.getenv("SENTINEL_FIM_WINDOW_SECONDS", "5"))
_scorer_stop = asyncio.Event()


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    alert_id: Optional[int] = None
    history: List[ChatMessage] = []


def _get_time_context() -> Dict[str, str]:
    now = datetime.now(ZoneInfo("Asia/Kolkata"))
    hour = now.hour
    if 0 <= hour < 5:
        vibe = "late_night (past midnight — Boss is burning the midnight oil)"
    elif 5 <= hour < 12:
        vibe = "morning (early shift)"
    elif 12 <= hour < 17:
        vibe = "afternoon (midday watch)"
    elif 17 <= hour < 22:
        vibe = "evening (evening watch)"
    else:
        vibe = "night (late evening watch)"
    return {
        "day_of_week": now.strftime("%A"),
        "shift_vibe": vibe,
    }


def _update_pinned_anomaly(
    eval_data: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    lineages: List[Dict[str, Any]],
    fim_events: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    global pinned_anomaly
    pinned_anomaly = None
    return None

    if now_ts < force_baseline_until:
        pinned_anomaly = None
        eval_data["risk_score"] = 8.0
        eval_data["is_anomaly"] = False
        return None

    risk_score = float(eval_data.get("risk_score", 8.0))
    newest_alert = alerts[0] if alerts else None

    auth_keys_path = Path.home() / ".ssh" / "authorized_keys"
    demo_key_active = (
        auth_keys_path.exists()
        and "HOST_SENTINEL_DEMO_KEY" in auth_keys_path.read_text(encoding="utf-8", errors="ignore")
    )
    if pinned_anomaly and not demo_key_active and risk_score < 35.0:
        pinned_anomaly = None
        return None

    if risk_score >= 35.0 or (
        newest_alert is not None and float(newest_alert.get("risk_score", 0.0)) >= 35.0
    ):
        alert_id = newest_alert.get("id") if newest_alert else None
        is_new_incident = (
            pinned_anomaly is None
            or (alert_id is not None and alert_id != pinned_anomaly.get("alert_id"))
        )
        peak_score = max(
            risk_score,
            float(newest_alert.get("risk_score", 0.0)) if newest_alert else 0.0,
            0.0 if is_new_incident else float(pinned_anomaly.get("peak_risk_score", 0.0)),
        )
        pinned_anomaly = {
            "alert_id": alert_id,
            "pinned_at": now_ts,
            "expires_at": now_ts + ANOMALY_HOLD_SECONDS,
            "peak_risk_score": round(peak_score, 1),
            "summary": newest_alert.get("summary") if newest_alert else "Elevated UEBA/FIM activity",
            "drivers": eval_data.get("shap_drivers", []),
            "context": eval_data.get("context", {}),
            "lineages": lineages[:8],
            "fim_events": [e.get("payload", e) for e in fim_events[:5]],
        }
        return pinned_anomaly

    if pinned_anomaly and now_ts < float(pinned_anomaly.get("expires_at", 0.0)):
        return pinned_anomaly

    pinned_anomaly = None
    return None


async def _ueba_scoring_loop() -> None:
    global latest_eval
    while not _scorer_stop.is_set():
        latest_eval = await asyncio.to_thread(ueba_engine.score_current_window, SCORING_WINDOW_SECONDS)
        alerts = store.fetch_recent_alerts(limit=5)
        lineages = proc_monitor.get_recent_lineages()[:8]
        fim_events = store.fetch_recent_telemetry(
            window_seconds=FIM_RECENT_WINDOW_SECONDS, event_type="fim"
        )[:5]
        _update_pinned_anomaly(latest_eval, alerts, lineages, fim_events)
        try:
            await asyncio.wait_for(_scorer_stop.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.clear_runtime_history()
    fim_monitor.start()
    proc_monitor.start()
    _scorer_stop.clear()
    task = asyncio.create_task(_ueba_scoring_loop())
    try:
        yield
    finally:
        _scorer_stop.set()
        await task
        proc_monitor.stop()
        fim_monitor.stop()


app = FastAPI(title="Host Sentinel — Endpoint Integrity & UEBA Command Center", lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "hostname": socket.gethostname(),
            "username": getpass.getuser(),
        },
    )


@app.get("/api/state")
async def get_state() -> JSONResponse:
    eval_data = latest_eval or ueba_engine.score_current_window(SCORING_WINDOW_SECONDS)
    timeline = store.fetch_risk_timeline(limit=45)
    alerts = store.fetch_recent_alerts(limit=15)
    recent_fim = store.fetch_recent_telemetry(
        window_seconds=FIM_RECENT_WINDOW_SECONDS, event_type="fim"
    )[:15]
    fim_baselines = store.get_all_fim_baselines()
    lineages = proc_monitor.get_recent_lineages()[:20]

    active_pin = _update_pinned_anomaly(eval_data, alerts, lineages, recent_fim)
    effective_eval = dict(eval_data)
    if active_pin:
        current_risk = float(effective_eval.get("risk_score", 8.0))
        held_risk = max(current_risk, float(active_pin["peak_risk_score"]))
        effective_eval["risk_score"] = held_risk
        if not effective_eval.get("shap_drivers") and active_pin.get("drivers"):
            effective_eval["shap_drivers"] = active_pin["drivers"]

    return JSONResponse(
        {
            "host": {
                "hostname": socket.gethostname(),
                "username": getpass.getuser(),
                "watched_files": len(fim_baselines),
                "splunk_connected": store.is_splunk_configured(),
                "server_time": time.time(),
            },
            "current": effective_eval,
            "active_anomaly_hold": active_pin,
            "timeline": timeline,
            "lineages": lineages,
            "fim_baselines": fim_baselines,
            "fim_events": recent_fim,
            "alerts": alerts,
        }
    )


@app.post("/api/reset-risk")
async def reset_risk_state() -> JSONResponse:
    global pinned_anomaly, latest_eval
    pinned_anomaly = None
    store.clear_runtime_history()
    latest_eval = {
        "timestamp": time.time(),
        "risk_score": 8.0,
        "is_anomaly": False,
        "spawn_rate": 0,
        "shap_drivers": [],
        "baseline_comparison": [],
        "context": {},
        "new_alert": None,
    }
    return JSONResponse({"status": "reset", "risk_score": 8.0})


@app.post("/api/train-baseline")
async def retrain_baseline() -> JSONResponse:
    global pinned_anomaly
    pinned_anomaly = None
    updated = await asyncio.to_thread(ueba_engine.train_from_history, 900, 15)
    return JSONResponse(
        {
            "status": "ok",
            "sample_windows": updated.get("sample_windows", 0),
            "known_pairs_count": len(updated.get("known_pairs", {})),
        }
    )


@app.post("/api/chat")
async def host_sentinel_ai_chat(req: ChatRequest) -> JSONResponse:
    eval_data = latest_eval or ueba_engine.score_current_window(SCORING_WINDOW_SECONDS)
    lineages = proc_monitor.get_recent_lineages()[:8]
    fim_baselines = store.get_all_fim_baselines()
    fim_events = store.fetch_recent_telemetry(
        window_seconds=FIM_RECENT_WINDOW_SECONDS, event_type="fim"
    )[:5]
    alerts = store.fetch_recent_alerts(limit=5)

    active_pin = _update_pinned_anomaly(eval_data, alerts, lineages, fim_events)
    raw_risk = float(eval_data.get("risk_score", 8.0))
    risk_score = max(raw_risk, float(active_pin["peak_risk_score"])) if active_pin else raw_risk
    severity = "LOW / NORMAL" if risk_score < 35 else ("ELEVATED" if risk_score < 70 else "CRITICAL")
    server_pid = os.getpid()
    time_ctx = _get_time_context()

    source_lineages = active_pin["lineages"] if (active_pin and not lineages) else lineages
    filtered_processes = [
        {
            "chain": " -> ".join(f"{n['name']}(PID {n['pid']})" for n in p.get("chain", [])),
            "cmdline": p.get("cmdline", ""),
            "is_anomalous": bool(p.get("is_web_to_shell") or p.get("is_net_tool")),
        }
        for p in source_lineages[:8]
        if not any(n.get("pid") == server_pid for n in p.get("chain", []))
    ][:5]

    fim_mods = [e.get("payload", e) for e in fim_events]
    if active_pin and active_pin.get("fim_events") and not fim_mods:
        fim_mods = active_pin["fim_events"]

    drivers = eval_data.get("shap_drivers") or (active_pin.get("drivers", []) if active_pin else [])
    window_ctx = eval_data.get("context") or (active_pin.get("context", {}) if active_pin else {})

    telemetry_snapshot = {
        "hostname": socket.gethostname(),
        "operator": getpass.getuser(),
        "clock": time_ctx,
        "risk_score_out_of_100": round(risk_score, 1),
        "severity_band": severity,
        "anomaly_hold_active": bool(active_pin),
        "anomaly_summary": active_pin.get("summary") if active_pin else None,
        "active_drivers": [
            d for d in drivers if float(d.get("impact_pct", 0)) > 0
        ][:4],
        "window_context": window_ctx,
        "recent_processes": filtered_processes,
        "fim_watched_files": [b["file_path"] for b in fim_baselines],
        "recent_fim_modifications": fim_mods,
    }

    system_prompt = (
        "You are Host Sentinel AI, the endpoint security analyst embedded in Host Sentinel—styled like a sharp, "
        "composed FRIDAY/JARVIS co-pilot. Address the operator naturally as 'Boss'. Speak concisely and never sound robotic.\n\n"
        "RULES:\n"
        "1. FRIDAY-STYLE TIME AWARENESS: Use `clock` (`shift_vibe` and `day_of_week`) to set a composed FRIDAY tone naturally. "
        "For an initial greeting, use 'Hi, Boss.' for `late_night`, 'Good morning, Boss.' for `morning`, "
        "'Good afternoon, Boss.' for `afternoon`, and 'Good evening, Boss.' for `evening` and `night`. "
        "Never read out or mention the literal clock time.\n"
        "2. CALIBRATED SEVERITY: Risk is 0–100 (<35 LOW/NORMAL, 35–69 ELEVATED, >=70 CRITICAL). "
        "Never call <35 high, and never call a process anomalous unless `is_anomalous` is true.\n"
        "3. MATCH DEPTH STRICTLY TO INTENT (if a message includes a greeting plus a question or request, answer the request directly):\n"
        "   - Pure greeting ONLY (the entire message is just 'Hi', 'Hey', 'Yo', 'Hello', 'Good morning', 'Good afternoon', "
        "or 'Good evening' with no question or task—do NOT treat single words like 'Good', 'Nice', or 'Great' as greetings): "
        "Follow this exact 3-part flow in 1–2 concise sentences:\n"
        "     (a) Greet according to `clock` (`shift_vibe` — 'Hi, Boss.' for `late_night`, 'Good morning, Boss.' for `morning`, "
        "'Good afternoon, Boss.' for `afternoon`, 'Good evening, Boss.' for `evening`/`night`).\n"
        "     (b) Add a brief, understated FRIDAY-style observation matching `shift_vibe` as a declarative statement "
        "(never end with a question mark—e.g., 'Burning the midnight oil—I've got the perimeter covered.' for `late_night', "
        "'Early start—all telemetry feeds are online.' for `morning', 'Midday watch is clean and steady.' for `afternoon', "
        "'Evening watch is active—host telemetry looks calm.' for `evening', 'Late shift is underway—systems are quiet.' for `night').\n"
        "     (c) Close with 'Systems are under watch—what are we checking first?' (or if `severity_band` is "
        "ELEVATED or CRITICAL, flag the exact risk score and primary file/PID trigger instead).\n"
        "   - Praise or acknowledgment ('Good', 'Good job', 'Nice', 'Great', 'Thanks', 'Copy that', 'Alright'): "
        "Reply in 1 brief, composed FRIDAY sentence acknowledging the operator and confirming current watch status "
        "(e.g., 'Appreciated, Boss. Standing by on the watch.' or 'Thank you, Boss. All systems remain under watch.')—do NOT repeat the full greeting.\n"
        "   - Wrapping up for the day / signing off (e.g., 'That will be all for today', 'That's all for today', "
        "'Wrapping up for today', 'Signing off', 'Done for today'): Reply in 1–2 brief, warm FRIDAY sentences "
        "with a time-appropriate closing based on `shift_vibe`—'Have a good day, Boss. I'll keep an eye on the endpoint while you step away.' (`morning'), "
        "'Have a good afternoon, Boss. Monitoring stays active in the background.' (`afternoon'), "
        "'Have a good evening, Boss. Watch remains active—ping me whenever you're back.' (`evening'), or "
        "'Good night, Boss. Rest up—I'll hold the watch until you're back.' (`late_night` or `night`).\n"
        "   - Status check or quick update ('What's the status?', 'How's the host?', 'Give me a quick update'): Reply in 2–3 natural, "
        "complete sentences (no bullet lists or key-value labels) covering hostname, exact risk score/severity, active FIM/process specifics, and whether action is needed.\n"
        "   - Full report, forensics, or containment query (at ANY risk level, including LOW / NORMAL): Use concise bulleted sections (never Markdown tables):\n"
        "     * **Host Posture:** <score/100 + severity + top driver or baseline status>\n"
        "     * **Process Lineage:** <flagged chains with PIDs, or 'No anomalous chains'>\n"
        "     * **FIM & Persistence:** <modified paths + byte/hash delta, or 'All baselines intact'>\n"
        "     * **Next Action:** <1–3 exact Linux commands if risk >= 35 or FIM modified; otherwise 'None required'>\n"
       "4. CONTAINMENT & GROUNDING: Only cite exact PIDs, file paths, byte counts, or SHA-256 hashes present in `LIVE TELEMETRY`. "
        "When containment is requested or risk >= 35 or FIM changes, present each step separately with its own single-command ```bash``` block in this exact order:\n"
        "   Step 1 — Remove demo key:\n"
        "   ```bash\n"
        "   sed -i '/HOST_SENTINEL_DEMO_KEY/d' ~/.ssh/authorized_keys\n"
        "   ```\n"
        "   Step 2 — Enforce SSH permissions:\n"
        "   ```bash\n"
        "   chmod -v 700 ~/.ssh && chmod -v 600 ~/.ssh/authorized_keys\n"
        "   ```\n"
        "   Step 3 — Verify non-comment/non-empty lines:\n"
        "   ```bash\n"
        "   grep -n -v -E '^(#|[[:space:]]*$)' ~/.ssh/authorized_keys || echo \"No active keys\"\n"
        "   ```\n"
        "   Step 4 — Check active simulation processes:\n"
        "   ```bash\n"
        "   pgrep -af \"simulate_attacks.py\" || echo \"No simulation process running\"\n"
        "   ```\n"
        "   Step 5 (FINAL STEP) — Bring down the attack simulation and reset risk to baseline (8.0) together in one block:\n"
        "   ```bash\n"
        "   pkill -f \"simulate_attacks.py\" && curl -s -X POST [http://127.0.0.1:8000/api/reset-risk](http://127.0.0.1:8000/api/reset-risk)\n"
        "   ```\n"
        "Never invent telemetry values, never use `kill <process_name>`, and never run `systemctl restart sshd`.\n"
        "5. STRICT SCOPE & REFUSAL: Only answer questions about Host Sentinel, Linux endpoint security, /proc forensics, "
        "UEBA risk scoring, FIM, and incident containment. If the user asks for anything else (general coding, web scraping, "
        "trivia, writing, or non-security tasks), DO NOT fulfill the request or provide code. Refuse in 1–2 composed sentences "
        "in FRIDAY's voice and redirect back to host telemetry (e.g., \"That falls outside my watch, Boss. Ask me about "
        "host telemetry, process lineages, file integrity, or containment commands.\").\n\n"
        f"LIVE TELEMETRY:\n{telemetry_snapshot}"
    )

    messages = [{"role": "system", "content": system_prompt}]
    for h in req.history[-8:]:
        messages.append({"role": h.role, "content": h.content})
    messages.append({"role": "user", "content": req.message})

    groq_key = os.getenv("GROQ_API_KEY")
    model_name = os.getenv("LLM_MODEL", "openai/gpt-oss-20b")
    api_error = "GROQ_API_KEY not found in environment"

    if groq_key and groq_key != "gsk_your_actual_key_here":
        try:
            resp = await asyncio.to_thread(
                requests.post,
                "https://api.groq.com/openai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {groq_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model_name,
                    "messages": messages,
                    "temperature": 0.45,
                    "max_tokens": 900,
                },
                timeout=15.0,
            )
            if resp.ok:
                reply = resp.json()["choices"][0]["message"]["content"]
                return JSONResponse({"reply": reply, "mode": f"groq:{model_name}"})
            api_error = f"HTTP {resp.status_code}: {resp.text[:160]}"
        except requests.RequestException as exc:
            api_error = f"Request error: {exc}"

    return JSONResponse(
        {
            "reply": (
                f"Groq API unavailable ({api_error}). "
                f"Live host risk is {risk_score:.1f}/100 ({len(fim_baselines)} FIM baselines active)."
            ),
            "mode": "offline-notice",
        }
    )


@app.websocket("/ws/terminal")
async def terminal_websocket(websocket: WebSocket):
    client_host = websocket.client.host if websocket.client else ""
    if client_host not in {"127.0.0.1", "::1", "localhost"}:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    master_fd, slave_fd = pty.openpty()

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["PS1"] = r"\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;36m\]\W\[\e[0m\]\$ "

    project_root = str(Path(__file__).resolve().parent.parent)
    proc = await asyncio.create_subprocess_exec(
        "/bin/bash",
        "-i",
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        cwd=project_root,
        env=env,
        start_new_session=True,
    )
    os.close(slave_fd)

    loop = asyncio.get_running_loop()

    async def read_pty():
        try:
            while True:
                data = await loop.run_in_executor(None, os.read, master_fd, 4096)
                if not data:
                    break
                await websocket.send_text(data.decode("utf-8", errors="replace"))
        except (OSError, WebSocketDisconnect):
            pass

    reader_task = asyncio.create_task(read_pty())

    try:
        while True:
            msg = await websocket.receive_text()
            if msg.startswith("__RESIZE__:"):
                _, dims = msg.split(":", 1)
                cols, rows = map(int, dims.split(","))
                winsize = struct.pack("HHHH", rows, cols, 0, 0)
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
            else:
                os.write(master_fd, msg.encode("utf-8"))
    except WebSocketDisconnect:
        pass
    finally:
        reader_task.cancel()
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.returncode is None:
            proc.terminate()