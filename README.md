# Host Sentinel

### 1. What Is This?
Host Sentinel is a Linux host-based intrusion detection and behavioral anomaly monitoring system built in Python on Ubuntu WSL.

As attackers move past network perimeters, they often decode hidden payloads, spawn unusual child processes, check privileges, and tamper with sensitive files like `~/.ssh/authorized_keys`. Host Sentinel protects the system by monitoring live process trees, watching critical files for unauthorized edits, scoring behavioral anomalies statistically, and providing an embedded Bash shell alongside an AI triage assistant inside one live web dashboard.

---

### 2. How Is It Built?

System Overview

Host Sentinel splits its work into three main parts:

1. Host Telemetry & File Integrity Engine (`engine/`)
   - File Integrity Monitor (`fim_watcher.py`): Watches critical Linux and user files (`/etc/passwd`, `/etc/sudoers`, `~/.ssh/authorized_keys`, `~/.bashrc`, `~/.profile`) in real time using `watchdog` and SHA-256 (`hashlib`), immediately flagging unauthorized edits, permission changes, or atomic file replacements.
   - Process Ancestry Tracker (`proc_monitor.py`): Reads live `/proc` process trees via `psutil` to map parent-child execution chains (`PID` and `PPID`) so you can trace which parent process spawned a suspicious command.
   - Telemetry Store (`telemetry_store.py`): Saves host events, process snapshots, risk scores, and clean SHA-256 baselines in SQLite so the dashboard and AI assistant always have live context.

2. Behavioral Analytics & UEBA Scoring (`ml/`)
   - Feature Extractor (`feature_extractor.py`): Pulls behavioral signals from live host activity, including command Shannon entropy (to spot encoded or obfuscated payloads), privilege escalation bursts (`sudo`/`su`), and process spawn rates.
   - UEBA Scorer (`ueba_engine.py`): Computes a real-time risk score using statistical Median and Median Absolute Deviation (MAD) baselines alongside risk attribution bars showing exactly which behavior triggered the spike.

3. Live Dashboard, Embedded Shell & AI Triage (`ui/`)
   - Backend & WebSocket Shell (`server.py`): FastAPI server providing telemetry APIs, an interactive browser Bash terminal over WebSockets and Python `pty`, and a Groq API triage assistant grounded in a security-analyst system prompt and live host telemetry.
   - Web Dashboard (`index.html`): Built with HTML5, CSS3, JavaScript, and Chart.js to display:
     - Live UEBA Risk Score gauge (`8.0` normal baseline vs. elevated anomaly spikes).
     - Behavioral Anomaly Timeline plotting risk score against process spawn rate.
     - Process Ancestry Tree (`PID` / `PPID` chains) and File Integrity Monitor (`Intact` vs. `Modified`).
     - Embedded Bash shell for immediate incident containment and Host Sentinel AI chat.
   - Safe Attack Simulator (`simulate_attacks.py`): Emulates Base64 payload decoding, rapid `sudo`/`su` privilege checks, and unauthorized SSH key injection (`~/.ssh/authorized_keys`) to test detection and containment safely.

Tech Stack

| Part | Tools Used |
| :--- | :--- |
| Host & File Telemetry | Python 3, `psutil`, `watchdog`, `hashlib` (SHA-256) |
| Behavioral Scoring (UEBA) | Python 3 (Median & MAD Scorer, Shannon Entropy) |
| Backend & Live Terminal | Python 3, FastAPI, Uvicorn, WebSockets, Python `pty` |
| Database | SQLite |
| Web Dashboard | HTML5, CSS3, JavaScript, Chart.js |
| AI Triage Assistant | Groq API (System-Prompt & Telemetry Grounded) |
| Target Environment | Linux / Ubuntu (WSL 2) |

Project Files

```text
Host-Sentinel/
├── engine/
│   ├── fim_watcher.py        # SHA-256 File Integrity Monitor & watchdog observer
│   ├── proc_monitor.py       # Live PID/PPID process ancestry collector (psutil)
│   └── telemetry_store.py    # SQLite persistence layer for events & FIM baselines
├── ml/
│   ├── feature_extractor.py  # Behavioral signal & Shannon entropy extraction
│   └── ueba_engine.py        # Median & MAD UEBA anomaly scorer & attribution logic
├── ui/
│   ├── index.html            # Live dashboard UI (Chart.js, FIM, Ancestry, AI Chat)
│   ├── server.py             # FastAPI endpoints, WebSocket PTY shell & Groq AI triage
│   └── simulate_attacks.py   # Controlled attack simulation script
├── requirements.txt          # Required Python libraries
└── README.md                 # Project overview and setup guide
```

---

### 3. What Does It Look Like in Action?

> Live Video Demo: [Watch the full system walkthrough and live UEBA, FIM & containment demo on LinkedIn](https://www.linkedin.com/posts/your-post-url-here)

What you will see in the demo:
- Starting the FastAPI server and opening the Host Sentinel dashboard on Ubuntu WSL in its normal baseline (`8.0` UEBA risk score and intact SHA-256 file hashes).
- Testing the Groq-powered Host Sentinel AI assistant to show its security-analyst system prompt guardrails and live telemetry awareness.
- Running the safe attack simulation (`simulate_attacks.py`) to decode a Base64 payload, trigger privilege checks, and inject a test key into `~/.ssh/authorized_keys`.
- Seeing the UEBA risk score climb, the anomaly timeline spike, `PID`/`PPID` child chains appear in the Process Ancestry Tree, and `authorized_keys` flip to `Modified` in FIM.
- Asking Host Sentinel AI for triage steps and running live containment commands (`sed`, `chmod`, `grep`, `pgrep`, `pkill`) in the embedded Bash shell before resetting the baseline back to `8.0`.

---

### 4. How Do I Run It?

What You Need First
- A Linux machine or Windows with Ubuntu WSL (WSL 2 recommended)
- Python 3.10+ and `pip`
- A Groq API key (`GROQ_API_KEY`) for the Host Sentinel AI triage assistant

Step 1: Download the Project
```bash
git clone [https://github.com/Jai1216790/Host-Sentinel.git](https://github.com/Jai1216790/Host-Sentinel.git)
cd Host-Sentinel
```

Step 2: Install Python Libraries
```bash
pip install -r requirements.txt
```

Step 3: Set Your Groq API Key
```bash
export GROQ_API_KEY="your_groq_api_key_here"
```

Step 4: Start the Host Sentinel Server and Dashboard
```bash
uvicorn ui.server:app --host 127.0.0.1 --port 8000
```
Once it starts, open your browser and go to:
```text
[http://127.0.0.1:8000](http://127.0.0.1:8000)
```

Step 5: Test It with a Simulated Attack

Click **Run Safe Attack Demo** directly on the dashboard (or run `python3 ui/simulate_attacks.py` in a second terminal). Within seconds, the dashboard will elevate the risk score, highlight the spawned process chain, and flag `~/.ssh/authorized_keys` as `Modified`.

---

### Disclaimer
This project was built for learning and defensive security practice. Only run the attack simulation script on systems and lab environments you own or have permission to test.
