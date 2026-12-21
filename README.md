# HoneyPot

### 1. What Is This?
HoneyPot is an interactive SSH and web deception and threat triage engine built in Python on Ubuntu WSL.

Rather than blocking attackers immediately at the perimeter, HoneyPot lures them into a controlled decoy environment—a Paramiko SSH listener backed by a fake JSON filesystem and decoy web routes. It logs every brute-force attempt, web probe, and shell command, maps activity to MITRE ATT&CK Tactics and Technique IDs, generates plain-English AI threat briefs via the Groq API, and outputs ready-to-run Linux `iptables` drop rules inside one live web dashboard.

---

### 2. How Is It Built?

System Overview

HoneyPot splits its work into three main parts:

1. Decoy SSH, Shell Engine & Telemetry Store (`app/`)
  - Decoy SSH Server (`ssh_server.py`): Paramiko-backed SSH listener that captures brute-force logins and interactive shell commands safely without exposing the real host OS.
  - Interactive Shell Engine (`shell_engine.py`): Runs a fake JSON filesystem (`whoami`, `ls`, `cat .env`, `wget`) to serve bait files and safely log payload download attempts.
  - Telemetry Store (`database.py`): Saves SSH sessions, brute-force attempts, web probes, and risk scores in SQLite (WAL mode) so the dashboard and AI engine always have live context.

2. AI Triage & MITRE ATT&CK Mapping (`app/ai_engine.py`)
  - MITRE ATT&CK Rule Engine: Tags captured commands and web requests with standardized Technique IDs (`T1110`, `T1082`, `T1105`) across four Kill Chain tactics: Initial Access, Credential Access, Discovery, and Execution / C2.
  - AI Threat Triage (Groq API): Reads raw session logs, computes a dynamic risk score (`0–100`), writes a plain-English analyst brief, and generates copyable Linux `iptables` drop rules.

3. Live Dual-Mode Dashboard & Web Decoys (`app/main.py` & `static/index.html`)
  - Backend & Decoy Web Routes (`main.py`): FastAPI server providing telemetry APIs, WebSocket updates, and decoy web endpoints (e.g., `/wp-admin`, `/.env`, `/admin/login`).
  - Dual-Mode Web Dashboard (`index.html`): Built with HTML5, CSS3, and JavaScript, split into two modes:
    - **Defender Mode:**
      1. *Overview & Brute-Force:* Live KPIs, timeline, MITRE Kill Chain, and bar charts for attack types and top usernames.
      2. *Sessions & AI Triage:* Captured command logs, AI threat briefs, and copyable `iptables` rules.
      3. *Web Probes:* Logs scans and probes hitting decoy web routes.
    - **Attacker Mode:**
      1. *Interactive SSH Shell:* Safe browser-based shell running on the fake JSON filesystem.
      2. *One-Click Simulators:* Launchers for Brute-Force Bursts and Web Probe Scans.

Tech Stack

| Part | Tools Used |
| :--- | :--- |
| Backend & Live API | Python 3, FastAPI, Uvicorn, WebSockets, Pydantic |
| Decoy SSH & Shell | Paramiko, Fake JSON Filesystem |
| Database | SQLite (WAL mode) |
| Web Dashboard | HTML5, CSS3, Vanilla JavaScript |
| AI Triage & Mapping | Groq API, `python-dotenv`, MITRE ATT&CK Rules |
| Containment & Lab | Linux / Ubuntu (WSL 2), `iptables` |

Project Files

```text
HoneyPot/
├── app/
│   ├── ai_engine.py          # Groq API integration & MITRE ATT&CK triage logic
│   ├── database.py           # SQLite database schema & queries
│   ├── main.py               # FastAPI backend, decoy web routes & WebSocket API
│   ├── shell_engine.py       # Fake JSON filesystem & interactive shell handler
│   └── ssh_server.py         # Paramiko decoy SSH server
├── static/
│   └── index.html            # Dual-mode dashboard (Defender & Attacker UI)
├── requirements.txt          # Required Python libraries
└── README.md                 # Project overview and setup guide
```

---

### 3. What Does It Look Like in Action?

> Live Video Demo: [Watch the full system walkthrough and live deception, AI triage & iptables containment demo on LinkedIn](YOUR_LINKEDIN_POST_URL_HERE)

What you will see in the demo:
- Launching the FastAPI dashboard and Paramiko decoy SSH server on Ubuntu WSL and switching between **Defender Mode** and **Attacker Mode**.
- Running a **Brute-Force Burst** and watching live KPIs, the timeline, and top username charts update in real time.
- Triggering a **Web Probe Scan** against decoy endpoints (e.g., `/wp-admin`, `/.env`, `/admin/login`) and inspecting logged risk scores.
- Interacting with the safe SSH shell on the fake JSON filesystem, tagging actions across the MITRE ATT&CK Kill Chain, and generating an AI threat brief.
- Copying the generated `iptables` drop rule into Ubuntu WSL and verifying the live block with `sudo iptables -L INPUT -n -v --line-numbers`.

---

### 4. How Do I Run It?

What You Need First
- A Linux machine or Windows with Ubuntu WSL (WSL 2 recommended)
- Python 3.10+ and `pip`

Step 1: Download the Project
```bash
git clone [https://github.com/Jai1216790/Honeypot.git](https://github.com/Jai1216790/Honeypot.git)
cd Honeypot
```

Step 2: Install Python Libraries
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Step 3: Start the FastAPI Dashboard & Web Decoy (Terminal 1)
```bash
source .venv/bin/activate
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Once it starts, open your browser and go to:
```text
[http://127.0.0.1:8000](http://127.0.0.1:8000)
```

Step 4: Start the Decoy SSH Server (Terminal 2)
```bash
source .venv/bin/activate
python3 app/ssh_server.py
```

Step 5: Verify Live Firewall Rules (Terminal 3)
Paste any `iptables` rule copied from the dashboard, then verify the live drop rule:
```bash
sudo iptables -L INPUT -n -v --line-numbers
```

---

### Disclaimer
This project was built for learning and defensive security practice. Only run the honeypot and attacker simulators on systems and isolated lab environments you own or have permission to test.
