# FROGÉ Cyber Connector

Lightweight, **read-only defensive telemetry connector** for Linux and Windows servers.

## Security Guarantees

- **No remote shell / arbitrary command execution.**
- **Outbound HTTPS/TLS only** — no inbound firewall ports required on customer servers.
- **Single-use expiring enrollment token** exchanged for device credentials & X.509 certificate.
- **Encrypted local offline buffer** (`buffer.sqlite3` encrypted with Fernet key stored mode `0600`).
- **Strict declarative policy validation** — rejects executable keys (`command`, `shell`, `exec`, etc.).
- **Clean uninstallation** via `python -m src.main uninstall --config config.yaml`.

## Terminal Installation (No Installer)

### Linux
```bash
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber/froge-cyber-connector
sudo bash packaging/linux/install.sh
```

### Windows PowerShell
```powershell
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber\froge-cyber-connector
.\packaging\windows\install.ps1
```

### Quick Local Run
```bash
python -m venv .venv
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Edit backend_url and organization_id in config.yaml
python -m src.main enroll --config config.yaml --token <SINGLE_USE_TOKEN>
python -m src.main run --config config.yaml
```

## Commands

- `enroll --config config.yaml --token <TOKEN>` — Complete single-use enrollment.
- `run --config config.yaml [--once]` — Send heartbeats, collect permitted telemetry, buffer & flush events.
- `status --config config.yaml` — Show enrollment and offline buffer status.
- `diagnostics --config config.yaml` — Check backend TLS/API reachability.
- `uninstall --config config.yaml` — Remove local credentials and encrypted buffer cleanly.
