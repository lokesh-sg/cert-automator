# Technical Specifications - CertAutomator

**Version**: v1.2.2.20261220.02
**Date**: 2026-12-20
**Author**: Lokesh G

## 1. Project Structure
```text
/cert-automate/
├── dev/                     # Source of Truth
│   ├── app/
│   │   ├── static/          # CSS/JS (Cyber Vault Theme)
│   │   ├── templates/       # HTML (Dashboard + Dynamic Service Forms)
│   │   ├── server.py        # Flask App / Entrypoint
│   │   ├── cert_manager.py  # Logic Core (Scheduler, Alias Resolution & Orchestration)
│   │   ├── config_manager.py# Encrypted Config & DEFAULT_TYPES Registry
│   │   ├── main.py          # CLI Batch Runner
│   │   ├── acme_source.py   # Native ACME Client (v1.2.0)
│   │   ├── npm_source.py    # NPM Pull Integration (v1.2.0)
│   │   ├── aruba_aos8_handler.py  # Aruba MM / Conductor & Controller / Gateway (v1.2.2)
│   │   ├── aruba_cx_handler.py    # Aruba CX Switches / AOS-CX (v1.2.2)
│   │   ├── aruba_aoss_handler.py  # Aruba ProCurve / AOS-S Switches (v1.2.2)
│   │   └── *_handler.py     # Other Service Adapters (Proxmox, TrueNAS, ClearPass, etc.)
│   ├── config.yaml          # Encrypted Service & Source Configuration
│   ├── Dockerfile           # Python 3.13-slim Base
│   └── docker-compose.yml   # Multi-environment Orchestration
├── certs/                   # Active Certificates (Unified Volume)
├── backups/                 # Encrypted Config & Cert Backups
├── code_backup/             # Versioned Release Archives (Local Vault, Gitignored)
├── documentation/           # System Docs & Guides (incl. aruba_networking_guide.md)
└── run_dev.sh               # Local Development Launcher
```

## 2. Certificate Lifecycle Architecture (v1.2.2)
CertAutomator implements a **Source-Storage-Sink** architecture with alias-aware handler resolution (`CertManager.get_handler()`).

### 2.1 Sources (Inbound)
- **Native ACME**: Automated issuance via Let's Encrypt/ZeroSSL using DNS-01 (Cloudflare).
- **Nginx Proxy Manager**: Automated certificate pulling from active NPM instances.
- **Manual Upload**: Multi-part PEM upload via Dashboard.

### 2.2 Storage (Core)
- **Encryption**: Private keys are stored as `privkey.enc` using AES-256 symmetric encryption wrapped under the Dual-Envelope `MVK`.
- **Deduplication**: Pulse-check logic compares SHA-256 / serial numbers of inbound certs vs local storage to prevent redundant service reloads.

### 2.3 Sinks (Outbound)
- **Virtualization / Storage / Security**: Proxmox (`:8006`), TrueNAS SCALE/CORE (WS/REST), OpenMediaVault (SSH), OPNsense (REST), Wazuh (SSH), Portainer (SSH/API).
- **Aruba Networking**:
  - **Aruba ClearPass (`clearpass`)**: OAuth2 REST API + temporary callback PFX download.
  - **Aruba Mobility Master / Conductor (`aruba_mm`) & Controller / Gateway (`aruba_md`)**: Hybrid AOS 8 REST API (`:4343`, `UIDARUBA` + `X-CSRF-Token`) + native SCP sink staging (SFTP fallback), PEM/PFX support, `web_server` / `httpd_wrap_prof` binding, isolated `write_memory`, and `cleanup_expired()`.
  - **Aruba CX Switches (`aruba_cx`)**: AOS-CX REST API (`v10.xx`, auto-discovered via `/rest/`), TA profile upsert (`/system/pki_ta_profiles`), leaf cert/key upload (`/system/pki_x509_certificates` / `/certificates`, SSH fallback), non-destructive `certificate_association` merging, and `startup-config` persistence (`/fullconfigs/startup-config`).
  - **Aruba ProCurve / AOS-S Switches (`aruba_aoss`)**: Interactive SSH PEM import (`auto`, `signed_csr`, `ta_only` modes) + official AOS-S REST API (`/rest/vX/login-sessions`, base64 `/cli_batch` with `/cli` fallback).
- **Generic**: Syncthing, Heimdall, Generic Linux (SSH), and Webhooks.
- **Alias Resolution**: `CertManager.renew_service()` and `CertManager.cleanup_service()` resolve custom service-type aliases via `self.get_handler(target)` across both Web UI and scheduled runs; `main.py` maintains handler parity for CLI batch runs.

## 3. Security Specifications
- **At-Rest Encryption**:
    - **Config**: Fernet (AES-256 via MVK) with PBKDF2HMAC (100k iterations, SHA-256) envelopes.
    - **Keys**: Encrypted at rest as `privkey.enc` via MVK; decrypted to temporary files and wiped in `finally` blocks during renewal.
- **Network Security**: Forced timeouts (10–30s) on external HTTP/API calls and explicit cleanup of temporary PEM/PFX bundles.
- **Runtime**:
    - **Base Image**: Python 3.13 (Secure Slim Bookworm).
    - **Non-Root**: Container runs as `appuser` (UID 1000).
    - **CVE Hygiene**: Production builds include `apt-get dist-upgrade -y` and pinned minimum secure PyPI versions.

## 4. API Reference (Port 5050)
### Core Endpoints
- **GET** `/api/status`: Returns system health, source status, and service states.
- **GET/POST/DELETE** `/api/types`: Lists, creates, or removes custom service-type aliases.
- **POST** `/api/renew/all`: Iterates through all configured services and pushes certificates.
- **POST** `/api/renew/<service_name>`: Renews a single service (resolving aliases via `get_handler()`).
- **POST** `/api/cleanup/<service_name>`: Deletes expired unused certificates for supported handlers (OPNsense, Aruba MM/MD).
- **POST** `/api/upload`: Direct certificate injection.
- **GET** `/api/logs`: Real-time log streaming.

## 5. Environment Setup
### Prerequisites
- Docker & Docker Compose
- Python 3.13 (for local dev)

### Local Dev
```bash
./run_dev.sh
```

### Production Build
```bash
python3 build_scripts/build.py
docker buildx build --builder cert-builder --platform linux/amd64,linux/arm64 \
  -t lokeshsg/cert-automator:v1.2.2 -t lokeshsg/cert-automator:latest \
  -f dev/Dockerfile dev/ --push
```
