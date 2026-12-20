# CertAutomator

**The Centralized "Vault" that Solves the Pain of Certificate Renewals.**

> [!NOTE]
> This is a personal hobby project of mine, built to eliminate the manual toil and frustration of managing SSL certificates across different platforms.

CertAutomator is a powerful, secure, and user-friendly web application designed to eliminate the manual "pain" of SSL certificate management. It provides a single point of upload for your certificates and automatically distributes them to a wide range of services across your network.

---

## Key Features

### Secure by Design
- **Dual-Envelope Encryption**: Credentials, configs, and **Private Keys** (`privkey.enc`) are encrypted on disk with a 256-bit Master Vault Key (`MVK`), wrapped in dual password and recovery envelopes.
- **Zero-Data-Loss Recovery**: Reset forgotten Master Passwords using your 32-character Emergency Recovery Key without wiping service targets, configs, or SSL private keys.
- **Hardened Sessions**: Built-in CSRF protection, HttpOnly cookies, strict session cookie hardening, and non-root execution (UID 1000).

### Intelligent Automation
- **Zero-Touch Startup**: Automatically verifies the health of all local and remote certificates immediately upon launch.
- **Nightly Health Checks**: Runs a global verification engine every night at 12:30 AM to catch expiring certificates before they cause outages.
- **UTC-Aware Accuracy**: Precision expiration tracking synced to global UTC time.

### Broad Integration Support
CertAutomator speaks the language of your favorite local and enterprise services:
- **API Drivers**: Proxmox, TrueNAS (SCALE/CORE), OPNsense, Portainer, Aruba CX Switches (AOS-CX REST `v10.xx`).
- **Hybrid Network Automation**: Aruba Mobility Master / Conductor & Controller / Gateway (AOS 8 REST `:4343` + SCP), Aruba ProCurve / AOS-S Switches (SSH + REST `cli_batch`).
- **SSH/SCP Tunneling**: OpenMediaVault (OMV), Syncthing, Wazuh, Heimdall, Generic Linux.
- **Advanced Conversion**: Aruba ClearPass (PEM to PFX auto-conversion).
- **Extensible**: Generic Webhooks and custom alias handler support.

---

## What's New in v1.2.2?
- **OPNsense Zero-Touch In-Place Renewal & Auto-Reload (`Build v1.2.2.20261220.03`)**: In-place certificate renewal preserving `refid` (`POST /api/trust/cert/set/<uuid>` with SSH native PHP `config.inc` fallback and stale duplicate consolidation), `config.xml` reference auto-discovery across 13 subsystems (`webgui`, `haproxy`, `openvpn`, `ipsec`, `captiveportal`, `nginx`, `caddy`, `unbound`, `syslog`, `monit`, `freeradius`, `proxy`, `bind`), automatic plugin REST/SSH reloads (`webgui` restarted last), and a dedicated OPNsense UI configuration panel with `ssh_password` secret masking.
- **Aruba Mobility Master / Conductor (`aruba_mm`) & Controller / Gateway (`aruba_md`)**: Shared AOS 8 handler using the official REST API (`:4343`, `UIDARUBA` + `X-CSRF-Token`) and native SCP staging (SFTP fallback) with PEM/PFX support, certificate rotation, isolated `write_memory` commits, and expired-certificate cleanup.
- **Aruba CX Switches (`aruba_cx`)**: Native AOS-CX REST API (`v10.xx`) integration with auto version discovery, Trust Anchor profile management, non-destructive `certificate_association` updates, reload-resilient `startup-config` saves, and SSH fallback.
- **Aruba ProCurve / AOS-S Switches (`aruba_aoss`)**: Interactive SSH PEM import paired with REST `cli_batch` commit support across `auto`, `signed_csr`, and `ta_only` deployment modes.
- **Web UI & Alias Resolution**: Added dedicated Aruba guides/forms with secret masking and smart MM/MD `config_path` auto-switching, plus alias-aware handler resolution across renewals and cleanups.
- **Security Hardening & Zero-CVE Dependency Upgrades (`Build v1.2.2.20261220.02+`)**: Auth rate limiting (`429`), setup-override lock (`403`), ephemeral random `FLASK_SECRET`, API secret masking, strict path-traversal & remote command-injection defenses, XSS escaping, and HTTP security headers. Upgraded `paramiko>=5.1.0` (CVE-2026-44405), `setuptools>=84.2.1` (GHSA-xmj3-9gf7-h52w), `cryptography>=51.0.1`, `urllib3>=2.8.1`, `certifi>=2026.11.20`, `pyyaml>=6.0.5`, `gunicorn>=27.0.1`, and `acme>=5.12.1` (0 OSV CVEs across all 33 installed packages).
- **Includes all v1.2.1 reliability features**: Dual-Envelope Cryptography (`MVK`), background watchdog scheduler under Gunicorn, and Portainer distroless hardening.

---

## Environment Variables Reference

| Variable | Default | Required | Description |
| :--- | :--- | :--- | :--- |
| `FLASK_SECRET` | Random 256-bit ephemeral key (set explicitly for persistence) | **Yes** (in Prod) | Cryptographic signing key for session cookies and CSRF tokens. |
| `USE_HTTPS` | `'false'` | Optional | Enforces `Secure` cookie flag when running behind HTTPS reverse proxies. |
| `TZ` | `UTC` | Optional | Container timezone (e.g., `America/Los_Angeles`). Determines the 12:30 AM nightly schedule. |
| `RECOVERY_KEY` | `None` | Optional | Auto-unlocks vault internally on container reboot using your 32-char Recovery Key (Web UI still requires login). |
| `MASTER_PASSWORD` | `None` | Optional | Auto-unlocks vault internally on container reboot using Master Password (Web UI still requires login). |
| `CONFIG_PATH` | `/app/config.yaml` | Optional | Path to AES-256 encrypted configuration file. |
| `AUTH_PATH` | `/app/auth.json` | Optional | Path to authentication and Dual-Envelope credential storage. |
| `CERT_DIR` | `/certs` | Optional | Root directory for managed certificate packs. |
| `BACKUP_DIR` | `/backup` | Optional | Location for rolling historical backups of `config.yaml` (retains last 20). |
| `LOG_FILE` | `/app/logs/cert_automate.log` | Optional | Path to application rotating log file. |

---

## Quick Start

### 1. Create a `docker-compose.yml`
```yaml
services:
  cert-automator:
    image: lokeshsg/cert-automator:latest
    container_name: cert-automator
    restart: unless-stopped
    ports:
      - "5050:5050"
    volumes:
      - ./config.yaml:/app/config.yaml
      - ./auth.json:/app/auth.json
      - ./certs:/certs
      - ./backup:/backup
      - ./logs:/app/logs
    environment:
      - FLASK_SECRET=GenerateASecretStringHere
      - USE_HTTPS=true
      - TZ=America/Los_Angeles
      # Optional: Auto-unlock on container reboot for unattended automation
      # - RECOVERY_KEY=Your32CharEmergencyRecoveryKey
```

### 2. Initialize & Launch
```bash
# Create persistent storage files & match non-root container UID 1000
touch config.yaml auth.json
mkdir -p certs backup logs
chown -R 1000:1000 config.yaml auth.json certs backup logs

# Fire it up
docker compose up -d
```

### 3. Setup
Visit `http://[server-ip]:5050` to set your administrator credentials and initialize your encrypted vault!

---

## How it Works
1. **Upload**: You upload a certificate pack (Cert + Key + optional Chain) once.
2. **Assign**: You map that certificate to your services (e.g., "Proxmox Cluster").
3. **Automate**: CertAutomator handles the transmission, format conversion, and service restarts for you.
4. **Monitor**: The dashboard shows you two statuses: **Local Pack** (is the file ready?) and **Deployed** (is the service actually using it?).

---

## Documentation & Community
Full setup guides, architecture diagrams, security specs, and the REST API reference live in the **[GitHub Wiki](https://github.com/lokesh-sg/cert-automator/wiki)**.

CertAutomator is built for the community. If you encounter issues or want to suggest a new handler, please check the logs or reach out on [GitHub](https://github.com/lokesh-sg/cert-automator)! 

*Built for privacy and automation.*
