# CertAutomator - v1.2.2
> Enterprise-grade Certificate Management Solution

**The Centralized Vault for Automated SSL Certificate Management.**

![Main Dashboard](assets/images/CertAutomator%20Dashboard.png)

> [!NOTE]
> **Project Status**: This is a free, open-source hobby project designed to eliminate the manual toil of managing certificates across homelabs and small networks.

---

## What is CertAutomator?
**CertAutomator** is a secure, self-hosted web application that acts as a single source of truth for your SSL certificates. Instead of manually logging into Proxmox, TrueNAS, Portainer, and OPNsense to update expiring certificates, you upload them **once** to CertAutomator. It then automatically handles the distribution, format conversion (PEM/PFX), and service restarts for you.

## Key Features

### Secure by Design
- **Dual-Envelope Encryption**: Private keys and vault configurations are encrypted with a 256-bit Master Vault Key (`MVK`), wrapped in dual password and recovery envelopes.
- **Zero-Data-Loss Recovery**: Reset forgotten Master Passwords using your 32-character Emergency Recovery Key without wiping target service configs or SSL private keys.
- **Hardened Execution**: Runs as non-root (UID 1000), includes global CSRF protection, HttpOnly cookies, and strict session hardening.

### Automation & Intelligence
- **Automated Certificate Sources**: Pull renewed certs via **Native ACME** (Let's Encrypt / ZeroSSL with Cloudflare DNS-01) or over SSH from **Nginx Proxy Manager**, or upload PEM packs manually.
- **Zero-Touch Scheduler**: Runs an initial source pull, health check, and expiry check **10 seconds after vault unlock**, then repeats nightly at **12:30 AM** (container `TZ`). Supports unattended auto-unlock via `RECOVERY_KEY` or `MASTER_PASSWORD`.
- **Smart Deduplication**: Uses SHA-256 hash diffing and only pushes updates when certificate bytes actually change.

### Supported Integrations
CertAutomator speaks the native API languages of your favorite services (and supports custom service-type aliases):
- **Virtualization**: Proxmox VE
- **Storage**: TrueNAS (SCALE & CORE), OpenMediaVault (OMV)
- **Network**: OPNsense, Aruba ClearPass, Aruba Mobility Master / Conductor (AOS 8), Aruba Controller / Gateway (AOS 8), Aruba CX Switches (AOS-CX), Aruba ProCurve / AOS-S Switches
- **Containers**: Portainer (with distroless SSH Auto-Detect & self-healing container restart)
- **Generic**: SSH/SCP support for Syncthing, Wazuh, Heimdall, and Linux servers, plus **Generic HTTP/HTTPS Webhooks**.

---

## Screenshots

| Dashboard | Service Manager |
|:---:|:---:|
| ![Cert Manager](assets/images/Certificate%20Manager.png) | ![Service List](assets/images/Service%20Manager.png) |
| **Monitor Expirations** | **Manage Integrations** |

---

## Quick Start

### 1. Run with Docker Compose
Create a `docker-compose.yml`:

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
      # Unattended auto-unlock on container/host restart (optional):
      # - MASTER_PASSWORD=YourVaultPassword
      # - RECOVERY_KEY=YourEmergencyRecoveryKey
      # Note: CERT_DIR and BACKUP_DIR env vars are optional.
      # The app automatically detects if '/certs' or '/backup' are mounted.
```

### 2. Set Permissions
**Crucial**: CertAutomator runs as a secure user (UID 1000).
```bash
# On your host
touch config.yaml auth.json
mkdir -p certs backup logs
chown -R 1000:1000 config.yaml auth.json certs backup logs
```

### 3. Launch
```bash
docker compose up -d
```
Visit `http://localhost:5050` to initialize your vault!

### 4. Full Documentation & Environment Variables
- Browse the complete **[GitHub Wiki](https://github.com/lokesh-sg/cert-automator/wiki)** for step-by-step setup guides, architecture diagrams, security specs, and the full REST API reference.
- For all supported environment variables, see the **[Environment Variables Reference](documentation/ENVIRONMENT_VARIABLES.md)**.

---

## What's New in v1.2.2?
- **OPNsense Zero-Touch In-Place Renewal & Auto-Reload (`Build 20261220.03`)**: Updates certificates in-place via `POST /api/trust/cert/set/<uuid>` (with native OPNsense PHP `config.inc` fallback & stale duplicate consolidation over SSH), auto-discovers references across 13 subsystems in `config.xml` (`webgui`, `haproxy`, `openvpn`, `ipsec`, `captiveportal`, `nginx`, `caddy`, `unbound`, `syslog`, `monit`, `freeradius`, `proxy`, `bind`), reloads affected plugins automatically, and restarts `webgui` last via `configctl webgui restart`.
- **Aruba Mobility Master / Conductor (`aruba_mm`) & Controller / Gateway (`aruba_md`)**: Shared AOS 8 handler combining the official REST API (`:4343`, `UIDARUBA` + `X-CSRF-Token`) with native SCP staging (SFTP fallback), PEM/PFX support, certificate rotation, isolated `write_memory` commits, and expired-certificate cleanup.
- **Aruba CX Switches (`aruba_cx`)**: Official AOS-CX REST API (`v10.xx`) integration with auto version discovery, 32-character name enforcement, Trust Anchor profile upserts, non-destructive `certificate_association` merging, reload-resilient `startup-config` saves, and optional SSH CLI fallback.
- **Aruba ProCurve / AOS-S Switches (`aruba_aoss`)**: Interactive SSH PEM import combined with official AOS-S REST API (`cli_batch`) commit support across `auto`, `signed_csr`, and `ta_only` modes (with clear handling for classic ProCurve local-keypair CSR constraints).
- **Security & Zero-CVE Dependency Hardening (`Build 20261220.02`)**: Ephemeral random `FLASK_SECRET`, setup-override lock (`403`), sliding-window auth rate limiting (`429`), API secret masking (`"********"`), `0600` file perms, zero-wipe temp key deletion, HTTP security headers/CSP, `realpath`/`commonpath` path guards, `shlex.quote` command-injection hardening, XSS escaping, and **0 OSV CVEs** across all 33 installed Python packages (`paramiko>=5.1.0`, `cryptography>=51.0.1`, `setuptools>=84.2.1`, `urllib3>=2.8.1`, `certifi>=2026.11.20`, `pyyaml>=6.0.5`, `gunicorn>=27.0.1`, `acme>=5.12.1`).
- **Alias Resolution & UI Improvements**: Added dedicated Aruba configuration panels, guides, secret masking, smart MM/MD `config_path` switching, and alias-aware handler resolution in `renew_service()` / `cleanup_service()`.
- **Guides**: See **[Aruba Networking Guide](documentation/aruba_networking_guide.md)**, **[Changelog](documentation/changelog.md)**, and the **[GitHub Wiki](https://github.com/lokesh-sg/cert-automator/wiki)**.

---

## Community
Issues and Pull Requests are welcome!
*Built for privacy and homelab automation.*
