# System Architecture - CertAutomator

**Version**: 1.2.2
**Date**: 2026-12-20
**Author**: Systems Architecture Team

## 1. High-Level Design
CertAutomator 1.2.2 implements a modular **Source-Storage-Sink** architecture with **Dual-Envelope Cryptography** to handle the full lifecycle of SSL/TLS certificates across homelab and enterprise Aruba networking infrastructure.

```mermaid
graph TD
    User[User / Admin] -->|HTTPS| WebUI[Web Dashboard]
    WebUI -->|REST API| Flask[Flask Backend]

    subgraph Dual Envelope Cryptography
    Pass[Master Password] -->|PBKDF2HMAC| PE[Password Envelope]
    RecKey[Emergency Recovery Key] -->|PBKDF2HMAC| RE[Recovery Envelope]
    PE -->|Unwraps| MVK[Master Vault Key - 256-bit MVK]
    RE -->|Unwraps| MVK
    end

    MVK -->|AES-256| Storage[(Encrypted Vault Storage config.yaml)]

    subgraph Inbound Sources
    ACME[ACME Source / Let's Encrypt]
    NPM[NPM Source / Pull]
    UPLOAD[Manual Upload]
    end

    ACME -->|Fetch| Manager[Cert Manager Orchestrator]
    NPM -->|Pull| Manager
    UPLOAD -->|POST| Manager

    Manager -->|Decrypt/Encrypt MVK| Storage
    Manager -->|Alias Resolution & Dispatch| Factory[Handler Factory]

    subgraph Sinks / Handlers
    Factory -->|Proxmox| H1[PVE Handler]
    Factory -->|TrueNAS| H2[SCALE Handler]
    Factory -->|Nginx / Linux| H3[Generic SSH]
    Factory -->|Aruba ClearPass| H4[ClearPass Handler]
    Factory -->|Aruba MM / MD| H5[AOS 8 Handler]
    Factory -->|Aruba CX| H6[AOS-CX Handler]
    Factory -->|Aruba ProCurve| H7[AOS-S Handler]
    end

    H1 -->|HTTPS| Ext1[Proxmox Node]
    H2 -->|WS/REST| Ext2[TrueNAS Node]
    H3 -->|SSH| Ext3[Linux Host]
    H4 -->|REST + PFX| Ext4[ClearPass Cluster]
    H5 -->|REST :4343 + SCP| Ext5[Mobility Master / Controller]
    H6 -->|REST v10.xx| Ext6[Aruba CX Switch]
    H7 -->|SSH + REST cli_batch| Ext7[ProCurve / AOS-S Switch]
```

## 2. Dual-Envelope Cryptography Architecture
- **Master Vault Key (`MVK`)**: A 256-bit random secret that encrypts `config.yaml` and private keys (`privkey.enc`).
- **Password Envelope**: Wraps `MVK` using PBKDF2HMAC (SHA-256, 100,000 iterations) derived from the user's Master Password.
- **Recovery Envelope**: Wraps `MVK` using PBKDF2HMAC derived from the 32-character Emergency Recovery Key.
- **Zero Data Loss Recovery**: Recovering via `/api/recover` unwraps `MVK` using the Emergency Recovery Key and re-encrypts `MVK` with a new Master Password without wiping configurations or keys.

## 3. Aruba Network Infrastructure Integration Architecture
All four Aruba handlers extend `CertificateHandler` and are resolved dynamically through `CertManager.get_handler()` so custom service-type aliases work identically for renewals, expiry checks, and expired-certificate cleanup:

- **ArubaOS 8 (`aruba_aos8_handler.py` — `aruba_mm` / `aruba_md`)**: Shared `ArubaAOS8Handler` base targeting `/mm/mynode` (Mobility Master/Conductor) and `/md` (Controller/Gateway). Combines REST API (`:4343`, `UIDARUBA`, optional `X-CSRF-Token`) with native SCP sink staging to device flash (SFTP fallback), optional OpenSSL PFX conversion, `crypto_local_pki_cert` import (SSH `crypto pki-import` fallback), `web_server` / `httpd_wrap_prof` binding, isolated `write_memory` commit, and automated expired-certificate cleanup.
- **Aruba CX (`aruba_cx_handler.py` — `aruba_cx`)**: Uses the official AOS-CX REST API (`v10.xx`) with automatic version discovery (`/rest/`), 32-character identifier enforcement, Trust Anchor profile management (`/system/pki_ta_profiles`), leaf certificate/key upload (`/system/pki_x509_certificates` with `/certificates` fallback and SSH CLI fallback), non-destructive `certificate_association` merging across switch applications, reload-resilient `startup-config` persistence (`/fullconfigs/startup-config`).
- **Aruba ProCurve / AOS-S (`aruba_aoss_handler.py` — `aruba_aoss`)**: Hybrid interactive SSH CLI (banner handling, `enable` elevation, `no page`, `Ctrl-D` PEM streaming) paired with the official AOS-S REST API (`/rest/vX/login-sessions`, base64 `/cli_batch` with `/cli` fallback). Supports `auto`, `signed_csr` (for classic ProCurve firmware enforcing local CSR keypairs), and `ta_only` modes.

## 4. Technology Stack
- **Runtime**: Python 3.13 (Slim Bookworm)
- **Web Framework**: Flask 3.x (Gunicorn WSGI)
- **Security**:
    - `cryptography>=50.0.2` (PBKDF2HMAC, Fernet AES-256)
    - `urllib3>=2.8.0` & `requests>=2.34.2`
- **Transport & Packaging**:
    - `paramiko>=3.5.0` (SSH, SFTP, native SCP sink, and interactive network CLI shells)
    - `openssl` (PKCS#12 / PFX conversion with legacy compatibility fallback)
    - `websocket-client>=1.9.2` (TrueNAS SCALE JSON-RPC)
    - `acme>=5.8.0` (Python ACME v2 Protocol)

## 5. Core Logic Flow (v1.2.2)
1. **Authentication**: User provides password or recovery key to unlock `MVK`.
2. **Legacy Auto-Migration**: Legacy single-password vaults are automatically migrated to Dual-Envelope mode on first login.
3. **Collection**: Sources (ACME, NPM) check for updated certificates upstream.
4. **Deduplication**: Serial number / SHA256 comparison against active certs in `/certs`.
5. **Alias Resolution & Distribution**: Resolves service-type aliases via `CertManager.get_handler()`, decrypts private keys using `MVK`, and dispatches updates to configured sinks (including Aruba AOS 8, AOS-CX, and AOS-S targets).

## 6. Security Framework
- **DoS Protection**: Mandatory timeouts on all external network IO.
- **Credential Protection**: All service tokens/passwords are Fernet-encrypted; Web UI JSON previews mask passwords (`"********"`).
- **Privilege Separation**: App runs as `appuser:1000`. No root required for internal logic.

## 7. Deployment
- **Containerization**: Single multi-arch Docker image (`linux/amd64`, `linux/arm64`) supporting `dev` and `prod` profiles via volume mapping.
- **Persistence**: Relies on host-mounted volumes for `/certs`, `/backup`, `auth.json`, `/app/config.yaml`, and `/app/logs`.
