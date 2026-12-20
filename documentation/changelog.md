## [v1.2.2] - 2026-12-20 (Latest)

### Added (OPNsense Zero-Touch In-Place Renewal — Build 20261220.03)
- **In-Place Certificate Renewal & Auto-Reload** (`dev/app/opnsense_handler.py`):
    - Updates existing OPNsense certificates in-place via `POST /api/trust/cert/set/<uuid>` (preserving `refid` so bound services keep working without manual reassignment).
    - Reads `/conf/config.xml` over SSH (or `GET /api/core/backup/download/this`) and inspects the XML tree to automatically discover every referenced subsystem across 13 services: `webgui`, `haproxy`, `openvpn`, `ipsec` (`swanctl`), `captiveportal`, `nginx`, `caddy`, `unbound`, `syslog`, `monit`, `freeradius`, `proxy` (`postfix`), and `bind` (including comma-separated lists such as HAProxy `ssl_certificates`).
    - Auto-selects the target certificate by explicit `cert_uuid` → `cert_descr` → active (`in_use`) CN/SAN match (preferring WebGUI) → existing `AutoRenew-*` / `CertAutomator-*` CN/SAN match → first-time import (`/api/trust/cert/add`).
    - Falls back automatically to OPNsense's native PHP `config.inc` (`write_config()`) over SSH using randomized `/tmp/opn_<nonce>_*` staging (`chmod 600`, `shlex.quote`d `argv`, strict ID regex validation, cleaned up in `finally`) if REST `/set/<uuid>` fails or alters `refid`, to consolidate stale duplicate `refid`s for the same CN / managed prefix, or to bind `<ssl-certref>` on first-time import.
    - Automatically reloads all non-WebGUI affected services first (`POST /api/<svc>/service/reconfigure`, falling back to `configctl <svc> restart` / `configctl strongswan restart`), then restarts `webgui` strictly **last** via `configctl webgui restart` (handling expected lighttpd connection drops gracefully). API-only mode still reloads plugins and sets `manual_activation: true` for WebGUI.
- **Secret Masking & Web UI** (`dev/app/config_manager.py`, `dev/app/templates/index.html`):
    - Added `ssh_password` to `SECRET_FIELDS` for API redaction (`"********"`) and write-back preservation.
    - Added **OPNsense In-Place Renewal & Auto-Reload** panel (`update_mode`, optional `cert_descr`, `ssh_user`, `ssh_password`, `ssh_key_path`, `ssh_port`, `auto_reload_services`, and `auto_consolidate_refs`), updated setup guide, and escaped dynamic renewal modal text.
- **Documentation Cleanup**: Removed outdated details across `README.md` and `documentation/*.md` (matching `v1.2.2` code behavior).

### Added (Aruba Networking Integrations)
- **Aruba Mobility Master / Conductor (`aruba_mm`) & Controller / Gateway (`aruba_md`)** (`dev/app/aruba_aos8_handler.py`):
    - Shared ArubaOS 8 handler using the official REST API on port `4343` (`/v1/api/login`, `UIDARUBA`, optional `X-CSRF-Token`) paired with native SCP sink staging to device flash (with SFTP fallback).
    - Supports both combined PEM and OpenSSL-generated PFX/PKCS#12 bundles (with `-legacy` fallback and auto-generated ASCII passphrases), optional `TrustedCA` chain import, automatic certificate name rotation, and isolated `write_memory` commits.
    - Imports `ServerCert` via `/v1/configuration/object/crypto_local_pki_cert` (fallback: `crypto_local_pki`, then SSH `crypto pki-import`) and binds to `web_server` (`switch-cert`, `cp-cert`, `both`, or `import-only`; fallback: `httpd_wrap_prof`).
    - Implements `check_remote_expiry()` (default port `4343`) and `cleanup_expired()` (parses `show crypto-local pki ServerCert` and removes only expired, unused matching certificates).
- **Aruba CX Switches (`aruba_cx`)** (`dev/app/aruba_cx_handler.py`):
    - Native AOS-CX REST API (`v10.xx`) integration with `auto` version discovery via `/rest/` (probing `v10.15`–`v10.04`).
    - Enforces 32-character name limits, upserts Trust Anchor profiles (`/system/pki_ta_profiles`), and uploads leaf certificates + private keys via `/system/pki_x509_certificates` (fallback: `/certificates`, HTTP `409` update/rotation handling, and optional SSH CLI fallback).
    - Preserves existing `certificate_association` mappings when binding applications (`https-server`, `captive-portal`, `radsec-client`, `syslog-client`, `est-client`, `dot1x-supplicant`), handles HTTPS daemon reload disconnects gracefully, and persists `running-config` → `startup-config` via `/fullconfigs/startup-config`.
- **Aruba ProCurve / AOS-S Switches (`aruba_aoss`)** (`dev/app/aruba_aoss_handler.py`):
    - Hybrid interactive SSH + official AOS-S REST API (`/rest/vX/login-sessions`, base64 `/cli_batch` with `/cli` fallback) handler.
    - Handles login banners (`Press any key to continue`), `enable` elevation, `no page`, and `Ctrl-D` PEM streaming.
    - Supports `auto` (full PEM import + bind with clear reporting of classic ProCurve CSR/local-keypair restrictions), `signed_csr` (`crypto pki install-signed-certificate`), and `ta_only` (Trust Anchor CA rotation).
- **Web UI Integration** (`dev/app/templates/index.html`):
    - Added friendly dropdown labels, setup guides, and dynamic configuration panels for **ArubaOS 8 (MM/MD)**, **Aruba CX (AOS-CX)**, and **Aruba ProCurve / AOS-S**.
    - Added smart `config_path` auto-switching between `/mm/mynode` and `/md`, live JSON preview with secret masking (`"********"`), and unmasked saving via resolved `baseType`.
- **Documentation**:
    - Added `documentation/aruba_networking_guide.md` and updated `architecture.md`, `technical_specs.md`, `README.md`, and `documentation/deployment/README_DOCKERHUB.md`.

### Fixed
- **Custom Service-Type Alias Resolution**: Updated `CertManager.renew_service()` and `CertManager.cleanup_service()` to resolve handlers via `self.get_handler(target)` so custom aliases referencing built-in handlers work seamlessly.
- **CLI Batch Mode Parity**: Registered `aruba_mm`, `aruba_md`, `aruba_cx`, and `aruba_aoss` in `dev/app/main.py` alongside `cert_manager.py` and `config_manager.py`.

### Security & Dependency Hardening
- **CVE Dependency Upgrades** (`dev/app/requirements.txt` & `dev/Dockerfile`):
    - Upgraded `paramiko` to `>=5.1.0` (fixes **CVE-2026-44405** / `GHSA-r374-rxx8-8654` / `PYSEC-2026-2858`).
    - Upgraded `setuptools` to `>=84.2.1` (fixes **GHSA-xmj3-9gf7-h52w**).
    - Upgraded `urllib3>=2.8.1`, `certifi>=2026.11.20`, `cryptography>=51.0.1`, `pyyaml>=6.0.5`, `gunicorn>=27.0.1`, `acme>=5.12.1`, and `pip>=26.3.1`; removed unused `flask-cors`.
    - Added `ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1` in `dev/Dockerfile`.
- **Authentication, Session & API Hardening** (`dev/app/server.py`, `dev/app/config_manager.py`):
    - Replaced hardcoded fallback `FLASK_SECRET` with ephemeral `secrets.token_hex(32)` generation when unset.
    - Blocked unauthenticated re-setup on `POST /setup` once configured (`403`), enforced 8-char minimum passwords, and cleared sessions on login/setup/recovery (session fixation prevention).
    - Added sliding-window rate limiting (`429`) and constant-time comparisons (`hmac.compare_digest`) across auth endpoints, plus generic `"Invalid credentials"` responses.
    - Masked sensitive fields (`password`, `api_key`, `api_secret`, `token_secret`, `client_secret`, `pfx_password`, `enable_password`, `dns_token`, `access_token`) in `GET /api/status` and `GET /api/sources`, preserving stored secrets on masked updates.
    - Added HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and `Cache-Control: no-store` for `/api/*`), safe JSON dict parsing, and `0600` permissions on `auth.json`, `config.yaml`, and backups.
    - Hardened `/api/download/` boundary checks using `os.path.realpath()` and `os.path.commonpath()`.
- **Path Traversal, Command Injection & Temp File Hardening**:
    - Enforced strict pack directory validation (`_resolve_safe_pack_dir`) and zero-wipe cleanup of temporary decrypted private keys in `dev/app/cert_manager.py`.
    - Quoted remote shell arguments (`shlex.quote`), validated domains/UUIDs/container names, and randomized remote `/tmp` staging paths in `base_ssh_handler.py`, `npm_source.py`, `omv_handler.py`, `wazuh_handler.py`, `heimdall_handler.py`, and `portainer_handler.py`.
    - Passed OpenSSL PFX passphrases via environment variable (`-passout env:PFX_PASS`) instead of process argv in `clearpass_handler.py` and `aruba_aos8_handler.py`; moved ClearPass temp PFX files to `/tmp` with `0600` permissions and `secrets.token_urlsafe(32)` tokens.
    - Fixed `GenericWebhookHandler` to inherit from `CertificateHandler` with URL scheme (`http`/`https`) and header CRLF validation.
    - Wrapped ACME DNS-01 challenge deployment in `try/finally` so TXT records are always cleaned up.
- **XSS Remediation** (`dev/app/templates/index.html`):
    - Added `escapeHtml()` helper and escaped log lines, toasts (`textContent`), service/source tables, and status messages.

---

## [v1.2.1] - 2026-10-18

### Fixed (Background Scheduler, Portainer & SSH Sudo Hardening)
- **Background Watchdog & Startup Scheduler Activation**:
    - Fixed an issue where `start_scheduler()` was defined in `server.py` but never invoked when running under Gunicorn (`app.server:app`), preventing automatic startup health checks and nightly 12:30 AM certificate source pulls/renewals.
    - Added thread-safe singleton initialization so the scheduler starts automatically on module load and executes an initial source pull, expiry check, and downstream sync 10 seconds after vault unlock, followed by nightly runs at 12:30 AM.
    - Added optional Zero-Touch Startup Auto-Unlock via `MASTER_PASSWORD` or `RECOVERY_KEY` environment variables using Dual-Envelope unwrapping (`unlock_with_secret`), allowing unattended container restarts to immediately unlock the vault and run scheduled renewals.
- **Portainer Renewal, Distroless Path Detection & Container Recovery**:
    - Resolved `OCI runtime exec failed: exec: "ls": executable file not found in $PATH` during Portainer path auto-detection by inspecting host bind mounts directly on the host OS instead of running `docker exec ls` inside Portainer's distroless/scratch image.
    - Updated Portainer path detection to save the stable container **name** (`docker restart portainer`) rather than ephemeral container IDs, and added self-healing container lookup in `PortainerHandler.renew()` if a container ID changes after recreation.
- **SSH Sudo Execution & Log Noise Elimination**:
    - Added `SSHHelper.execute_sudo_command()` to pass `sudo -S -p ''` directly when a password is configured, eliminating false `ERROR - Command failed (Exit 1): sudo: a password is required` log errors across `BaseSSHHandler`, `PortainerHandler`, `WazuhHandler`, `OpenMediaVaultHandler`, and `NginxProxyManagerSource`.
- **Cryptography Deprecation & Console Logging**:
    - Switched `BaseSSHHandler` from deprecated `not_valid_after` to `not_valid_after_utc`, eliminating console `CryptographyDeprecationWarning`.
    - Added `logging.StreamHandler(sys.stdout)` to server root logger so that startup auto-unlock confirmations, watchdog events, and renewals stream directly to `docker logs`.
- **Dual-Envelope Password Change & Reset Fixes**:
    - Updated `/api/change-password` to re-wrap `MVK` inside `auth.json`'s `password_envelope` when changing the master password.
    - Updated `/api/reset` to authenticate via Dual-Envelope password or Emergency Recovery Key, and ensured `ConfigManager.save_config()` performs rolling backups whenever unlocked via `MVK`.

### Added (Dual-Envelope Cryptography)
- **Zero-Loss Password Recovery**: Replaced legacy single-password encryption with Dual-Envelope Cryptography.
    - Master Vault Key (`MVK` - 256-bit random key) encrypts `config.yaml` and SSL private keys (`privkey.enc`).
    - `MVK` is wrapped separately in a `password_envelope` (Master Password) and a `recovery_envelope` (32-character Emergency Recovery Key).
    - Added `/api/recover` endpoint allowing zero-loss Master Password resets using the Emergency Recovery Key without wiping service configurations or SSL keys.
- **Emergency Recovery Key Display**:
    - Initial setup screen now generates and displays a 32-character Emergency Recovery Key with a one-click copy button.
- **Automatic Legacy Migration**:
    - Legacy single-password `auth.json` configurations automatically migrate to Dual-Envelope mode on first login.
    - Dashboard pops up a one-time security alert modal presenting the newly generated Emergency Recovery Key.

### Fixed (Cryptographic Vault & Service Renewal)
- **Dual-Credential Private Key Decryption & Self-Healing**:
    - Resolved `cryptography.fernet.InvalidToken` (`Signature did not match digest`) error occurring during service renewals for certificate packs created prior to Dual-Envelope migration.
    - Implemented multi-candidate key decryption: attempts decryption using Master Vault Key (`MVK`) first, then automatically falls back to `master_password`.
    - Implemented transparent on-the-fly self-healing: keys decrypted via legacy password fallback are immediately re-encrypted with active `MVK` and persisted to `privkey.enc`.
- **Automatic Vault Migration on Unlock**:
    - Added `migrate_all_cert_packs_to_mvk()` hook triggered upon vault unlock/login to seamlessly scan and migrate any legacy password-encrypted or plain-text private keys to MVK encryption.
- **Unified Key Inspection Endpoint**:
    - Updated `/api/certs/<pack_name>/details` to use `manager.get_private_key_data(pack_name)` instead of hardcoded `master_password` decryption, fixing inspection of MVK-encrypted certificate packs.
- **Encrypted Root/Default Pack Upload**:
    - Updated `/api/certs/upload` to store the default certificate pack using `manager.save_cert_pack('default', ...)`, ensuring root private keys are encrypted at rest with MVK.
    - Fixed `save_cert_pack()` path resolution for default/root packs.

### Security & Dependency Hardening
- **Recovery Key Never Logged**:
    - Eliminated plaintext Emergency Recovery Key from log files; confirmation notices now log non-sensitive event confirmations without exposing recovery keys.
- **PyPI Dependency Security Bump (October 2026 Audit)**:
    - Updated `cryptography` to `>=50.0.2` (Fixes CVE-2026-69249).
    - Updated `urllib3` to `>=2.8.0` (Fixes CVE-2026-44432).
    - Updated `certifi` to `>=2026.10.19`.
    - Updated `requests` to `>=2.34.2`.
    - Updated `docker` to `>=7.2.0`, `pyyaml` to `>=6.0.3`, `werkzeug` to `>=3.1.9`.
    - Updated `flask-cors` to `>=6.0.5`, `websocket-client` to `>=1.9.2`, `Flask-WTF` to `>=1.3.0`.
    - Updated `gunicorn` to `>=26.2.0`, `acme` to `>=5.8.0`.
    - Upgraded `pip` to `>=26.2`, `setuptools` to `>=84.0.0`, `wheel` to `>=0.48.0` in Dockerfile.
- **Dockerfile Hardening**:
    - Updated Debian Bookworm package management to use `apt-get dist-upgrade -y` and installed `ca-certificates` for system-level CVE remediation.

### Fixed (Authentication & Protocol)
- **Authentication Middleware**: Resolved a `302 FOUND` infinite redirect loop on `/login` and `/setup` routes.
- **CertManager**: Added support for passing `mvk` directly to `CertManager.unlock()` and `ConfigManager.unlock()`.

---

## [v1.2.0.20260308.02] - 2026-03-08
### Added
- **Bulk Service Pack Assignment**: New "Assign" button in the Certificate Manager allows bulk-assigning multiple services to a certificate pack in a single operation.
    - A checklist modal displays all services with their current source, pre-checked if already on that pack.
    - "Select All" checkbox support for rapid assignment.
    - New backend API endpoint `POST /api/services/bulk-update-pack` to handle atomic multi-service updates.

### Fixed
- **Service Pack Selection UI**: Resolved a visual desync bug in the custom `CyberSelect` dropdown component where the trigger text did not update after options were dynamically loaded via `populatePackSelect`.
    - Fixed `populatePackSelect` to use `secureFetch` (was using plain `fetch`, causing auth failures on CSRF-protected endpoints).
    - Fixed missing `await` on `populatePackSelect`, which caused a race condition leaving the dropdown empty.
    - Updated `CyberSelect` `MutationObserver` to call `updateTrigger()` whenever options change, ensuring the label always reflects the selected value.

## [v1.2.0.20260308.01] - 2026-03-08

### Added (Certificate Sources)
- **Native ACME (Let's Encrypt/ZeroSSL)**: Added full ACME client support for automated certificate issuance and renewal.
    - **DNS-01 Challenge**: Integrated Cloudflare DNS provider for secure, automated domain verification.
    - **Intelligent Account Management**: Automatic ACME account registration and persistence.
- **Nginx Proxy Manager Integration**: Introduced the ability to "Pull" certificates directly from an NPM instance.
    - **Multi-Source Logic**: Optimized to fetch certificates from both NPM database and filesystem.
    - **Zero-Restart Injection**: Implemented a "Smart Pulse" check that only updates certificates if the serial number has changed, preventing unnecessary upstream service restarts.

### Security & Hardening
- **Denial of Service (DoS) Prevention**: Implemented mandatory 10/30-second timeouts across all external API handlers (OPNsense, Proxmox, Cloudflare, Portainer, TrueNAS).
- **Infrastructure Upgrade**: Bumped base Docker images to **Python 3.13-slim-bookworm** for enhanced security and performance.
- **Dependency Audit**: Updated all core dependencies (`cryptography`, `flask`, `requests`, `acme`) to their latest secure versions.
- **Vulnerability Remediation**: Verified path traversal protections and input sanitation in all file-serving endpoints.

### Fixed
- **ACME Protocol**: Resolved `MalformedFraming` errors by standardizing PEM-encoded CSRs.
- **Library Compatibility**: Fixed `AttributeError` in ACME challenge imports for newer versions of the `acme-python` library.
- **Naming Conventions**: Fixed a bug where certificate packs were being double-prefixed with `src-src-`.
- **Environment Stability**: Fixed a critical `ModuleNotFoundError` for `cryptography` caused by SMB filesystem locking during updates.

## [v1.1.3.20260127.14] - 2026-01-27
### UI Modernization ("Cyber Vault" Overhaul)
- **Login Screen**: Completely rewrote the login experience with a "Cyber Glass" aesthetic, featuring a pulsing animated logo, neon Cyan borders, and a "System Locked" status indicator.
- **Branding**: Deployed a new High-Visibility App Icon (54px) designed for maximum contrast in dark mode, replacing the legacy SVG.
- **Typography**: Standardized on `Inter` for UI elements and `JetBrains Mono` for all technical data inputs and logs.

### UX Improvements
- **Dynamic Certificate Modals**: The Certificate Details modal now intelligently changes theme based on status:
    - **Green Glow**: Valid certificate & healthy chain.
    - **Red Glow**: Expired certificate, broken chain, or key mismatch.
- **Sidebar**: Enhanced visual hierarchy with larger branding and refined navigation spacing.

### Security & Stability
- **Dependency Hardening**: Pinned all core dependencies (`Flask`, `Cryptography`, `Paramiko`, `Requests`) to their latest secure versions in `requirements.txt` to mitigate known CVEs.

## [v1.1.2.20260127.13] - 2026-01-27
### Added
- **Wazuh Dashboard Integration**: Full automated support for Wazuh Dashboard certificate renewals.
    - **Robust Upload**: Uses safe `sudo` fallback (upload to `/tmp`, move to `/etc/wazuh-dashboard/certs/`) to handle strict directory permissions.
    - **Permission Management**: Automatically applies correct ownership (`wazuh-dashboard:wazuh-dashboard`) and permissions (`0500`/`0440`) to certificates and directories.
    - **Config Auto-Correction**: Intelligent regex-based scanner that reads `/etc/wazuh-dashboard/opensearch_dashboards.yml` and updates `server.ssl.key` / `server.ssl.certificate` paths if they mismatch, preserving all other configuration.

## [v1.1.2.20260109.12] - 2026-01-09
### Added
- **OpenMediaVault Native Integration**: Introduced a fully automated, zero-configuration handler for OMV.
    - **Zero-Touch**: No longer requires manual script installation. The handler auto-deploys a secure helper script via SSH.
    - **Auto-Tagging**: Certificates are now tagged in the OMV database with "CertAutomator Renewed: [Timestamp]" for easy tracking.
    - **"Split Brain" Protection**: Automatically detects and resolves scenarios where OMV's database and the actual Nginx files become out of sync.
    - **Verification**: Strict post-renewal verification reads the remote file back to ensure the serial number matches the new certificate.

## [v1.1.1.20260109.11] - 2026-01-09
### Security
- **Encryption-at-Rest**: Private keys are now stored using AES-256 encryption (`privkey.enc`) instead of plain text (`privkey.pem`). Keys are decrypted only in memory during renewal or inspection.
- **Strict Fallback**: If encryption fails, keys fall back to `0600` permissions (Owner Read/Write only).

### Fixed
- **Certificate Inspector**: Fixed an issue where the "Magnifying Glass" tool failed to view certificates due to the missing `privkey.pem` file. It now transparently decrypts and inspects the key.

## [v1.1.0.20260109.09] - 2026-01-09
- **Core Update (Smart Path Resolution)**: Implemented "Smart Path Detection" logic which automatically prioritizes Docker Volume mounts (`/certs`, `/backup`) if present, even if environment variables are missing. This solves path mismatch issues between local dev (relative `certs/`) and production Docker (absolute `/certs`).
- **Documentation**: Updated `technical_specs.md` and `README.md` to document the new path resolution hierarchy.

## [v1.1.0.20260109.08] - 2026-01-09
- **Bug Fix (ClearPass)**: Fixed a logic error in multi-node updates where the file download token was consumed by the first node (Publisher), causing subsequent Subscribers to fail with 422 errors. The system now generates a unique, fresh download URL for each node in the cluster.

## [v1.1.0.20260109.07] - 2026-01-09
- **Bug Fix (ClearPass)**: Fixed `Invalid URL` error by automatically sanitizing host inputs. The system now prepends `https://` to IPs/Hostnames if the scheme is missing.
- **Infrastructure**: Normalized global directory paths (`CERT_DIR`, `LOG_DIR`, `BACKUP_DIR`) to enforce absolute path resolution. This fixes path mismatches in certain Docker Compose volume configurations.
- **Logging**: Application now explicitly respects the `LOG_FILE` environment variable.

## [v1.1.0.20260109.06] - 2026-01-09
- **Release Fix**: Re-build of v1.1.0.20260109.05 to ensure Docker Hub registry propagation. Contains the fix for fresh install crashes.

## [v1.1.0.20260109.05] - 2026-01-09
- **Bug Fix**: Resolved a critical crash on fresh installations where `auth.json` or `config.yaml` were empty/invalid (e.g. created via `touch`). The system now correctly identifies this state as "Not Configured" and redirects to the Setup page.

## [v1.1.0.20260109.04] - 2026-01-09
- **Feature (ClearPass)**: Added Multi-Node Support. Users can now specify "Additional Nodes" (IPs/Hosts) in the service configuration. The system will iterate through all configured nodes during certificate renewal to ensure cluster-wide updates.
- **UI**: Added "Additional Nodes" input field to the ClearPass service editor.

## [v1.1.0.20260109.03] - 2026-01-09
- **Bug Fix**: Fixed Startup Health Check not updating the UI. The scheduler now waits for the system to unlock (user login) before running the initial certificate check.

## [v1.1.0.20260109.02] - 2026-01-09
- **Optimization**: Implemented Log Rotation for `cert_automate.log` (Max 10MB, 5 backups) to prevent disk usage issues.

## [v1.1.0.20260109.01] - 2026-01-09
- **Bug Fix**: Fixed application logging path. Logs are now correctly written to `/app/logs/` (mounted volume) instead of the container root.
- **Security**: Upgraded Docker base image to `python:3.11-slim-bookworm` (Debian 12) to resolve high-severity CVEs.

## [v1.1.0.20260107.16] - 2026-01-07
- **Feature (Portainer)**: Dynamic Path Detection. "Auto Detect" now inspects the container filesystem to identify active certificate filenames (`cert.pem`, `portainer.crt`, etc.).
- **Bug Fix (Portainer)**: Resolved SSH "Permission denied" errors using a robust sudo fallback mechanism (via `/tmp`).
- **Bug Fix (TrueNAS)**: Fixed GUI activation failure by adding an explicit UI restart (Nginx reload) after certificate updates.
- **Improvement (TrueNAS)**: Enhanced activation verification to cross-check both certificate ID and Name.
- **Cleanup**: Refactored `PortainerHandler` and `SyncthingHandler` for better consistency using `BaseSSHHandler`.
- **UI**: Added help context and improved path pre-filling for SSH-based services.

## [v1.1.0 Build 11] (Emergency Fix) - 2026-01-07
- **Critical Fix**: Restored missing `system.general.update` calls in TrueNAS handler (regression from Build 10 plan).
- **Improvement**: Added robust handling for "Connection Drop" during TrueNAS Nginx reloads. The handler now treats a connection loss immediately after activation as a tentative success.
- **Improvement**: Added post-activation sleep and best-effort re-verification for TrueNAS.
- **Improvement**: Enhanced Portainer restart logging with warnings for unstable ID-based commands.
- **Bug Fix**: Improved TrueNAS activation reliability. Added a 10-second wait after certificate activation to ensure Nginx reloads correctly, followed by a verification check.
- **Bug Fix**: Enhanced Portainer renewal with strict SSH upload verification. The handler now verifies that certificate and key files were successfully transferred before attempting a restart.
- **Improvement**: Added detailed logging for restart command results in the Portainer handler.

## v1.1.0 Build 7
- **Improvement**: Standardized Development Environment directory structure to match Production logic. Use `./run_dev.sh` to start the dev server.
- **Cleanup**: Removed redundant `input_certificates` directory. Certificates are now unified in `certs/` (Project Root).
- **Fix**: Resolved `auth.json` and `config.yaml` path resolution issues in Dev mode.

## v1.1.0 Build 6
- **Bug Fix**: Fixed an issue where selecting a custom Certificate Pack in the service editor was ignored during renewal (Backend expected `cert_pack`, Frontend sent `cert_pack_id`).
- **Improvement**: Added debug logging to confirm which Certificate Pack is being used during renewal.

## v1.1.0 Build 5
- **Hotfix (ClearPass)**: Added `callback_host` configuration field to Service Editor. This allows manual override of the callback IP, fixing `422 Unprocessable Entity` errors when the container's internal IP is not reachable from the ClearPass server.
- **Verification**: Verified end-to-end flow of configuration persistence.

## [1.1.0_build4] - 2026-01-06
### Fixed
- **ClearPass Renewal**: Resolved `422 Unprocessable Entity` and `404 Not Found` errors.
    - Reverted to URL-based callback method for reliability.
    - Whitelisted `/api/download` endpoint in global security middleware to prevent `401 Unauthorized`.
    - Added mandatory expiry timestamp to temporary download tokens to satisfy new security constraints.

## [1.1.0] - 2026-01-06
### Security Hardening (Docker Scout Policy Compliance)
- **Non-Root User**: Container now runs as `appuser` (UID 1000) instead of root, enforcing least privilege permissions.
- **CVE Patching**: Dockerfile now includes `apt-get upgrade -y` to install latest Debian security patches.
- **Supply Chain**: Added SBOM (Software Bill of Materials) and Provenance attestations to Docker images.

## [v1.1.0 Build 13] - 2026-01-07
- **Feature**: Dynamic Portainer Path Detection. "Auto Detect" now inspects the container filesystem to identify the correct certificate filenames (`cert.pem`, `portainer.crt`, etc.).
- **Improved**: Cleaned up `PortainerHandler.renew` to use configured paths instead of hardcoded overrides.

## [v1.1.0 Build 12] - 2026-01-07
### Fixed
- **UI Refresh**: Fixed "Renew All" button not automatically refreshing health/status badges upon completion.
- **Timestamps**: Corrected "NaNs ago" display issue by improving timezone parsing logic in `index.html`.
- **UI Bug**: Fixed individual "Renew" button failure caused by missing DOM element ID.

### Added
- **Live Timers**: "Last Renewal" timestamp now updates dynamically (ticks every 10s) without requiring a page refresh.

### Production Readiness
- **WSGI Server**: Replaced Flask development server with Gunicorn (Green Unicorn) for production-grade performance and stability.
- **Config**: Gunicorn configured with 4 threads and 1 worker (to maintain scheduler integrity).
- **Health Checks**: Added `curl` to the image to support Docker health check probes.
- **Documentation**: Updated READMEs with crucial `chown 1000:1000` volume permission instructions for non-root deployment.

## [1.0.0_build18] - 2026-01-06
### Added
- **Documentation**: Created `MAINTENANCE.md` covering Docker updates, data persistence, and config evolution.
- **Documentation**: Added "Updating CertAutomator" section to `RECOVERY_GUIDE.md`.

## [1.0.0_build17] - 2026-01-03
### Changed
- **Cleanup**: Removed temporary debug logging from `server.py` for production readiness.

## [1.0.0_build15] - 2026-01-03
### Fixed
- **UI Layout**: Fixed version display positioning on Login and Setup screens (centered below the card).
- **Template Variables**: Standardized version variable naming to `app_version` across all templates.

## [1.0.0_build14] - 2026-01-03
### Added
- **UI Consistency**: Expanded version display to login and setup pages.
- **Backend Refactoring**: Centralized version retrieval logic in `server.py`.

## [1.0.0_build13] - 2026-01-03
### Added
- **UI Enhancement**: Added version display to the app footer for easier build tracking.
- **Path Resolution**: Fixed backend pathing logic for `version.json` to support different working directories.

## [1.0.0_build12] - 2026-01-03
### Security Hardening (Deep Audit Build)
- **CSRF Protection**: Integrated `Flask-WTF` for global Cross-Site Request Forgery protection.
- **Session Security**: Enforced `HttpOnly`, `SameSite=Lax`, and `Secure` cookie flags.
- **Secret Management**: Implemented fail-fast check for `FLASK_SECRET` in production mode.
- **Authentication**: Secured `reset_system` with master password or Emergency Log Token.
- **API Hardening**: Moved `health_check` behind auth; restricted whitelist to core login flow.
- **Input Validation**: Integrated `secure_filename` and path traversal checks for file operations.
- **Frontend Refinement**: Implemented `secureFetch` wrapper for all state-changing API requests.

## [1.0.0_build9] - 2026-01-03

### Added
- **Deployment**: Integrated Docker health checks and `.dockerignore`.
- **Infrastructure**: Standardized production `docker-compose.yml` for volume persistence.

## [1.0.0_build8] - 2026-01-03

### Added
- **Resiliency**: Configurable backup directory via `BACKUP_DIR` for Docker persistence.
- **Docker**: Updated compose templates for production-ready state management.

## [1.0.0_build7] - 2026-01-03

### Fixed
- **TrueNAS Scale**: Resolved renewal failures by implementing asynchronous Job ID waiting and name-based resolution.
- **UI Refresh**: Added "System Locked" status and improved 401 Unauthorized handling for better user feedback.
- **Badge Logic**: Fixed "Certificates Missing" badge to correctly include the Default certificate pack.
- **Corruption Protection**: Added rolling timestamped backups (last 20) for `config.yaml`.
- **Infrastructure**: Hardened session security and updated WebSocket protocols.

## [1.0.0_build6] - 2026-01-03
### Added
- **Multi-Certificate**: UI for managing multiple certificate packs.
- **Renewal Tracking**: Persisting and displaying last renewal status.

## [1.0.0] - 2026-01-02

### Added
- **ClearPass Integration**: Full support for Aruba ClearPass certificate updates.
    - Cluster-aware updates (updates all nodes in cluster).
    - Support for multiple certificate usages (HTTPS, RADIUS, RadSec, etc.).
    - Legacy PFX support (RC2 encryption) for compatibility.
    - Automatic password generation (alphanumeric).
- **Portainer Auto-Detect**: SSH-based detection for both certificate and key paths (`--sslcert`, `--sslkey`).
- **Config Backup**: Automatic `config.yaml.bak` creation on every save.
- **Security**: Thread-safe temporary file registry for downloads using Flask `current_app`.

### Fixed
- **ClearPass Download**: Fixed 404/422 errors by correct URL formatting (`/clearpass.pfx`) and MIME type (`application/x-pkcs12`).
- **Portainer UI**: Fixed variable typo preventing key path from displaying after detection.
- **Config Corruption**: Resolved issue where config file could become corrupted/empty; added backup mechanism.

### Changed
- **API Security**: Whitelisted `/api/download` endpoint to allow ClearPass to fetch certificates without session cookies (relies on one-time token).
- **Backend Architecture**: Unified `ConfigManager` to handle encryption transparently.
