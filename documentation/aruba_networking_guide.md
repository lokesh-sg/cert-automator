# Aruba Networking Certificate Automation Guide

This guide describes how to configure **CertAutomator** (`v1.2.2+`) to automate SSL/TLS certificate renewals for:

- **Aruba Mobility Master / Mobility Conductor (AOS 8)** — type `aruba_mm`
- **Aruba Controller / Gateway / Managed Device (AOS 8)** — type `aruba_md`
- **Aruba CX Switches (AOS-CX)** — type `aruba_cx`
- **Aruba ProCurve / ArubaOS-Switch (AOS-S)** — type `aruba_aoss`

*(For Aruba ClearPass Policy Manager, see [clearpass_guide.md](clearpass_guide.md).)*

---

## 1. Aruba Mobility Master / Conductor (`aruba_mm`) & Controller / Gateway (`aruba_md`)

Both platforms share the unified ArubaOS 8 engine (`dev/app/aruba_aos8_handler.py`). Because AOS 8 configuration REST objects reference local files on flash rather than accepting raw binary file uploads, CertAutomator uses a hybrid **REST API + SCP** workflow:

1. Authenticates via `POST https://<host>:4343/v1/api/login` (`UIDARUBA` token + optional `X-CSRF-Token` for AOS 8.7+).
2. Packages `fullchain.pem` + `privkey.pem` as a combined `.pem` bundle (or `.pfx` / PKCS#12 using OpenSSL with `-legacy` fallback and auto-generated ASCII passphrase).
3. Stages the bundle to flash over SCP (with SFTP fallback).
4. Optionally stages/imports intermediate/root CA certificates as `TrustedCA`.
5. Imports `ServerCert` via `/v1/configuration/object/crypto_local_pki_cert` (fallback: `crypto_local_pki`, then SSH CLI `crypto pki-import`).
6. Binds to `web_server` (`switch_cert` / `cp_cert`, fallback: `httpd_wrap_prof`) unless set to `import-only`.
7. Commits changes via an isolated `POST /v1/configuration/object/write_memory` call (`{}`) and logs out cleanly.

### Prerequisites (AOS 8 CLI)
Enable SCP on the target Mobility Conductor or Controller/Gateway and ensure HTTPS port `4343` is reachable:

```text
configure terminal
  service scp
end
write memory
```

### Configuration Fields in CertAutomator

| Field | Default | Description |
| :--- | :--- | :--- |
| **Type** | `aruba_mm` / `aruba_md` | Mobility Master/Conductor (`aruba_mm`) or Controller/Gateway (`aruba_md`) |
| **Host / IP** | — | Device hostname or IP (optional `https://` stripped automatically) |
| **Username** | `admin` | Administrative account with read/write API and SCP access |
| **Password** | — | Account password |
| **API Port** | `4343` | Official AOS 8 WebUI / REST API port (also used for expiry checks) |
| **SSH / SCP Port** | `22` | Port used for SCP/SFTP staging and CLI fallback |
| **Config Path** | `/mm/mynode` (`aruba_mm`) / `/md` (`aruba_md`) | AOS 8 hierarchy node path (e.g., `/mm/mynode` or `/md/mygroup`) |
| **Certificate Name Prefix** | `certautomator` | Base name used when importing the certificate |
| **Certificate Format** | `pem` | `pem` (recommended) or `pfx` (PKCS#12) |
| **PFX Password** | Auto-generated | Optional ASCII passphrase when using `pfx` |
| **Certificate Usage** | `switch-cert` | `switch-cert` (WebUI), `cp-cert` (Captive Portal), `both`, or `import-only` |
| **Enable Password** | Optional | Used if SSH CLI fallback starts in user EXEC (`>`) mode |
| **Rotate Certificate Name** | Enabled | Appends `-YYYYMMDD-<hex>` so renewals never collide with an active bound cert |
| **Upload CA Chain** | Disabled | Also imports intermediate/root certs as `TrustedCA` (`<prefix>-ca`) |

### Expired Certificate Cleanup
`aruba_mm` and `aruba_md` support the **Delete Expired Certs** action (`cleanup_expired()`), which queries `show crypto-local pki ServerCert` via `/v1/configuration/showcommand`, removes only expired **unused** certificates matching the configured prefix, and runs `write_memory`.

---

## 2. Aruba CX Switches (`aruba_cx`)

Aruba CX switches are managed through the official **AOS-CX REST API (`v10.xx`)**, with an optional SSH CLI fallback for older or restricted firmware builds (`dev/app/aruba_cx_handler.py`).

### Prerequisites (AOS-CX CLI)
```text
switch(config)# https-server rest access-mode read-write
switch(config)# https-server vrf mgmt
switch(config)# write memory
```
*(Replace `mgmt` with `default` or your management VRF if applicable.)*

### Renewal Workflow
1. Auto-discovers the highest supported REST API version via `GET /rest/` (or probes `v10.15` → `v10.04`), then logs in via `POST /rest/<ver>/login`.
2. Splits `fullchain.pem` into leaf and CA chain certificates and enforces the **32-character** AOS-CX name limit.
3. Creates or updates the Trust Anchor (TA) profile at `/system/pki_ta_profiles` (when enabled and a CA chain is present).
4. Uploads the leaf certificate and private key via `/system/pki_x509_certificates` (fallback: `/certificates`). Handles HTTP `409` conflicts by updating in place or rotating to a unique name within 32 characters and binding that exact active name.
5. Fetches `GET /system?selector=configuration`, preserves all existing `certificate_association` entries, updates only the configured applications, and applies via `PUT /system?selector=configuration` (fallback: `PATCH /system`). Gracefully handles HTTPS daemon reload disconnects when `https-server` changes.
6. Saves `running-config` → `startup-config` via `PUT /fullconfigs/startup-config?from=/rest/<ver>/fullconfigs/running-config` (re-logging in automatically if needed after reload).

### Configuration Fields in CertAutomator

| Field | Default | Description |
| :--- | :--- | :--- |
| **Type** | `aruba_cx` | Aruba CX Switch (AOS-CX) |
| **Username** | `admin` | Switch administrator username |
| **Password** | — | Switch password |
| **HTTPS Port** | `443` | Switch HTTPS / REST API port |
| **REST API Version** | `auto` | `auto` or pin `v10.15`–`v10.04` |
| **Certificate Name** | `certautomator` | Max 32 alphanumeric/`-`/`_` characters |
| **TA Profile Name** | `certautomator-ca` | Max 32 characters |
| **Applications** | `https-server` | Comma-separated: `https-server`, `captive-portal`, `radsec-client`, `syslog-client`, `est-client`, `dot1x-supplicant` |
| **Upload CA Chain as TA Profile** | Enabled | Upserts root/intermediate CA certs to `/system/pki_ta_profiles` |
| **Save startup-config** | Enabled | Persists `running-config` to `startup-config` |
| **Enable SSH CLI Fallback** | Enabled | Falls back to interactive SSH `crypto pki` if REST login/import is rejected |

---

## 3. Aruba ProCurve / AOS-S Switches (`aruba_aoss`)

AOS-S / ProCurve switches do **not** provide a native REST endpoint for uploading SSL certificate payloads (`dev/app/aruba_aoss_handler.py`). CertAutomator therefore combines:

- **Interactive SSH** to clear the login banner (`Press any key to continue`), elevate with `enable`, disable paging (`no page`), and stream PEM blocks terminated with `Ctrl-D` (`\x04`).
- **Official AOS-S REST API** (`/rest/vX/login-sessions`, base64 `/cli_batch` with `/cli` fallback, `DELETE /login-sessions`) to bind and commit `write memory` when `use_rest_api` is enabled (with SSH fallback).

### Prerequisites (AOS-S CLI)
```text
switch(config)# web-management ssl
switch(config)# rest-interface
switch(config)# write memory
```

### Deployment Modes & Classic ProCurve CSR Limitation

> [!IMPORTANT]
> Many classic ProCurve / ArubaOS-Switch firmware releases **prohibit importing external private keys** and require the private keypair to be generated locally on the switch (`crypto pki create-csr`).

| Mode | Behavior | When to Use |
| :--- | :--- | :--- |
| **`auto`** (default) | Imports CA TA profile (if present), attempts full PEM cert + key import via `crypto pki certificate <name>`, binds `https-server`, and saves config. | Newer AOS-S builds that allow external PEM key imports. If firmware rejects external keys, CertAutomator reports a clear error pointing to `signed_csr` or `ta_only`. |
| **`signed_csr`** | Imports CA TA profile (if present) and installs the CA-signed leaf cert for a pending on-switch CSR (`crypto pki install-signed-certificate`). | Classic ProCurve / AOS-S switches where the CSR/keypair was generated on-switch. |
| **`ta_only`** | Updates only the Trust Anchor CA profile (`crypto pki ta-profile <name>`). | Rotating root/intermediate CA trust anchors only. |

### Configuration Fields in CertAutomator

| Field | Default | Description |
| :--- | :--- | :--- |
| **Type** | `aruba_aoss` | Aruba ProCurve / AOS-S Switch |
| **Username** | `manager` | Manager username |
| **Password** | — | Account password |
| **Enable Password** | Optional | Used if SSH shell starts in operator (`>`) mode |
| **HTTPS / REST Port** | `443` | REST API and SSL expiry check port |
| **SSH Port** | `22` | Interactive CLI SSH port |
| **REST API Version** | `auto` | `auto` or pin `v8`, `v7`, `v6`, `v4`, `v3`, `v1` |
| **Deployment Mode** | `auto` | `auto`, `signed_csr`, or `ta_only` |
| **Certificate Name** | `certautomator` | Certificate profile name (`auto` mode) |
| **TA Profile Name** | `certautomator-ca` | Trust Anchor profile name |
| **Use REST API (`cli_batch`)** | Enabled | Uses `/rest/vX/cli_batch` (fallback `/cli` → SSH) to bind and save config |
