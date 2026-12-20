# User Guide: Certificate Sources (`v1.2.2+`)

CertAutomator supports automated certificate sourcing. Instead of manually uploading certificates every renewal cycle, the system can issue them via **Native ACME (Let's Encrypt / ZeroSSL)** or pull them over SSH from an **Nginx Proxy Manager (NPM)** instance.

## 1. Native ACME (Let's Encrypt / ZeroSSL)
The ACME source (`dev/app/acme_source.py`) issues and renews certificates automatically using **ACME v2** and the **DNS-01** challenge.

### Prerequisites
- A **Cloudflare** account managing your domain.
- A Cloudflare **API Token** with `Zone:DNS:Edit` and `Zone:Zone:Read` permissions.

### Configuration Fields
1. Navigate to **Sources** in the Dashboard and select **Add Source → ACME**.
2. **ID**: Unique source identifier (saved to certificate pack `src-<id>`).
3. **Name**: Friendly display name.
4. **ACME Provider (`acme_provider`)**: `letsencrypt` (default) or `zerossl` *(note: ZeroSSL accounts commonly require EAB credentials, which are not yet configurable in the UI)*.
5. **Email (`email`)**: Account registration email (defaults to `admin@example.com` if omitted).
6. **DNS Provider (`dns_provider`)**: `cloudflare`.
7. **DNS Token (`dns_token`)**: Your Cloudflare API token (encrypted at rest and masked as `"********"` in API responses).
8. **Domain (`domain`)**: Target domain name for the CSR CN (e.g., `app.example.com` or `*.example.com`).

> [!NOTE]
> The ACME source waits **30 seconds** for DNS propagation before answering the challenge and always removes created `_acme-challenge.<domain>` TXT records inside a `try/finally` block, even if validation fails.

---

## 2. Nginx Proxy Manager (NPM) Integration
The NPM source (`dev/app/npm_source.py`) connects over **SSH** to an existing Nginx Proxy Manager server and pulls certificates directly from `/etc/letsencrypt/live/npm-*/`.

### Prerequisites
- SSH access to the host running Nginx Proxy Manager (user with Docker access or `sudo` privileges).
- `openssl` available inside the NPM container (included in official NPM images) or on the host OS.

### Configuration Fields
1. Navigate to **Sources** → **Add Source → NPM**.
2. **ID / Name**: Unique identifier (creates pack `src-<id>`) and friendly display name.
3. **Host (`host`)**: Hostname or IP address of the NPM server.
4. **User (`user`) & Password (`password`)**: SSH credentials (password is also piped to `sudo -S` when elevated access is needed; masked in API responses).
5. **Domain (`domain`)**: Domain to locate by inspecting certificate `subjectAltName` via `openssl x509`.
6. **Docker Mode (`is_docker`)**: Enable if NPM runs inside a Docker container.
7. **Container Name (`container_name`)**: Docker container name when `is_docker` is enabled (defaults to `nginx-proxy-manager`; falls back from `docker exec` to `sudo docker exec`).

### How It Works (SHA-256 Deduplication)
When a source runs (on startup, nightly at **12:30 AM**, or via **Pull Now**), CertAutomator compares the **SHA-256 hash** of the inbound `fullchain.pem` against the existing pack in `CERT_DIR`:
- **No Change**: No files are overwritten and downstream services are **not** restarted.
- **New Certificate Detected**: CertAutomator saves the encrypted pack (`privkey.enc` with `MVK`) and immediately triggers renewals for all **enabled** services linked to that pack.

---

## 3. Linking Sources to Services
Once a source is configured, it creates a **Certificate Pack** prefixed with `src-` (e.g., `src-cloudflare-live`).
1. Go to **Manage Services** (or **Manage Packs → Assign** for bulk assignment).
2. Edit a service (e.g., your Proxmox node).
3. In the **Certificate Pack** dropdown, select the source pack.
4. Save.

Whenever the ACME source renews or the NPM source pulls a changed certificate, every linked enabled service is updated automatically.
