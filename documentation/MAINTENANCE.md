# Maintenance & Lifecycle Guide
<!-- Last Updated: 2026-12-20 -->

This document outlines how to manage, update, and maintain CertAutomator in a production environment.

## Docker Update Procedure

CertAutomator is designed to be easily updated without losing your configuration.

1.  **Stop the App**:
    ```bash
    docker compose down
    ```
2.  **Pull the Latest Image** (If using a registry):
    ```bash
    docker compose pull
    ```
    *If building from source, simply replace the `app/` files and rebuild:*
    ```bash
    docker compose up -d --build
    ```
3.  **Start the App**:
    ```bash
    docker compose up -d
    ```

---

## Data Persistence & Permissions

All critical data is stored in **Docker Volumes** on your host machine.

> [!IMPORTANT]
> **UID 1000 Requirement**: The container runs as a secure non-root user (`appuser`, UID 1000). Ensure your host volumes are owned by this user:
> `chown -R 1000:1000 config.yaml auth.json certs backup logs`

| File/Folder | Purpose | Host Location (Default) |
| :--- | :--- | :--- |
| `config.yaml` | Encrypted service settings (`0600`) | `./config.yaml` (mounted to `/app/config.yaml`) |
| `auth.json` | Admin user database (`0600`) | `./auth.json` (mounted to `/app/auth.json`) |
| `certs/` | Managed certificate packs | `./certs/` (mounted to `/certs`) |
| `backup/` | Automatic config backups (`0600`) | `./backup/` (mounted to `/backup`) |
| `logs/` | Rotating application logs | `./logs/` (mounted to `/app/logs`) |

---

## Configuration Backups

CertAutomator performs **automatic rolling backups** of your `config.yaml` every time you save a change.

- **Retention**: The app keeps the last **20 backups** directly inside `./backup/` (or `./backups/` in local dev) with `0600` permissions.
- **Strategy**: Before applying any internal schema changes (in future updates), the app always ensures the current config is backed up first.
- **Manual Backup**: It is highly recommended to occasionally copy the entire `./backup/` folder to a separate machine/cloud storage.

---

## Schema Evolution & Compatibility

Future updates to CertAutomator may introduce new features or configuration settings.

- **Forward Compatibility**: New versions of the app are programmed to handle missing optional settings from older `config.yaml` files by applying safe defaults.
- **Migration**: If a critical structural change is needed, the app will automatically migrate your `config.yaml` on the first startup of the new version. Your original file will be backed up as `config.pre-migration.yaml.bak` for safety.

---

## Portable Deployment (Sharing)

If you need to deploy CertAutomator on a new server or share it with others:

1.  **Generate the Package**:
    - Go to the root / `build_scripts/` folder in the source code.
    - Run `./build_scripts/package_for_sharing.sh`. This creates portable `.tar` archives.
2.  **Transport**: Transfer `cert-automator-v1.tar` and `docker-compose.yml` to the target server.
3.  **Import & Run**:
    - On the new server, run: `docker load < cert-automator-v1.tar`
    - Start the container: `docker compose up -d`

---

## Log Maintenance

Logs are stored in `./logs/cert_automate.log` (mounted to `/app/logs/cert_automate.log`) and rotate at **10 MB** with up to **5 backups**.
- To view logs: `docker compose logs -f`
- To clear logs: `truncate -s 0 ./logs/cert_automate.log` (No restart required).
