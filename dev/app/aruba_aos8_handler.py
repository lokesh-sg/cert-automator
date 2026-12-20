import datetime
import os
import re
import secrets
import string
import subprocess
import tempfile
import time
import urllib3
from urllib.parse import urlparse

import paramiko
import requests

from .base_handler import CertificateHandler

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _as_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ('true', '1', 'yes', 'on')


def _parse_host_and_port(raw_host: str, explicit_port=None, default_port: int = 4343) -> tuple[str, int]:
    """Extracts clean hostname/IP (without scheme or path) and port."""
    host_str = str(raw_host).strip()
    if "://" not in host_str:
        parsed = urlparse(f"https://{host_str}")
    else:
        parsed = urlparse(host_str)

    hostname = parsed.hostname or host_str.split('/')[0].split(':')[0]
    if explicit_port not in (None, ''):
        try:
            return hostname, int(explicit_port)
        except (TypeError, ValueError):
            pass
    if parsed.port:
        return hostname, int(parsed.port)
    return hostname, default_port


def _sanitize_cert_name(name: str, default: str = 'certautomator') -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_-]', '', str(name or '').strip())
    return cleaned or default


def _split_pem_blocks(pem_text: str) -> list[str]:
    pattern = re.compile(r'(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)', re.DOTALL)
    return [block.strip() for block in pattern.findall(pem_text)]


def _generate_ascii_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


class ArubaAOS8Handler(CertificateHandler):
    """
    Shared base handler for ArubaOS 8 Mobility Conductor (MM) and Managed Devices / Controllers (MD).

    Uses a hybrid workflow required by official ArubaOS 8 APIs:
    1. Authenticate to REST API on port 4343 (/v1/api/login -> UIDARUBA + optional X-CSRF-Token).
    2. Stage certificate bundle (PEM or PFX) to device flash via SCP (with SFTP fallback).
    3. Import into local PKI via /v1/configuration/object/crypto_local_pki_cert
       (with SSH CLI `crypto pki-import` fallback if required by firmware).
    4. Bind to web_server profile (switch_cert / cp_cert; fallback to httpd_wrap_prof).
    5. Commit configuration with isolated /v1/configuration/object/write_memory call.
    """

    DEFAULT_CONFIG_PATH = '/mm/mynode'
    DEVICE_LABEL = 'Aruba AOS 8 Device'

    def renew(self, cert_path: str, key_path: str) -> dict:
        raw_host = self.config.get('host')
        username = self.config.get('username') or self.config.get('user')
        password = self.config.get('password')

        if not all([raw_host, username, password]):
            msg = f"Missing required {self.DEVICE_LABEL} config (host, username, password)."
            self.logger.error(msg)
            return {"success": False, "message": msg}

        host, port = _parse_host_and_port(raw_host, self.config.get('port'), default_port=4343)
        try:
            ssh_port = int(self.config.get('ssh_port') or 22)
        except (TypeError, ValueError):
            ssh_port = 22

        config_path = str(self.config.get('config_path') or self.DEFAULT_CONFIG_PATH).strip()
        if not config_path.startswith('/'):
            config_path = f"/{config_path}"

        base_cert_name = _sanitize_cert_name(self.config.get('cert_name'), 'certautomator')
        rotate_cert_name = _as_bool(self.config.get('rotate_cert_name'), default=True)
        if rotate_cert_name:
            date_tag = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
            suffix = secrets.token_hex(2)
            active_cert_name = f"{base_cert_name}-{date_tag}-{suffix}"
        else:
            active_cert_name = base_cert_name

        cert_format = str(self.config.get('cert_format') or 'pem').strip().lower()
        if cert_format not in ('pem', 'pfx'):
            cert_format = 'pem'

        pfx_password = self.config.get('pfx_password') or ''
        if cert_format == 'pfx' and not pfx_password:
            pfx_password = _generate_ascii_password(16)

        cert_usage = str(self.config.get('cert_usage') or 'switch-cert').strip().lower()
        if cert_usage not in ('switch-cert', 'cp-cert', 'both', 'import-only'):
            cert_usage = 'switch-cert'

        enable_password = self.config.get('enable_password') or ''
        upload_ca_chain = _as_bool(self.config.get('upload_ca_chain'), default=False)

        base_url = f"https://{host}:{port}"
        remote_filename = f"{active_cert_name}.{cert_format}"
        temp_files = []

        session = requests.Session()
        uid = None
        headers = {}

        try:
            # 1. Build certificate payload file
            if cert_format == 'pfx':
                local_bundle = self._create_pfx(cert_path, key_path, pfx_password)
            else:
                local_bundle = self._build_combined_pem(cert_path, key_path)

            if not local_bundle:
                return {"success": False, "message": f"Failed to prepare {cert_format.upper()} certificate bundle."}
            temp_files.append(local_bundle)

            ca_local_path = None
            ca_cert_name = f"{base_cert_name}-ca"
            ca_remote_filename = f"{ca_cert_name}.pem"
            if upload_ca_chain:
                ca_local_path = self._build_ca_chain_pem(cert_path)
                if ca_local_path:
                    temp_files.append(ca_local_path)

            # 2. Authenticate via AOS 8 REST API
            self.logger.info(f"Authenticating to {self.DEVICE_LABEL} at {base_url}...")
            uid, headers = self._login(session, base_url, username, password)
            if not uid:
                return {"success": False, "message": f"REST API login failed for {self.DEVICE_LABEL} ({host}:{port})."}

            # 3. Stage bundle to flash via SCP (with SFTP fallback)
            self.logger.info(f"Staging {remote_filename} to {host}:{ssh_port} flash...")
            if not self._stage_file_to_flash(host, ssh_port, username, password, local_bundle, remote_filename):
                return {
                    "success": False,
                    "message": f"Failed to transfer {remote_filename} to {host} via SCP/SFTP. Ensure 'service scp' is enabled."
                }

            # 4. Optional CA chain staging & import
            if ca_local_path:
                self.logger.info(f"Staging CA chain {ca_remote_filename} to {host}:{ssh_port} flash...")
                if self._stage_file_to_flash(host, ssh_port, username, password, ca_local_path, ca_remote_filename):
                    ca_ok = self._import_pki_cert(
                        session=session,
                        base_url=base_url,
                        host=host,
                        ssh_port=ssh_port,
                        username=username,
                        password=password,
                        enable_password=enable_password,
                        config_path=config_path,
                        uid=uid,
                        headers=headers,
                        cert_name=ca_cert_name,
                        remote_filename=ca_remote_filename,
                        cert_format='pem',
                        pfx_password='',
                        cert_type='TrustedCA'
                    )
                    if not ca_ok:
                        self.logger.warning(f"CA chain import failed for '{ca_cert_name}'; continuing with ServerCert import.")
                else:
                    self.logger.warning(f"Failed to stage CA chain '{ca_remote_filename}'; continuing with ServerCert import.")

            # 5. Import ServerCert
            self.logger.info(f"Importing ServerCert '{active_cert_name}' at config_path '{config_path}'...")
            imported = self._import_pki_cert(
                session=session,
                base_url=base_url,
                host=host,
                ssh_port=ssh_port,
                username=username,
                password=password,
                enable_password=enable_password,
                config_path=config_path,
                uid=uid,
                headers=headers,
                cert_name=active_cert_name,
                remote_filename=remote_filename,
                cert_format=cert_format,
                pfx_password=pfx_password,
                cert_type='ServerCert'
            )
            if not imported:
                return {
                    "success": False,
                    "message": f"Failed to import ServerCert '{active_cert_name}' on {self.DEVICE_LABEL} ({host})."
                }

            # 6. Bind to web_server profile (unless import-only)
            if cert_usage != 'import-only':
                bind_payload = {}
                if cert_usage in ('switch-cert', 'both'):
                    bind_payload['switch_cert'] = {'switch-cert': active_cert_name}
                if cert_usage in ('cp-cert', 'both'):
                    bind_payload['cp_cert'] = {'captive-portal-cert': active_cert_name}

                self.logger.info(f"Binding '{active_cert_name}' to web_server profile ({cert_usage})...")
                ok, resp = self._api_post_object(session, base_url, 'web_server', bind_payload, config_path, uid, headers)
                if not ok:
                    self.logger.info(f"web_server binding failed ({resp}); trying fallback object httpd_wrap_prof...")
                    ok, resp = self._api_post_object(session, base_url, 'httpd_wrap_prof', bind_payload, config_path, uid, headers)
                if not ok:
                    return {
                        "success": False,
                        "message": f"Certificate imported as '{active_cert_name}', but failed to bind web_server profile: {resp}"
                    }

            # 7. Dedicated write_memory commit
            self.logger.info(f"Committing configuration via write_memory at '{config_path}'...")
            commit_ok, commit_resp = self._api_post_object(session, base_url, 'write_memory', {}, config_path, uid, headers)
            if not commit_ok:
                return {
                    "success": False,
                    "message": f"Certificate applied as '{active_cert_name}', but write_memory failed: {commit_resp}"
                }

            return {
                "success": True,
                "message": (
                    f"{self.DEVICE_LABEL}: Imported '{active_cert_name}' at '{config_path}' "
                    f"(usage: {cert_usage}) and committed configuration."
                )
            }

        except Exception as e:
            self.logger.exception(f"Unexpected error renewing {self.DEVICE_LABEL} ({host}): {e}")
            return {"success": False, "message": str(e)}
        finally:
            if uid:
                self._logout(session, base_url, uid, headers)
            session.close()
            for tmp_path in temp_files:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except Exception as e:
                        self.logger.warning(f"Failed to clean up temp file {tmp_path}: {e}")

    def _build_combined_pem(self, cert_path: str, key_path: str) -> str | None:
        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                cert_content = f.read().replace('\r\n', '\n').strip()
            with open(key_path, 'r', encoding='utf-8') as f:
                key_content = f.read().replace('\r\n', '\n').strip()

            fd, tmp_path = tempfile.mkstemp(suffix='.pem')
            with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
                tmp.write(cert_content)
                tmp.write('\n')
                tmp.write(key_content)
                tmp.write('\n')
            return tmp_path
        except Exception as e:
            self.logger.error(f"Failed to build combined PEM bundle: {e}")
            return None

    def _build_ca_chain_pem(self, cert_path: str) -> str | None:
        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                cert_content = f.read().replace('\r\n', '\n')
            blocks = _split_pem_blocks(cert_content)
            if len(blocks) <= 1:
                self.logger.info("No intermediate/root CA certificates found in fullchain.pem; skipping CA upload.")
                return None

            fd, tmp_path = tempfile.mkstemp(suffix='.pem')
            with os.fdopen(fd, 'w', encoding='utf-8') as tmp:
                tmp.write('\n'.join(blocks[1:]) + '\n')
            return tmp_path
        except Exception as e:
            self.logger.error(f"Failed to build CA chain PEM: {e}")
            return None

    def _create_pfx(self, cert_path: str, key_path: str, pfx_password: str) -> str | None:
        fd, pfx_path = tempfile.mkstemp(suffix='.pfx')
        os.close(fd)
        try:
            os.chmod(pfx_path, 0o600)
        except OSError:
            pass

        base_cmd = [
            'openssl', 'pkcs12', '-export',
            '-out', pfx_path,
            '-inkey', key_path,
            '-in', cert_path,
            '-passout', 'env:PFX_PASS'
        ]
        env = dict(os.environ, PFX_PASS=pfx_password)

        try:
            subprocess.run(base_cmd + ['-legacy'], capture_output=True, text=True, check=True, env=env)
            return pfx_path
        except subprocess.CalledProcessError as legacy_err:
            self.logger.warning(f"OpenSSL -legacy PFX export failed ({legacy_err.stderr.strip()}); retrying without -legacy...")
            try:
                subprocess.run(base_cmd, capture_output=True, text=True, check=True, env=env)
                return pfx_path
            except Exception as e:
                self.logger.error(f"PFX export failed: {e}")
                if os.path.exists(pfx_path):
                    os.remove(pfx_path)
                return None
        except Exception as e:
            self.logger.error(f"PFX export failed: {e}")
            if os.path.exists(pfx_path):
                os.remove(pfx_path)
            return None

    def _login(self, session, base_url: str, username: str, password: str) -> tuple[str | None, dict]:
        url = f"{base_url}/v1/api/login"
        try:
            resp = session.post(
                url,
                data={"username": username, "password": password},
                verify=False,
                timeout=15
            )
            if resp.status_code != 200:
                self.logger.error(f"AOS 8 login HTTP {resp.status_code}: {resp.text}")
                return None, {}

            data = resp.json()
            global_res = data.get('_global_result', {})
            status = str(global_res.get('status', ''))
            uid = global_res.get('UIDARUBA')
            if status != '0' or not uid:
                self.logger.error(f"AOS 8 login rejected: {global_res}")
                return None, {}

            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            csrf_token = resp.headers.get('X-CSRF-Token') or resp.headers.get('x-csrf-token')
            if csrf_token:
                headers['X-CSRF-Token'] = csrf_token
            return uid, headers
        except Exception as e:
            self.logger.error(f"AOS 8 login exception: {e}")
            return None, {}

    def _logout(self, session, base_url: str, uid: str, headers: dict):
        try:
            session.post(
                f"{base_url}/v1/api/logout",
                params={"UIDARUBA": uid},
                headers=headers,
                verify=False,
                timeout=10
            )
        except Exception:
            pass

    def _api_post_object(
        self,
        session,
        base_url: str,
        obj_name: str,
        payload: dict,
        config_path: str,
        uid: str,
        headers: dict
    ) -> tuple[bool, object]:
        url = f"{base_url}/v1/configuration/object/{obj_name}"
        params = {"config_path": config_path, "UIDARUBA": uid}
        try:
            resp = session.post(url, params=params, headers=headers, json=payload, verify=False, timeout=20)
            if resp.status_code != 200:
                return False, f"HTTP {resp.status_code}: {resp.text}"

            data = resp.json()
            global_res = data.get('_global_result', {})
            if 'status' in global_res:
                if str(global_res.get('status')) == '0':
                    return True, data
                return False, global_res.get('status_str') or data
            return True, data
        except Exception as e:
            return False, str(e)

    def _stage_file_to_flash(
        self,
        host: str,
        ssh_port: int,
        username: str,
        password: str,
        local_path: str,
        remote_filename: str
    ) -> bool:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=ssh_port,
                username=username,
                password=password,
                look_for_keys=False,
                allow_agent=False,
                timeout=15
            )

            # 1. Try native SCP sink protocol (standard with `service scp` on AOS 8)
            try:
                transport = client.get_transport()
                chan = transport.open_session()
                chan.settimeout(20)
                chan.exec_command(f"scp -t {remote_filename}")

                self._scp_expect_ack(chan)
                file_size = os.path.getsize(local_path)
                chan.sendall(f"C0644 {file_size} {remote_filename}\n".encode('ascii'))
                self._scp_expect_ack(chan)

                with open(local_path, 'rb') as f:
                    while True:
                        chunk = f.read(32768)
                        if not chunk:
                            break
                        chan.sendall(chunk)

                chan.sendall(b'\x00')
                self._scp_expect_ack(chan)
                chan.close()
                self.logger.info(f"SCP upload succeeded: {remote_filename}")
                return True
            except Exception as scp_err:
                self.logger.warning(f"SCP upload failed for {remote_filename} ({scp_err}); falling back to SFTP...")

            # 2. Fallback to SFTP subsystem
            try:
                sftp = client.open_sftp()
                sftp.put(local_path, remote_filename)
                sftp.close()
                self.logger.info(f"SFTP upload succeeded: {remote_filename}")
                return True
            except Exception as sftp_err:
                self.logger.error(f"SFTP fallback failed for {remote_filename}: {sftp_err}")
                return False

        except Exception as e:
            self.logger.error(f"SSH connection failed for file staging to {host}:{ssh_port}: {e}")
            return False
        finally:
            client.close()

    @staticmethod
    def _scp_expect_ack(chan):
        ack = chan.recv(1)
        if not ack:
            raise IOError("SCP channel closed waiting for acknowledgement.")
        if ack == b'\x00':
            return
        msg_bytes = chan.recv(4096)
        raise IOError(f"SCP error (code {ack!r}): {msg_bytes.decode('utf-8', errors='replace').strip()}")

    def _import_pki_cert(
        self,
        session,
        base_url: str,
        host: str,
        ssh_port: int,
        username: str,
        password: str,
        enable_password: str,
        config_path: str,
        uid: str,
        headers: dict,
        cert_name: str,
        remote_filename: str,
        cert_format: str,
        pfx_password: str,
        cert_type: str = 'ServerCert'
    ) -> bool:
        payload = {
            "cert_type": cert_type,
            "name": cert_name,
            "filename": remote_filename
        }
        if cert_format == 'pfx' and pfx_password:
            payload['passphrase'] = pfx_password

        ok, resp = self._api_post_object(session, base_url, 'crypto_local_pki_cert', payload, config_path, uid, headers)
        if ok:
            return True

        self.logger.info(f"crypto_local_pki_cert failed ({resp}); trying crypto_local_pki...")
        ok, resp = self._api_post_object(session, base_url, 'crypto_local_pki', payload, config_path, uid, headers)
        if ok:
            return True

        self.logger.warning(f"REST PKI import failed ({resp}); falling back to SSH CLI crypto pki-import...")
        ssh_ok = self._ssh_pki_import(
            host=host,
            ssh_port=ssh_port,
            username=username,
            password=password,
            enable_password=enable_password,
            cert_name=cert_name,
            remote_filename=remote_filename,
            cert_format=cert_format,
            pfx_password=pfx_password,
            cert_type=cert_type
        )
        if not ssh_ok:
            return False

        # Re-attempt REST reference after exec-level crypto pki-import
        ok, _ = self._api_post_object(session, base_url, 'crypto_local_pki_cert', payload, config_path, uid, headers)
        return ok or ssh_ok

    def _ssh_pki_import(
        self,
        host: str,
        ssh_port: int,
        username: str,
        password: str,
        enable_password: str,
        cert_name: str,
        remote_filename: str,
        cert_format: str,
        pfx_password: str,
        cert_type: str = 'ServerCert'
    ) -> bool:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=ssh_port,
                username=username,
                password=password,
                look_for_keys=False,
                allow_agent=False,
                timeout=15
            )
            chan = client.invoke_shell(width=200, height=50)
            chan.settimeout(15)
            time.sleep(0.5)
            banner = self._read_shell_buffer(chan)

            if re.search(r'>\s*$', banner):
                chan.send('enable\n')
                time.sleep(0.5)
                en_out = self._read_shell_buffer(chan)
                if 'password' in en_out.lower():
                    chan.send(f"{enable_password or password}\n")
                    time.sleep(0.5)
                    self._read_shell_buffer(chan)

            import_cmd = f"crypto pki-import {cert_format} {cert_type} {cert_name} {remote_filename}"
            chan.send(import_cmd + '\n')
            time.sleep(1.0)
            output = self._read_shell_buffer(chan)

            if cert_format == 'pfx' and pfx_password and any(k in output.lower() for k in ('pass', 'secret', 'phrase')):
                chan.send(pfx_password + '\n')
                time.sleep(1.0)
                output += '\n' + self._read_shell_buffer(chan)

            error_markers = ('% invalid', '% error', 'error:', 'failed', 'cannot import', 'already exists')
            if any(marker in output.lower() for marker in error_markers):
                self.logger.error(f"SSH crypto pki-import failed: {output.strip()}")
                return False

            # Ensure config-level reference exists in CLI fallback
            chan.send('configure terminal\n')
            time.sleep(0.4)
            self._read_shell_buffer(chan)
            chan.send(f"crypto-local pki {cert_type} {cert_name} {remote_filename}\n")
            time.sleep(0.6)
            cfg_out = self._read_shell_buffer(chan)
            chan.send('end\n')
            time.sleep(0.3)
            self._read_shell_buffer(chan)

            if any(marker in cfg_out.lower() for marker in ('% invalid', '% error')):
                self.logger.warning(f"CLI crypto-local pki warning: {cfg_out.strip()}")

            return True
        except Exception as e:
            self.logger.error(f"SSH PKI import exception on {host}:{ssh_port}: {e}")
            return False
        finally:
            client.close()

    @staticmethod
    def _read_shell_buffer(chan, max_reads: int = 10) -> str:
        chunks = []
        for _ in range(max_reads):
            if chan.recv_ready():
                data = chan.recv(8192)
                if not data:
                    break
                chunks.append(data.decode('utf-8', errors='replace'))
                time.sleep(0.15)
            else:
                break
        return ''.join(chunks)

    def check_remote_expiry(self) -> dict:
        from .network_utils import check_ssl_expiry
        raw_host = self.config.get('host')
        if not raw_host:
            return {"success": False, "message": "No host configured"}

        port_override = self.config.get('check_port') or self.config.get('port')
        host, port = _parse_host_and_port(raw_host, port_override, default_port=4343)
        return check_ssl_expiry(host, port=port)

    def cleanup_expired(self) -> dict:
        raw_host = self.config.get('host')
        username = self.config.get('username') or self.config.get('user')
        password = self.config.get('password')

        if not all([raw_host, username, password]):
            return {"success": False, "message": f"Missing {self.DEVICE_LABEL} credentials", "count": 0}

        host, port = _parse_host_and_port(raw_host, self.config.get('port'), default_port=4343)
        config_path = str(self.config.get('config_path') or self.DEFAULT_CONFIG_PATH).strip()
        if not config_path.startswith('/'):
            config_path = f"/{config_path}"
        cert_prefix = _sanitize_cert_name(self.config.get('cert_name'), 'certautomator')
        base_url = f"https://{host}:{port}"

        session = requests.Session()
        uid = None
        headers = {}
        deleted_count = 0

        try:
            uid, headers = self._login(session, base_url, username, password)
            if not uid:
                return {"success": False, "message": "REST API login failed", "count": 0}

            resp = session.get(
                f"{base_url}/v1/configuration/showcommand",
                params={"command": "show crypto-local pki ServerCert", "UIDARUBA": uid},
                headers=headers,
                verify=False,
                timeout=20
            )
            if resp.status_code != 200:
                return {"success": False, "message": f"Failed to query certificates: HTTP {resp.status_code}", "count": 0}

            data = resp.json()
            expired_names = self._parse_expired_server_certs(data, cert_prefix)
            if not expired_names:
                return {"success": True, "message": "No expired CertAutomator certificates found.", "count": 0}

            for name in expired_names:
                del_payload = {"cert_type": "ServerCert", "name": name, "_action": "delete"}
                ok, del_resp = self._api_post_object(
                    session, base_url, 'crypto_local_pki_cert', del_payload, config_path, uid, headers
                )
                if ok:
                    self.logger.info(f"Deleted expired certificate '{name}' from {host}")
                    deleted_count += 1
                else:
                    self.logger.warning(f"Failed to delete expired certificate '{name}': {del_resp}")

            if deleted_count > 0:
                self._api_post_object(session, base_url, 'write_memory', {}, config_path, uid, headers)

            return {
                "success": True,
                "message": f"Deleted {deleted_count} expired certificate(s).",
                "count": deleted_count
            }
        except Exception as e:
            self.logger.exception(f"Cleanup failed for {self.DEVICE_LABEL} ({host}): {e}")
            return {"success": False, "message": str(e), "count": deleted_count}
        finally:
            if uid:
                self._logout(session, base_url, uid, headers)
            session.close()

    def _parse_expired_server_certs(self, show_data: object, cert_prefix: str) -> list[str]:
        """Parses `show crypto-local pki ServerCert` output and returns expired matching cert names not in use."""
        now = datetime.datetime.now(datetime.timezone.utc)
        expired = []
        raw_text = ""

        if isinstance(show_data, dict):
            # AOS 8 returns either structured table rows under 'Certificates' or raw text under '_data'
            rows = show_data.get('Certificates') or show_data.get('ServerCert') or []
            if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                for row in rows:
                    name = str(row.get('Name') or row.get('name') or '').strip()
                    if not name.startswith(cert_prefix):
                        continue
                    in_use = str(row.get('In-Use') or row.get('in_use') or row.get('Status') or '').lower()
                    if any(flag in in_use for flag in ('yes', 'in-use', 'active', 'referenced')):
                        continue
                    exp_str = str(row.get('Expiry Date') or row.get('Expiry') or row.get('Not After') or '').strip()
                    exp_dt = self._parse_aruba_date(exp_str)
                    if exp_dt and exp_dt < now:
                        expired.append(name)
                return expired

            data_field = show_data.get('_data')
            if isinstance(data_field, list):
                raw_text = '\n'.join(str(line) for line in data_field)
            elif isinstance(data_field, str):
                raw_text = data_field
        elif isinstance(show_data, str):
            raw_text = show_data

        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped or not stripped.startswith(cert_prefix):
                continue
            if any(flag in stripped.lower() for flag in ('in-use', 'referenced', 'active')):
                continue
            name = stripped.split()[0]
            date_match = re.search(
                r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}|\d{4}-\d{2}-\d{2})',
                stripped
            )
            if date_match:
                exp_dt = self._parse_aruba_date(date_match.group(1))
                if exp_dt and exp_dt < now:
                    expired.append(name)

        return expired

    @staticmethod
    def _parse_aruba_date(date_str: str) -> datetime.datetime | None:
        if not date_str:
            return None
        cleaned = re.sub(r'\s+GMT$|\s+UTC$', '', date_str.strip())
        for fmt in ('%b %d %H:%M:%S %Y', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d', '%b %d %Y'):
            try:
                return datetime.datetime.strptime(cleaned, fmt).replace(tzinfo=datetime.timezone.utc)
            except ValueError:
                continue
        return None


class ArubaMobilityMasterHandler(ArubaAOS8Handler):
    """Handler for Aruba Mobility Master / Mobility Conductor (AOS 8)."""
    DEFAULT_CONFIG_PATH = '/mm/mynode'
    DEVICE_LABEL = 'Aruba Mobility Master / Conductor'


class ArubaControllerHandler(ArubaAOS8Handler):
    """Handler for Aruba Controller / Gateway / Managed Device (AOS 8)."""
    DEFAULT_CONFIG_PATH = '/md'
    DEVICE_LABEL = 'Aruba Controller / Gateway'
