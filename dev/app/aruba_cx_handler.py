import datetime
import re
import secrets
import time
import urllib3
from urllib.parse import urlparse

import paramiko
import requests

from .base_handler import CertificateHandler

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_API_VERSIONS = [
    'v10.15', 'v10.14', 'v10.13', 'v10.12', 'v10.11',
    'v10.10', 'v10.09', 'v10.08', 'v10.04'
]

SUPPORTED_APPLICATIONS = (
    'https-server',
    'captive-portal',
    'radsec-client',
    'syslog-client',
    'est-client',
    'dot1x-supplicant',
)


def _as_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ('true', '1', 'yes', 'on')


def _parse_host_and_port(raw_host: str, explicit_port=None, default_port: int = 443) -> tuple[str, int]:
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


def _sanitize_name(name: str, default: str = 'certautomator', max_len: int = 32) -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_-]', '', str(name or '').strip())
    if not cleaned:
        cleaned = default
    return cleaned[:max_len]


def _split_pem_chain(fullchain_str: str) -> tuple[str, str]:
    normalized = fullchain_str.replace('\r\n', '\n').strip()
    pattern = re.compile(r'(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)', re.DOTALL)
    blocks = [b.strip() for b in pattern.findall(normalized)]
    if not blocks:
        return normalized, ''
    leaf = blocks[0]
    ca_chain = '\n'.join(blocks[1:]) if len(blocks) > 1 else ''
    return leaf, ca_chain


class ArubaCXHandler(CertificateHandler):
    """
    Handler for HPE Aruba Networking AOS-CX switches via official REST API v10.xx
    (with optional SSH CLI fallback for older/restricted firmware builds).
    """

    def renew(self, cert_path: str, key_path: str) -> dict:
        raw_host = self.config.get('host')
        username = self.config.get('username') or self.config.get('user') or 'admin'
        password = self.config.get('password')

        if not all([raw_host, password]):
            msg = "Missing required Aruba CX config (host, password)."
            self.logger.error(msg)
            return {"success": False, "message": msg}

        host, port = _parse_host_and_port(raw_host, self.config.get('port'), default_port=443)
        try:
            ssh_port = int(self.config.get('ssh_port') or 22)
        except (TypeError, ValueError):
            ssh_port = 22

        api_version = str(self.config.get('api_version') or 'auto').strip()
        base_cert_name = _sanitize_name(self.config.get('cert_name'), 'certautomator', max_len=32)
        rotate_cert_name = _as_bool(self.config.get('rotate_cert_name'), default=True)
        if rotate_cert_name:
            date_tag = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
            prefix = base_cert_name[:20]
            active_name = _sanitize_name(f"{prefix}-{date_tag}", 'certautomator', max_len=32)
        else:
            active_name = base_cert_name

        ta_profile_name = _sanitize_name(self.config.get('ta_profile_name'), 'certautomator-ca', max_len=32)
        upload_ta_profile = _as_bool(self.config.get('upload_ta_profile'), default=True)
        save_config = _as_bool(self.config.get('save_config'), default=True)
        ssh_fallback = _as_bool(self.config.get('ssh_fallback'), default=True)

        raw_apps = self.config.get('applications') or 'https-server'
        if isinstance(raw_apps, str):
            applications = [a.strip() for a in raw_apps.split(',') if a.strip()]
        elif isinstance(raw_apps, list):
            applications = [str(a).strip() for a in raw_apps if str(a).strip()]
        else:
            applications = ['https-server']
        if not applications:
            applications = ['https-server']

        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                fullchain_pem = f.read().replace('\r\n', '\n').strip()
            with open(key_path, 'r', encoding='utf-8') as f:
                key_pem = f.read().replace('\r\n', '\n').strip()
        except Exception as e:
            return {"success": False, "message": f"Failed to read certificate files: {e}"}

        leaf_pem, ca_chain_pem = _split_pem_chain(fullchain_pem)
        session = requests.Session()
        base_url = None
        detected_ver = None
        logged_in = False

        try:
            # 1. Version discovery & Login
            detected_ver = self._login(session, host, port, username, password, api_version)
            if not detected_ver:
                if ssh_fallback:
                    self.logger.warning("REST API login failed; attempting SSH CLI fallback...")
                    ssh_ok = self._ssh_import_and_bind(
                        host=host,
                        ssh_port=ssh_port,
                        username=username,
                        password=password,
                        cert_name=active_name,
                        ta_profile_name=ta_profile_name if (upload_ta_profile and ca_chain_pem) else '',
                        ca_chain_pem=ca_chain_pem if upload_ta_profile else '',
                        leaf_pem=leaf_pem,
                        key_pem=key_pem,
                        applications=applications,
                        save_config=save_config
                    )
                    if ssh_ok:
                        return {
                            "success": True,
                            "message": f"Aruba CX: Installed '{active_name}' via SSH CLI fallback and bound to {', '.join(applications)}."
                        }
                return {"success": False, "message": f"Aruba CX REST API login failed on {host}:{port}."}

            logged_in = True
            base_url = f"https://{host}:{port}/rest/{detected_ver}"

            # 2. Upload/Update Trust Anchor (CA) Profile
            ta_uploaded = False
            if upload_ta_profile and ca_chain_pem:
                ta_uploaded = self._upsert_ta_profile(session, base_url, ta_profile_name, ca_chain_pem)
                if not ta_uploaded:
                    self.logger.warning(f"Failed to upsert TA profile '{ta_profile_name}'; continuing with leaf certificate upload.")

            # 3. Upload Leaf Certificate + Private Key
            upload_ok, used_status, used_msg, active_name = self._upload_certificate(
                session=session,
                base_url=base_url,
                cert_name=active_name,
                fullchain_pem=fullchain_pem,
                leaf_pem=leaf_pem,
                key_pem=key_pem,
                rotate_enabled=rotate_cert_name
            )
            if not upload_ok:
                if ssh_fallback and used_status in (400, 403, 404, 405, 501):
                    self.logger.warning(f"REST cert upload returned {used_status} ({used_msg}); attempting SSH CLI fallback...")
                    ssh_ok = self._ssh_import_and_bind(
                        host=host,
                        ssh_port=ssh_port,
                        username=username,
                        password=password,
                        cert_name=active_name,
                        ta_profile_name=ta_profile_name if (ta_uploaded or (upload_ta_profile and ca_chain_pem)) else '',
                        ca_chain_pem='' if ta_uploaded else (ca_chain_pem if upload_ta_profile else ''),
                        leaf_pem=leaf_pem,
                        key_pem=key_pem,
                        applications=applications,
                        save_config=save_config
                    )
                    if ssh_ok:
                        return {
                            "success": True,
                            "message": f"Aruba CX: Installed '{active_name}' via SSH CLI fallback and bound to {', '.join(applications)}."
                        }
                return {"success": False, "message": f"Aruba CX certificate upload failed: {used_msg}"}

            # 4. Bind certificate to requested applications (preserving existing associations)
            assoc_ok, needs_relogin, assoc_msg = self._associate_certificate(session, base_url, active_name, applications)
            if not assoc_ok:
                return {"success": False, "message": f"Certificate uploaded as '{active_name}', but association failed: {assoc_msg}"}

            # 5. Save running-config to startup-config
            if save_config:
                if needs_relogin:
                    time.sleep(2)
                    self._relogin(session, host, port, username, password, detected_ver)

                save_ok, save_msg = self._save_config(session, host, port, username, password, detected_ver)
                if not save_ok:
                    return {
                        "success": False,
                        "message": f"Certificate '{active_name}' applied, but saving startup-config failed: {save_msg}"
                    }

            return {
                "success": True,
                "message": (
                    f"Aruba CX ({detected_ver}): Installed '{active_name}' and associated with "
                    f"{', '.join(applications)}{' (saved)' if save_config else ''}."
                )
            }

        except Exception as e:
            self.logger.exception(f"Unexpected error renewing Aruba CX ({host}): {e}")
            return {"success": False, "message": str(e)}
        finally:
            if logged_in and base_url:
                self._logout(session, base_url)
            session.close()

    def _discover_versions(self, session, host: str, port: int) -> list[str]:
        candidates = list(DEFAULT_API_VERSIONS)
        try:
            resp = session.get(f"https://{host}:{port}/rest/", verify=False, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                found = []
                if isinstance(data, dict):
                    for key in data.keys():
                        if isinstance(key, str) and re.match(r'^v10\.\d+$', key):
                            found.append(key)
                    if not found and isinstance(data.get('versions'), list):
                        for item in data['versions']:
                            if isinstance(item, str) and re.match(r'^v10\.\d+$', item):
                                found.append(item)
                elif isinstance(data, list):
                    for item in data:
                        if isinstance(item, str) and re.match(r'^v10\.\d+$', item):
                            found.append(item)

                if found:
                    found_sorted = sorted(
                        set(found),
                        key=lambda v: tuple(int(p) for p in v[1:].split('.')),
                        reverse=True
                    )
                    # Put discovered versions first, keep defaults as fallback
                    ordered = found_sorted + [v for v in candidates if v not in found_sorted]
                    return ordered
        except Exception as e:
            self.logger.debug(f"AOS-CX /rest/ discovery skipped: {e}")
        return candidates

    def _login(self, session, host: str, port: int, username: str, password: str, api_version: str) -> str | None:
        versions = [api_version] if api_version and api_version.lower() != 'auto' else self._discover_versions(session, host, port)
        for ver in versions:
            url = f"https://{host}:{port}/rest/{ver}/login"
            try:
                resp = session.post(
                    url,
                    data={"username": username, "password": password},
                    verify=False,
                    timeout=15
                )
                if resp.status_code == 200:
                    self.logger.info(f"Authenticated to Aruba CX {host}:{port} using REST API {ver}")
                    return ver
                if resp.status_code == 401:
                    self.logger.error(f"Aruba CX authentication rejected (401) for {username}@{host}")
                    return None
                self.logger.debug(f"AOS-CX login probe {ver} returned HTTP {resp.status_code}")
            except Exception as e:
                self.logger.debug(f"AOS-CX login probe {ver} failed: {e}")
        return None

    def _relogin(self, session, host: str, port: int, username: str, password: str, ver: str) -> bool:
        try:
            resp = session.post(
                f"https://{host}:{port}/rest/{ver}/login",
                data={"username": username, "password": password},
                verify=False,
                timeout=15
            )
            return resp.status_code == 200
        except Exception as e:
            self.logger.warning(f"Aruba CX re-login failed: {e}")
            return False

    def _logout(self, session, base_url: str):
        try:
            session.post(f"{base_url}/logout", verify=False, timeout=10)
        except Exception:
            pass

    def _upsert_ta_profile(self, session, base_url: str, ta_profile_name: str, ca_chain_pem: str) -> bool:
        profile_url = f"{base_url}/system/pki_ta_profiles/{ta_profile_name}"
        collection_url = f"{base_url}/system/pki_ta_profiles"
        try:
            get_resp = session.get(profile_url, verify=False, timeout=15)
            if get_resp.status_code == 200:
                put_resp = session.put(profile_url, json={"certificate": ca_chain_pem}, verify=False, timeout=15)
                if put_resp.status_code in (200, 204):
                    self.logger.info(f"Updated TA profile '{ta_profile_name}'")
                    return True
                patch_resp = session.patch(profile_url, json={"certificate": ca_chain_pem}, verify=False, timeout=15)
                if patch_resp.status_code in (200, 204):
                    self.logger.info(f"Patched TA profile '{ta_profile_name}'")
                    return True
                self.logger.error(f"TA profile update failed: PUT={put_resp.status_code}, PATCH={patch_resp.status_code}")
                return False

            if get_resp.status_code == 404:
                post_resp = session.post(
                    collection_url,
                    json={"name": ta_profile_name, "certificate": ca_chain_pem},
                    verify=False,
                    timeout=15
                )
                if post_resp.status_code in (200, 201, 204):
                    self.logger.info(f"Created TA profile '{ta_profile_name}'")
                    return True
                self.logger.error(f"TA profile creation failed ({post_resp.status_code}): {post_resp.text}")
                return False

            self.logger.warning(f"Unexpected status checking TA profile '{ta_profile_name}': {get_resp.status_code}")
            return False
        except Exception as e:
            self.logger.error(f"TA profile upsert exception: {e}")
            return False

    def _upload_certificate(
        self,
        session,
        base_url: str,
        cert_name: str,
        fullchain_pem: str,
        leaf_pem: str,
        key_pem: str,
        rotate_enabled: bool
    ) -> tuple[bool, int, str, str]:
        endpoints = [
            f"{base_url}/system/pki_x509_certificates",
            f"{base_url}/certificates",
        ]
        payload = {
            "certificate_name": cert_name,
            "cert_type": "regular",
            "certificate": fullchain_pem or leaf_pem,
            "private_key": key_pem,
        }

        last_status = 0
        last_msg = "No endpoint succeeded"

        for ep in endpoints:
            try:
                resp = session.post(ep, json=payload, verify=False, timeout=20)
                if resp.status_code in (200, 201, 204):
                    self.logger.info(f"Uploaded certificate '{cert_name}' via {ep}")
                    return True, resp.status_code, "ok", cert_name

                if resp.status_code == 409:
                    # Already exists on switch — update it in place
                    update_payload = {
                        "certificate": fullchain_pem or leaf_pem,
                        "private_key": key_pem,
                    }
                    put_resp = session.put(f"{ep}/{cert_name}", json=update_payload, verify=False, timeout=20)
                    if put_resp.status_code in (200, 204):
                        self.logger.info(f"Updated existing certificate '{cert_name}' via {ep}/{cert_name}")
                        return True, put_resp.status_code, "ok", cert_name
                    if rotate_enabled:
                        alt_name = _sanitize_name(f"{cert_name[:27]}-{secrets.token_hex(2)}", 'certautomator', max_len=32)
                        alt_payload = dict(payload, certificate_name=alt_name)
                        retry_resp = session.post(ep, json=alt_payload, verify=False, timeout=20)
                        if retry_resp.status_code in (200, 201, 204):
                            self.logger.info(f"Uploaded certificate '{alt_name}' via {ep}")
                            return True, retry_resp.status_code, "ok", alt_name
                    last_status = put_resp.status_code
                    last_msg = put_resp.text
                    continue

                last_status = resp.status_code
                last_msg = resp.text
                self.logger.info(f"Certificate upload via {ep} returned HTTP {resp.status_code}; trying next option...")
            except Exception as e:
                last_status = 0
                last_msg = str(e)
                self.logger.warning(f"Exception uploading certificate via {ep}: {e}")

        return False, last_status, last_msg, cert_name

    def _associate_certificate(
        self,
        session,
        base_url: str,
        cert_name: str,
        applications: list[str]
    ) -> tuple[bool, bool, str]:
        sys_url = f"{base_url}/system"
        needs_relogin = False
        try:
            get_resp = session.get(sys_url, params={"selector": "configuration"}, verify=False, timeout=15)
            if get_resp.status_code != 200:
                return False, False, f"GET /system?selector=configuration returned HTTP {get_resp.status_code}"

            sys_cfg = get_resp.json()
            existing_assoc = sys_cfg.get('certificate_association')
            updated_assoc = dict(existing_assoc) if isinstance(existing_assoc, dict) else {}
            for app_name in applications:
                updated_assoc[app_name] = cert_name

            put_payload = dict(sys_cfg)
            put_payload['certificate_association'] = updated_assoc

            try:
                put_resp = session.put(
                    sys_url,
                    params={"selector": "configuration"},
                    json=put_payload,
                    verify=False,
                    timeout=20
                )
                if put_resp.status_code in (200, 204):
                    return True, 'https-server' in applications, "ok"

                # Fallback to PATCH with minimal dictionary
                self.logger.info(f"PUT /system returned HTTP {put_resp.status_code}; retrying with PATCH /system...")
                patch_resp = session.patch(
                    sys_url,
                    json={"certificate_association": updated_assoc},
                    verify=False,
                    timeout=20
                )
                if patch_resp.status_code in (200, 204):
                    return True, 'https-server' in applications, "ok"

                return False, False, f"PUT={put_resp.status_code}: {put_resp.text} | PATCH={patch_resp.status_code}: {patch_resp.text}"
            except requests.exceptions.ConnectionError:
                # Re-binding https-server on AOS-CX briefly restarts the HTTPS daemon
                self.logger.info("Connection reset during certificate_association update (expected HTTPS daemon reload).")
                needs_relogin = True
                return True, needs_relogin, "reloading"

        except Exception as e:
            return False, needs_relogin, str(e)

    def _save_config(
        self,
        session,
        host: str,
        port: int,
        username: str,
        password: str,
        ver: str
    ) -> tuple[bool, str]:
        base_url = f"https://{host}:{port}/rest/{ver}"
        save_url = f"{base_url}/fullconfigs/startup-config"
        params = {"from": f"/rest/{ver}/fullconfigs/running-config"}

        for attempt in range(2):
            try:
                resp = session.put(save_url, params=params, verify=False, timeout=20)
                if resp.status_code in (200, 201, 204):
                    self.logger.info("Aruba CX configuration saved (running-config -> startup-config).")
                    return True, "ok"
                if resp.status_code == 401 and attempt == 0:
                    self.logger.info("Received 401 saving config after HTTPS reload; re-authenticating...")
                    if self._relogin(session, host, port, username, password, ver):
                        continue
                return False, f"HTTP {resp.status_code}: {resp.text}"
            except requests.exceptions.ConnectionError as e:
                if attempt == 0:
                    self.logger.info(f"Connection reset saving config ({e}); waiting 2s and re-authenticating...")
                    time.sleep(2)
                    self._relogin(session, host, port, username, password, ver)
                    continue
                return False, str(e)
            except Exception as e:
                return False, str(e)

        return False, "Failed after retry"

    def _ssh_import_and_bind(
        self,
        host: str,
        ssh_port: int,
        username: str,
        password: str,
        cert_name: str,
        ta_profile_name: str,
        ca_chain_pem: str,
        leaf_pem: str,
        key_pem: str,
        applications: list[str],
        save_config: bool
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
            self._read_shell_buffer(chan)

            chan.send('no page\n')
            time.sleep(0.3)
            chan.send('configure terminal\n')
            time.sleep(0.4)
            self._read_shell_buffer(chan)

            # Optional TA profile upload via CLI
            if ta_profile_name and ca_chain_pem:
                chan.send(f"crypto pki ta-profile {ta_profile_name}\n")
                time.sleep(0.3)
                chan.send('ta-certificate\n')
                time.sleep(0.3)
                self._send_pem_lines(chan, ca_chain_pem)
                time.sleep(0.8)
                ta_out = self._read_shell_buffer(chan)
                if any(err in ta_out.lower() for err in ('% invalid', 'error:', 'failed')):
                    self.logger.warning(f"SSH TA profile warning: {ta_out.strip()}")
                chan.send('exit\n')
                time.sleep(0.3)

            chan.send(f"crypto pki certificate {cert_name}\n")
            time.sleep(0.3)
            import_cmd = (
                f"import terminal ta-profile {ta_profile_name}"
                if ta_profile_name
                else "import terminal pem"
            )
            chan.send(import_cmd + '\n')
            time.sleep(0.4)
            combined = f"{leaf_pem.strip()}\n{key_pem.strip()}"
            self._send_pem_lines(chan, combined)
            time.sleep(1.2)
            imp_out = self._read_shell_buffer(chan)
            if any(err in imp_out.lower() for err in ('% invalid', 'invalid input', 'error:', 'failed')):
                self.logger.error(f"SSH certificate import failed: {imp_out.strip()}")
                return False

            chan.send('exit\n')
            time.sleep(0.3)
            for app_name in applications:
                chan.send(f"crypto pki application {app_name} certificate {cert_name}\n")
                time.sleep(0.4)
                app_out = self._read_shell_buffer(chan)
                if any(err in app_out.lower() for err in ('% invalid', 'invalid input', 'error:')):
                    self.logger.error(f"SSH application bind failed for {app_name}: {app_out.strip()}")
                    return False

            chan.send('end\n')
            time.sleep(0.3)
            if save_config:
                chan.send('write memory\n')
                time.sleep(1.0)
            self._read_shell_buffer(chan)
            return True
        except Exception as e:
            self.logger.error(f"Aruba CX SSH fallback error on {host}:{ssh_port}: {e}")
            return False
        finally:
            client.close()

    @staticmethod
    def _send_pem_lines(chan, pem_text: str):
        for line in pem_text.replace('\r\n', '\n').splitlines():
            chan.send(line + '\n')
            time.sleep(0.01)
        chan.send('\x04')

    @staticmethod
    def _read_shell_buffer(chan, max_reads: int = 12) -> str:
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
        host, port = _parse_host_and_port(raw_host, port_override, default_port=443)
        return check_ssl_expiry(host, port=port)
