import base64
import re
import time
import urllib3
from urllib.parse import urlparse

import paramiko
import requests

from .base_handler import CertificateHandler

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_AOSS_API_VERSIONS = ['v8', 'v7', 'v6', 'v4', 'v3', 'v1']

CLI_ERROR_MARKERS = (
    'invalid input',
    'incomplete command',
    'failed',
    'error',
    'not supported',
    'ambiguous command',
    'unknown command',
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


def _sanitize_name(name: str, default: str = 'certautomator') -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_-]', '', str(name or '').strip())
    return cleaned or default


def _split_pem_chain(fullchain_str: str) -> tuple[str, str]:
    normalized = fullchain_str.replace('\r\n', '\n').strip()
    pattern = re.compile(r'(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)', re.DOTALL)
    blocks = [b.strip() for b in pattern.findall(normalized)]
    if not blocks:
        return normalized, ''
    leaf = blocks[0]
    ca_chain = '\n'.join(blocks[1:]) if len(blocks) > 1 else ''
    return leaf, ca_chain


class ArubaAOSSHandler(CertificateHandler):
    """
    Handler for HPE Aruba ProCurve / ArubaOS-Switch (AOS-S) switches.

    AOS-S has no native REST endpoint for certificate file uploads; it uses:
    - Interactive SSH CLI for terminal PEM import (`crypto pki ta-profile`,
      `crypto pki install-signed-certificate`, or `crypto pki certificate ... import terminal`).
    - Official AOS-S REST API (`/rest/vX/login-sessions`, `/cli_batch`, `/cli`) for
      binding and saving configuration (`write memory`) when `use_rest_api` is enabled.

    Note: Many classic ProCurve/AOS-S builds prohibit importing external private keys
    and require generating a CSR directly on the switch (`crypto pki create-csr`).
    Use `deployment_mode='signed_csr'` for those workflows or `'ta_only'` for CA rotation.
    """

    def renew(self, cert_path: str, key_path: str) -> dict:
        raw_host = self.config.get('host')
        username = self.config.get('username') or self.config.get('user') or 'manager'
        password = self.config.get('password')
        enable_password = self.config.get('enable_password') or ''

        if not all([raw_host, password]):
            msg = "Missing required Aruba ProCurve / AOS-S config (host, password)."
            self.logger.error(msg)
            return {"success": False, "message": msg}

        host, port = _parse_host_and_port(raw_host, self.config.get('port'), default_port=443)
        try:
            ssh_port = int(self.config.get('ssh_port') or 22)
        except (TypeError, ValueError):
            ssh_port = 22

        api_version = str(self.config.get('api_version') or 'auto').strip()
        deployment_mode = str(self.config.get('deployment_mode') or 'auto').strip().lower()
        if deployment_mode not in ('auto', 'signed_csr', 'ta_only'):
            deployment_mode = 'auto'

        cert_name = _sanitize_name(self.config.get('cert_name'), 'certautomator')
        ta_profile_name = _sanitize_name(self.config.get('ta_profile_name'), 'certautomator-ca')
        use_rest_api = _as_bool(self.config.get('use_rest_api'), default=True)

        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                fullchain_pem = f.read().replace('\r\n', '\n').strip()
            with open(key_path, 'r', encoding='utf-8') as f:
                key_pem = f.read().replace('\r\n', '\n').strip()
        except Exception as e:
            return {"success": False, "message": f"Failed to read certificate files: {e}"}

        leaf_pem, ca_chain_pem = _split_pem_chain(fullchain_pem)
        client = None
        chan = None

        try:
            # Open interactive ProCurve/AOS-S SSH session
            client, chan = self._open_ssh_shell(host, ssh_port, username, password, enable_password)
            if not chan:
                return {"success": False, "message": f"Failed to open SSH shell to Aruba AOS-S switch {host}:{ssh_port}."}

            self._send_cmd(chan, 'configure')

            # Step A: Trust Anchor CA Profile
            ta_to_install = ca_chain_pem if ca_chain_pem else (leaf_pem if deployment_mode == 'ta_only' else '')
            ta_installed = False
            if ta_to_install:
                self.logger.info(f"Importing Trust Anchor profile '{ta_profile_name}' on {host}...")
                self._send_cmd(chan, f"crypto pki ta-profile {ta_profile_name}")
                ta_prompt_out = self._send_cmd(chan, 'ta-certificate')
                if self._has_cli_error(ta_prompt_out):
                    # Some AOS-S builds use `import terminal` under ta-profile
                    ta_out = self._paste_pem_block(chan, ta_to_install)
                else:
                    ta_out = self._paste_pem_block(chan, ta_to_install)

                if self._has_cli_error(ta_out):
                    if deployment_mode == 'ta_only':
                        return {"success": False, "message": f"Failed to import TA profile '{ta_profile_name}': {ta_out.strip()}"}
                    self.logger.warning(f"TA profile '{ta_profile_name}' warning: {ta_out.strip()}")
                else:
                    ta_installed = True
                self._send_cmd(chan, 'exit')

            if deployment_mode == 'ta_only':
                self._send_cmd(chan, 'end')
                self._save_config(host, port, username, password, api_version, use_rest_api, ['write memory'], chan)
                return {
                    "success": True,
                    "message": f"Aruba AOS-S: Updated Trust Anchor profile '{ta_profile_name}' and saved configuration."
                }

            # Step B: signed_csr mode (install CA-signed leaf cert for existing switch CSR)
            if deployment_mode == 'signed_csr':
                self.logger.info(f"Installing signed certificate on {host} (signed_csr mode)...")
                csr_out = self._send_cmd(chan, 'crypto pki install-signed-certificate')
                paste_out = self._paste_pem_block(chan, leaf_pem)
                combined_out = f"{csr_out}\n{paste_out}"
                if self._has_cli_error(combined_out):
                    return {
                        "success": False,
                        "message": f"Failed to install signed certificate on {host}: {combined_out.strip()}"
                    }
                self._send_cmd(chan, 'end')
                self._save_config(
                    host, port, username, password, api_version, use_rest_api,
                    ['configure', 'web-management ssl', 'end', 'write memory'],
                    chan
                )
                return {
                    "success": True,
                    "message": f"Aruba AOS-S: Installed signed certificate for existing CSR and saved configuration."
                }

            # Step C: auto mode (attempt full PEM cert + key import via terminal)
            self.logger.info(f"Attempting full PEM certificate + key import as '{cert_name}' on {host}...")
            ctx_out = self._send_cmd(chan, f"crypto pki certificate {cert_name}")
            if self._has_cli_error(ctx_out):
                return {
                    "success": False,
                    "message": (
                        "This Aruba AOS-S / ProCurve switch firmware does not support importing external private keys "
                        "via CLI/REST (only on-switch CSR keypairs are allowed). Use 'signed_csr' mode after running "
                        "'crypto pki create-csr' on the switch, or 'ta_only' mode to rotate Trust Anchor CA certificates."
                    )
                }

            import_cmd = (
                f"import terminal ta-profile {ta_profile_name}"
                if ta_installed
                else "import terminal self-signed"
            )
            imp_prompt = self._send_cmd(chan, import_cmd)
            if self._has_cli_error(imp_prompt):
                return {
                    "success": False,
                    "message": (
                        "This Aruba AOS-S / ProCurve switch firmware does not support importing external private keys "
                        "via CLI/REST (only on-switch CSR keypairs are allowed). Use 'signed_csr' mode after running "
                        "'crypto pki create-csr' on the switch, or 'ta_only' mode to rotate Trust Anchor CA certificates."
                    )
                }

            paste_out = self._paste_pem_block(chan, f"{leaf_pem}\n{key_pem}")
            if self._has_cli_error(paste_out):
                if any(tok in paste_out.lower() for tok in ('private key', 'invalid input', 'not supported', 'certificate')):
                    return {
                        "success": False,
                        "message": (
                            "This Aruba AOS-S / ProCurve switch firmware does not support importing external private keys "
                            "via CLI/REST (only on-switch CSR keypairs are allowed). Use 'signed_csr' mode after running "
                            "'crypto pki create-csr' on the switch, or 'ta_only' mode to rotate Trust Anchor CA certificates."
                        )
                    }
                return {"success": False, "message": f"Certificate import failed on {host}: {paste_out.strip()}"}

            self._send_cmd(chan, 'exit')
            self._send_cmd(chan, 'end')

            bind_commands = [
                'configure',
                f"crypto pki application https-server {cert_name}",
                'web-management ssl',
                'end',
                'write memory'
            ]
            self._save_config(host, port, username, password, api_version, use_rest_api, bind_commands, chan)
            return {
                "success": True,
                "message": f"Aruba AOS-S: Imported '{cert_name}', bound to https-server, and saved configuration."
            }

        except Exception as e:
            self.logger.exception(f"Unexpected error renewing Aruba AOS-S ({host}): {e}")
            return {"success": False, "message": str(e)}
        finally:
            if client:
                client.close()

    def _save_config(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        use_rest_api: bool,
        commands: list[str],
        chan
    ) -> bool:
        if use_rest_api:
            session = requests.Session()
            base_url = None
            cookie = None
            try:
                ver, cookie = self._rest_login(session, host, port, username, password, api_version)
                if ver and cookie:
                    base_url = f"https://{host}:{port}/rest/{ver}"
                    ok, out = self._rest_cli_batch(session, base_url, cookie, commands)
                    if ok:
                        self.logger.info(f"AOS-S REST cli_batch executed successfully on {host} ({ver}).")
                        return True
                    self.logger.warning(f"AOS-S REST cli_batch failed ({out}); falling back to SSH CLI.")
            except Exception as e:
                self.logger.warning(f"AOS-S REST save failed ({e}); falling back to SSH CLI.")
            finally:
                if base_url and cookie:
                    self._rest_logout(session, base_url, cookie)
                session.close()

        # SSH CLI fallback
        for cmd in commands:
            self._send_cmd(chan, cmd)
        return True

    def _rest_login(
        self,
        session,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str
    ) -> tuple[str | None, str | None]:
        versions = [api_version] if api_version and api_version.lower() != 'auto' else list(DEFAULT_AOSS_API_VERSIONS)
        payload = {"userName": username, "password": password}

        for ver in versions:
            url = f"https://{host}:{port}/rest/{ver}/login-sessions"
            try:
                resp = session.post(url, json=payload, verify=False, timeout=15)
                if resp.status_code in (200, 201):
                    cookie = None
                    try:
                        body = resp.json()
                        cookie = body.get('cookie')
                    except Exception:
                        pass
                    if not cookie:
                        set_cookie = resp.headers.get('Set-Cookie', '')
                        if 'sessionId=' in set_cookie:
                            cookie = set_cookie.split(';')[0].strip()
                    if cookie:
                        self.logger.info(f"Authenticated to Aruba AOS-S REST API {ver} on {host}:{port}")
                        return ver, cookie
                if resp.status_code == 401:
                    self.logger.error(f"Aruba AOS-S REST login rejected (401) for {username}@{host}")
                    return None, None
            except Exception as e:
                self.logger.debug(f"AOS-S REST probe {ver} failed: {e}")
        return None, None

    def _rest_cli(self, session, base_url: str, cookie: str, cmd: str) -> tuple[bool, str]:
        try:
            resp = session.post(
                f"{base_url}/cli",
                headers={"Cookie": cookie},
                json={"cmd": cmd},
                verify=False,
                timeout=15
            )
            if resp.status_code not in (200, 201):
                return False, f"HTTP {resp.status_code}: {resp.text}"
            data = resp.json()
            encoded = data.get('result_base64_encoded')
            if encoded:
                decoded = base64.b64decode(encoded).decode('utf-8', errors='replace')
            else:
                decoded = str(data.get('result') or data)
            if data.get('status') and str(data.get('status')).upper() not in ('CCS_SUCCESS', 'SUCCESS', '0'):
                return False, decoded
            return True, decoded
        except Exception as e:
            return False, str(e)

    def _rest_cli_batch(self, session, base_url: str, cookie: str, commands: list[str]) -> tuple[bool, str]:
        batch_text = '\n'.join(commands)
        encoded_batch = base64.b64encode(batch_text.encode('utf-8')).decode('ascii')
        try:
            resp = session.post(
                f"{base_url}/cli_batch",
                headers={"Cookie": cookie},
                json={"cli_batch_base64_encoded": encoded_batch},
                verify=False,
                timeout=20
            )
            if resp.status_code == 404:
                self.logger.info("AOS-S /cli_batch returned 404; falling back to sequential /cli calls.")
                outputs = []
                for cmd in commands:
                    ok, out = self._rest_cli(session, base_url, cookie, cmd)
                    outputs.append(out)
                    if not ok:
                        return False, '\n'.join(outputs)
                return True, '\n'.join(outputs)

            if resp.status_code not in (200, 201):
                return False, f"HTTP {resp.status_code}: {resp.text}"

            data = resp.json()
            if data.get('status') and str(data.get('status')).upper() not in ('CCS_SUCCESS', 'SUCCESS', '0'):
                return False, str(data)
            return True, str(data)
        except Exception as e:
            return False, str(e)

    def _rest_logout(self, session, base_url: str, cookie: str):
        try:
            session.delete(
                f"{base_url}/login-sessions",
                headers={"Cookie": cookie},
                verify=False,
                timeout=10
            )
        except Exception:
            pass

    def _open_ssh_shell(self, host: str, ssh_port: int, username: str, password: str, enable_password: str):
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
            time.sleep(0.6)
            output = self._read_shell_buffer(chan)

            if 'press any key to continue' in output.lower():
                chan.send('\r')
                time.sleep(0.5)
                output += '\n' + self._read_shell_buffer(chan)

            if re.search(r'>\s*$', output.strip()):
                chan.send('enable\n')
                time.sleep(0.5)
                en_out = self._read_shell_buffer(chan)
                if 'password' in en_out.lower():
                    chan.send(f"{enable_password or password}\n")
                    time.sleep(0.5)
                    self._read_shell_buffer(chan)

            self._send_cmd(chan, 'no page')
            return client, chan
        except Exception as e:
            self.logger.error(f"Failed to connect to Aruba AOS-S SSH ({host}:{ssh_port}): {e}")
            client.close()
            return None, None

    def _send_cmd(self, chan, cmd: str, wait: float = 0.45) -> str:
        chan.send(cmd + '\n')
        time.sleep(wait)
        return self._read_shell_buffer(chan)

    def _paste_pem_block(self, chan, pem_text: str) -> str:
        for line in pem_text.replace('\r\n', '\n').splitlines():
            chan.send(line + '\n')
            time.sleep(0.01)
        chan.send('\x04')
        time.sleep(1.0)
        return self._read_shell_buffer(chan)

    @staticmethod
    def _has_cli_error(output: str) -> bool:
        low = (output or '').lower()
        return any(marker in low for marker in CLI_ERROR_MARKERS)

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
