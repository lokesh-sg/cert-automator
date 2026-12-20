import base64
import json
import os
import re
import shlex
import tempfile
import time
import uuid as uuid_mod
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from .base_handler import CertificateHandler

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_KEY_BLOCK_RE = re.compile(
    r'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?-----END \1-----',
    re.DOTALL,
)
_CERT_BLOCK_RE = re.compile(
    r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
    re.DOTALL,
)

# Maps matched XML path segments to OPNsense subsystem keys.
_SERVICE_PATH_RULES = [
    (('system', 'webgui'), 'webgui'),
    (('haproxy',), 'haproxy'),
    (('openvpn',), 'openvpn'),
    (('ipsec',), 'ipsec'),
    (('swanctl',), 'ipsec'),
    (('captiveportal',), 'captiveportal'),
    (('nginx',), 'nginx'),
    (('caddy',), 'caddy'),
    (('unbound',), 'unbound'),
    (('syslog',), 'syslog'),
    (('monit',), 'monit'),
    (('freeradius',), 'freeradius'),
    (('proxy',), 'proxy'),
    (('postfix',), 'proxy'),
    (('bind',), 'bind'),
]

# Services with known plugin REST reconfigure endpoints: POST /api/<svc>/service/reconfigure
_REST_RECONFIGURE_SERVICES = frozenset({
    'haproxy',
    'openvpn',
    'ipsec',
    'captiveportal',
    'nginx',
    'caddy',
    'unbound',
    'syslog',
    'monit',
    'freeradius',
    'proxy',
    'bind',
})

# OPNsense configctl restart commands (fallback when REST reconfigure is unavailable or fails)
_CONFIGCTL_COMMANDS = {
    'webgui': ['configctl webgui restart'],
    'haproxy': ['configctl haproxy restart'],
    'openvpn': ['configctl openvpn restart'],
    'ipsec': ['configctl ipsec restart', 'configctl strongswan restart'],
    'captiveportal': ['configctl captiveportal restart'],
    'nginx': ['configctl nginx restart'],
    'caddy': ['configctl caddy restart'],
    'unbound': ['configctl unbound restart'],
    'syslog': ['configctl syslog restart'],
    'monit': ['configctl monit restart'],
    'freeradius': ['configctl freeradius restart'],
    'proxy': ['configctl proxy restart'],
    'bind': ['configctl bind restart'],
}

_PHP_APPLY_SCRIPT = r"""<?php
// CertAutomator OPNsense native in-place certificate updater
// Args: <target_refid> <target_uuid> <cert_file> <key_file> <descr> <bind_webgui:0|1> <old_refids_csv>
$target_refid = $argv[1] ?? '';
$target_uuid = $argv[2] ?? '';
$cert_file = $argv[3] ?? '';
$key_file = $argv[4] ?? '';
$descr = $argv[5] ?? '';
$bind_webgui = ($argv[6] ?? '0') === '1';
$old_refids_csv = $argv[7] ?? '';

if (file_exists('/usr/local/etc/inc/config.inc')) {
    require_once('/usr/local/etc/inc/config.inc');
} else {
    require_once('config.inc');
}

if (!is_file($cert_file) || !is_file($key_file)) {
    echo "CERTAUTO_JSON_START" . json_encode(['success' => false, 'message' => 'Missing staged cert/key file']) . "CERTAUTO_JSON_END\n";
    exit(1);
}

$crt_pem = trim(file_get_contents($cert_file));
$prv_pem = trim(file_get_contents($key_file));
if ($crt_pem === '' || $prv_pem === '') {
    echo "CERTAUTO_JSON_START" . json_encode(['success' => false, 'message' => 'Empty staged cert/key file']) . "CERTAUTO_JSON_END\n";
    exit(1);
}

global $config;
if (!isset($config['cert']) || !is_array($config['cert'])) {
    $config['cert'] = [];
}

$old_refids = array_values(array_filter(array_map('trim', explode(',', $old_refids_csv)), function ($v) use ($target_refid) {
    return $v !== '' && $v !== $target_refid;
}));

$updated_idx = null;
foreach ($config['cert'] as $idx => $entry) {
    if (!is_array($entry)) {
        continue;
    }
    $entry_refid = $entry['refid'] ?? '';
    $entry_uuid = '';
    if (isset($entry['@attributes']['uuid'])) {
        $entry_uuid = $entry['@attributes']['uuid'];
    } elseif (isset($entry['uuid'])) {
        $entry_uuid = $entry['uuid'];
    }
    if (($target_refid !== '' && $entry_refid === $target_refid) ||
        ($target_uuid !== '' && $entry_uuid === $target_uuid)) {
        $updated_idx = $idx;
        if ($target_refid === '' && $entry_refid !== '') {
            $target_refid = $entry_refid;
        }
        break;
    }
}

if ($updated_idx !== null) {
    $config['cert'][$updated_idx]['crt'] = base64_encode($crt_pem);
    $config['cert'][$updated_idx]['prv'] = base64_encode($prv_pem);
    if ($descr !== '' && empty($config['cert'][$updated_idx]['descr'])) {
        $config['cert'][$updated_idx]['descr'] = $descr;
    }
    $final_descr = $config['cert'][$updated_idx]['descr'] ?? $descr;
} else {
    if ($target_refid === '') {
        $target_refid = uniqid();
    }
    $new_entry = [
        'refid' => $target_refid,
        'descr' => $descr !== '' ? $descr : ('CertAutomator-' . date('Ymd')),
        'crt' => base64_encode($crt_pem),
        'prv' => base64_encode($prv_pem),
    ];
    $config['cert'][] = $new_entry;
    $final_descr = $new_entry['descr'];
}

$replaced_count = 0;
$replace_refs = function (&$node, $depth = 0) use (&$replace_refs, $old_refids, $target_refid, &$replaced_count) {
    if (!is_array($node)) {
        return;
    }
    foreach ($node as $key => &$val) {
        if ($depth === 0 && ($key === 'cert' || $key === 'ca')) {
            continue;
        }
        if (is_array($val)) {
            $replace_refs($val, $depth + 1);
        } elseif (is_string($val) && $val !== '' && !empty($old_refids)) {
            if (in_array($val, $old_refids, true)) {
                $val = $target_refid;
                $replaced_count++;
            } elseif (strpos($val, ',') !== false) {
                $parts = array_map('trim', explode(',', $val));
                $changed = false;
                $new_parts = [];
                foreach ($parts as $p) {
                    if (in_array($p, $old_refids, true)) {
                        if (!in_array($target_refid, $new_parts, true)) {
                            $new_parts[] = $target_refid;
                        }
                        $changed = true;
                        $replaced_count++;
                    } elseif ($p !== '') {
                        if (!in_array($p, $new_parts, true)) {
                            $new_parts[] = $p;
                        }
                    }
                }
                if ($changed) {
                    $val = implode(',', $new_parts);
                }
            }
        }
    }
};

if (!empty($old_refids)) {
    $replace_refs($config, 0);
}

$webgui_bound = false;
if ($bind_webgui && $target_refid !== '') {
    if (!isset($config['system']['webgui']) || !is_array($config['system']['webgui'])) {
        $config['system']['webgui'] = [];
    }
    $config['system']['webgui']['ssl-certref'] = $target_refid;
    $webgui_bound = true;
}

write_config("CertAutomator: Renewed SSL certificate ({$final_descr})");

echo "CERTAUTO_JSON_START" . json_encode([
    'success' => true,
    'refid' => $target_refid,
    'updated_existing' => $updated_idx !== null,
    'replaced_refs' => $replaced_count,
    'webgui_bound' => $webgui_bound,
]) . "CERTAUTO_JSON_END\n";
"""


class OPNSenseHandler(CertificateHandler):
    @staticmethod
    def _clean_host(host: str) -> str:
        raw = str(host or '').strip()
        if not raw:
            return ''
        if '://' in raw:
            parsed = urlparse(raw)
            return parsed.netloc or raw.split('://', 1)[-1].split('/', 1)[0]
        return raw.split('/', 1)[0].strip()

    @staticmethod
    def _extract_leaf_cert(content: str) -> str:
        match = _CERT_BLOCK_RE.search(content or '')
        return match.group(0).strip() if match else (content or '').strip()

    @staticmethod
    def _extract_private_key(content: str) -> str:
        match = _KEY_BLOCK_RE.search(content or '')
        return match.group(0).strip() if match else (content or '').strip()

    @staticmethod
    def _extract_cert_identities(cert_pem: str) -> tuple[str, set[str]]:
        """Returns (common_name_lower, set_of_cn_and_dns_sans_lower)."""
        if not cert_pem:
            return '', set()
        try:
            cert_obj = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'), default_backend())
        except Exception:
            return '', set()

        cn = ''
        identities: set[str] = set()
        try:
            cn_attrs = cert_obj.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            if cn_attrs:
                cn = str(cn_attrs[0].value).strip().lower()
                if cn:
                    identities.add(cn)
        except Exception:
            pass

        try:
            ext = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for dns_name in ext.value.get_values_for_type(x509.DNSName):
                val = str(dns_name).strip().lower()
                if val:
                    identities.add(val)
        except x509.ExtensionNotFound:
            pass
        except Exception:
            pass

        return cn, identities

    @staticmethod
    def _decode_xml_cert_pem(crt_b64: str) -> str:
        if not crt_b64:
            return ''
        text = crt_b64.strip()
        if 'BEGIN CERTIFICATE' in text:
            return text
        try:
            decoded = base64.b64decode(text).decode('utf-8', errors='ignore')
            return decoded if 'BEGIN CERTIFICATE' in decoded else ''
        except Exception:
            return ''

    @staticmethod
    def _map_xml_path_to_service(path_parts: tuple[str, ...]) -> str | None:
        lower_parts = tuple(p.lower() for p in path_parts)
        for rule_parts, svc_name in _SERVICE_PATH_RULES:
            if len(rule_parts) == 2:
                for i in range(len(lower_parts) - 1):
                    if lower_parts[i] == rule_parts[0] and lower_parts[i + 1] == rule_parts[1]:
                        return svc_name
            else:
                if rule_parts[0] in lower_parts:
                    return svc_name
        return None

    def _get_base_url(self, host: str) -> str:
        clean = self._clean_host(host)
        port = self.config.get('https_port') or self.config.get('port')
        if port and ':' not in clean:
            return f"https://{clean}:{int(port)}/api"
        return f"https://{clean}/api"

    def _get_ssh_helper(self):
        ssh_user = str(self.config.get('ssh_user') or '').strip()
        if not ssh_user:
            return None

        host = self._clean_host(self.config.get('host'))
        if ':' in host and not host.startswith('['):
            host = host.split(':', 1)[0]
        ssh_password = self.config.get('ssh_password') or None
        ssh_key_path = str(self.config.get('ssh_key_path') or '').strip() or None
        if ssh_key_path and not os.path.exists(ssh_key_path):
            self.logger.warning(f"OPNsense SSH key path '{ssh_key_path}' does not exist; ignoring.")
            ssh_key_path = None
        try:
            ssh_port = int(self.config.get('ssh_port') or 22)
        except (TypeError, ValueError):
            ssh_port = 22

        from .ssh_helper import SSHHelper
        return SSHHelper(host, ssh_user, key_path=ssh_key_path, password=ssh_password, port=ssh_port)

    def _run_ssh_cmd(self, ssh, cmd: str, log_errors: bool = True) -> tuple[bool, str]:
        """Runs a command on OPNsense FreeBSD (root runs directly; non-root tries direct then sudo)."""
        if ssh.user == 'root':
            return ssh.execute_command(cmd, log_errors=log_errors)
        ok, out = ssh.execute_command(cmd, log_errors=False)
        if ok:
            return True, out
        return ssh.execute_sudo_command(cmd, log_errors=log_errors)

    def _fetch_config_xml(self, base_url: str, auth: tuple[str, str], ssh=None) -> str:
        """Reads /conf/config.xml via SSH if available, else via /api/core/backup/download/this."""
        if ssh:
            ok, out = self._run_ssh_cmd(ssh, 'cat /conf/config.xml', log_errors=False)
            if ok and '<opnsense' in out:
                return out
            self.logger.warning("OPNsense: Could not read /conf/config.xml over SSH; trying backup API...")

        try:
            resp = requests.get(f"{base_url}/core/backup/download/this", auth=auth, verify=False, timeout=15)
            if resp.status_code == 200 and '<opnsense' in resp.text:
                return resp.text
            self.logger.warning(f"OPNsense: Backup download returned HTTP {resp.status_code}")
        except Exception as e:
            self.logger.warning(f"OPNsense: Failed to download config.xml via API: {e}")
        return ''

    def _parse_config_references(self, xml_text: str) -> tuple[list[dict], dict[str, set[str]], dict[str, list[str]]]:
        """
        Parses OPNsense config.xml.
        Returns:
          - certs: list of {uuid, refid, descr, cn, identities}
          - ref_services: {refid_or_uuid: set of affected subsystem keys}
          - ref_paths: {refid_or_uuid: list of matched XML paths}
        """
        if not xml_text:
            return [], {}, {}

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            self.logger.warning(f"OPNsense: Failed to parse config.xml: {e}")
            return [], {}, {}

        certs: list[dict] = []
        tokens_to_cert: dict[str, dict] = {}
        for cert_el in root.findall('cert'):
            uuid_val = (cert_el.attrib.get('uuid') or '').strip()
            refid = (cert_el.findtext('refid') or '').strip()
            descr = (cert_el.findtext('descr') or '').strip()
            pem = self._decode_xml_cert_pem(cert_el.findtext('crt') or '')
            cn, identities = self._extract_cert_identities(pem)
            entry = {
                'uuid': uuid_val,
                'refid': refid,
                'descr': descr,
                'cn': cn,
                'identities': identities,
            }
            certs.append(entry)
            if refid:
                tokens_to_cert[refid] = entry
            if uuid_val:
                tokens_to_cert[uuid_val] = entry

        known_tokens = set(tokens_to_cert.keys())
        ref_services: dict[str, set[str]] = {}
        ref_paths: dict[str, list[str]] = {}

        def walk(el, path_parts: tuple[str, ...]):
            for child in el:
                if len(path_parts) == 0 and child.tag in ('cert', 'ca'):
                    continue
                cur_path = path_parts + (child.tag,)
                text = (child.text or '').strip()
                if text and known_tokens:
                    candidates = [t.strip() for t in text.split(',') if t.strip()]
                    for tok in candidates:
                        if tok in known_tokens:
                            canonical = tokens_to_cert[tok]['refid'] or tok
                            ref_paths.setdefault(canonical, []).append('/'.join(cur_path))
                            svc = self._map_xml_path_to_service(cur_path)
                            if svc:
                                ref_services.setdefault(canonical, set()).add(svc)
                walk(child, cur_path)

        walk(root, ())
        return certs, ref_services, ref_paths

    def _search_certs_api(self, base_url: str, auth: tuple[str, str]) -> list[dict]:
        try:
            payload = {"current": 1, "rowCount": 999, "searchPhrase": ""}
            resp = requests.post(f"{base_url}/trust/cert/search", json=payload, auth=auth, verify=False, timeout=10)
            if resp.status_code == 200:
                return resp.json().get('rows', []) or []
        except Exception as e:
            self.logger.warning(f"OPNsense: /trust/cert/search failed: {e}")
        return []

    def _merge_cert_inventory(self, api_rows: list[dict], xml_certs: list[dict], ref_services: dict, ref_paths: dict) -> list[dict]:
        merged_by_key: dict[str, dict] = {}
        for xc in xml_certs:
            key = xc.get('uuid') or xc.get('refid')
            if not key:
                continue
            refid = xc.get('refid', '')
            merged_by_key[key] = {
                'uuid': xc.get('uuid', ''),
                'refid': refid,
                'descr': xc.get('descr', ''),
                'cn': xc.get('cn', ''),
                'identities': set(xc.get('identities') or ()),
                'in_use': bool(ref_paths.get(refid) or ref_services.get(refid)),
                'services': set(ref_services.get(refid) or ()),
                'ref_count': len(ref_paths.get(refid) or ()),
            }

        for row in api_rows:
            row_uuid = str(row.get('uuid') or '').strip()
            row_refid = str(row.get('refid') or '').strip()
            row_descr = str(row.get('descr') or '').strip()
            row_in_use = bool(row.get('in_use'))

            existing = None
            if row_uuid and row_uuid in merged_by_key:
                existing = merged_by_key[row_uuid]
            elif row_refid:
                existing = next((v for v in merged_by_key.values() if v.get('refid') == row_refid), None)

            if existing:
                if row_uuid and not existing.get('uuid'):
                    existing['uuid'] = row_uuid
                if row_refid and not existing.get('refid'):
                    existing['refid'] = row_refid
                if row_descr and not existing.get('descr'):
                    existing['descr'] = row_descr
                if row_in_use:
                    existing['in_use'] = True
            elif row_uuid or row_refid:
                key = row_uuid or row_refid
                merged_by_key[key] = {
                    'uuid': row_uuid,
                    'refid': row_refid,
                    'descr': row_descr,
                    'cn': '',
                    'identities': set(),
                    'in_use': row_in_use,
                    'services': set(ref_services.get(row_refid) or ()),
                    'ref_count': len(ref_paths.get(row_refid) or ()),
                }

        return list(merged_by_key.values())

    def _select_target_cert(self, inventory: list[dict], incoming_cn: str, incoming_ids: set[str]) -> dict | None:
        cfg_uuid = str(self.config.get('cert_uuid') or '').strip()
        cfg_descr = str(self.config.get('cert_descr') or '').strip()

        # 1. Explicit UUID
        if cfg_uuid:
            for c in inventory:
                if c.get('uuid') == cfg_uuid or c.get('refid') == cfg_uuid:
                    return c

        # 2. Explicit description (case-insensitive)
        if cfg_descr:
            target_low = cfg_descr.lower()
            matches = [c for c in inventory if (c.get('descr') or '').lower() == target_low]
            if matches:
                matches.sort(key=lambda x: ('webgui' in x.get('services', set()), x.get('ref_count', 0)), reverse=True)
                return matches[0]

        # 3. Actively referenced cert whose CN/SAN overlaps incoming cert
        if incoming_ids:
            in_use_matches = [
                c for c in inventory
                if c.get('in_use') and (c.get('identities', set()) & incoming_ids)
            ]
            if in_use_matches:
                in_use_matches.sort(
                    key=lambda x: (
                        'webgui' in x.get('services', set()),
                        x.get('ref_count', 0),
                        bool(incoming_cn and x.get('cn') == incoming_cn),
                    ),
                    reverse=True,
                )
                return in_use_matches[0]

            # 4. Existing AutoRenew-* / CertAutomator-* cert matching CN/SAN
            auto_matches = [
                c for c in inventory
                if (c.get('identities', set()) & incoming_ids)
                and any(tok in (c.get('descr') or '') for tok in ('AutoRenew-', 'CertAutomator-'))
            ]
            if auto_matches:
                auto_matches.sort(key=lambda x: x.get('ref_count', 0), reverse=True)
                return auto_matches[0]

        # 5. Not found -> first-time import
        return None

    def _find_stale_duplicate_refs(self, inventory: list[dict], target: dict | None, incoming_cn: str) -> list[str]:
        """Finds stale referenced certs for the exact same CN (or AutoRenew-/CertAutomator- duplicates)."""
        if not incoming_cn:
            return []
        target_refid = target.get('refid') if target else ''
        target_uuid = target.get('uuid') if target else ''
        stale_refids: list[str] = []
        for c in inventory:
            refid = c.get('refid') or ''
            if not refid or refid == target_refid:
                continue
            if target_uuid and c.get('uuid') == target_uuid:
                continue
            if not c.get('in_use') and c.get('ref_count', 0) == 0:
                continue
            descr = c.get('descr') or ''
            same_cn = bool(c.get('cn') and c['cn'] == incoming_cn)
            is_managed_dup = any(tok in descr for tok in ('AutoRenew-', 'CertAutomator-')) and (
                incoming_cn in c.get('identities', set())
            )
            if same_cn or is_managed_dup:
                if _SAFE_ID_RE.fullmatch(refid):
                    stale_refids.append(refid)
        return stale_refids

    def _update_via_rest_set(self, base_url: str, auth: tuple[str, str], target_uuid: str, descr: str, lean_cert: str, lean_key: str) -> tuple[bool, str]:
        """Updates an existing certificate in-place via POST /api/trust/cert/set/<uuid>."""
        if not target_uuid or not _SAFE_ID_RE.fullmatch(target_uuid):
            return False, "Missing or invalid target certificate UUID"

        if not descr:
            try:
                get_resp = requests.get(f"{base_url}/trust/cert/get/{target_uuid}", auth=auth, verify=False, timeout=10)
                if get_resp.status_code == 200:
                    descr = str(get_resp.json().get('cert', {}).get('descr') or '').strip()
            except Exception:
                pass

        payload = {
            "cert": {
                "action": "import",
                "descr": descr or f"CertAutomator-{target_uuid[:8]}",
                "crt_payload": lean_cert,
                "prv_payload": lean_key,
            }
        }
        try:
            resp = requests.post(f"{base_url}/trust/cert/set/{target_uuid}", json=payload, auth=auth, verify=False, timeout=15)
            if resp.status_code == 200:
                result = resp.json()
                if result.get('result') == 'saved':
                    return True, "saved"
                return False, f"OPNsense /set rejected: {result}"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as e:
            return False, str(e)

    def _add_via_rest(self, base_url: str, auth: tuple[str, str], lean_cert: str, lean_key: str, descr: str) -> tuple[bool, str, str]:
        payload = {
            "cert": {
                "action": "import",
                "crt_payload": lean_cert,
                "prv_payload": lean_key,
                "descr": descr,
            }
        }
        try:
            resp = requests.post(f"{base_url}/trust/cert/add", json=payload, auth=auth, verify=False, timeout=15)
            if resp.status_code == 200:
                result = resp.json()
                if result.get('result') == 'saved':
                    return True, str(result.get('uuid') or ''), "saved"
                return False, '', f"OPNsense /add rejected: {result}"
            return False, '', f"HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as e:
            return False, '', str(e)

    def _apply_via_ssh_php(
        self,
        ssh,
        target_refid: str,
        target_uuid: str,
        lean_cert: str,
        lean_key: str,
        descr: str,
        bind_webgui: bool = False,
        old_refids: list[str] | None = None,
    ) -> tuple[bool, dict]:
        """Updates certificate in-place and/or consolidates refs safely via OPNsense PHP config.inc."""
        if target_refid and not _SAFE_ID_RE.fullmatch(target_refid):
            return False, {"message": "Invalid target refid"}
        if target_uuid and not _SAFE_ID_RE.fullmatch(target_uuid):
            return False, {"message": "Invalid target uuid"}
        clean_old = [r for r in (old_refids or []) if _SAFE_ID_RE.fullmatch(r)]

        nonce = uuid_mod.uuid4().hex
        remote_cert = f"/tmp/opn_{nonce}_cert.pem"
        remote_key = f"/tmp/opn_{nonce}_key.pem"
        remote_php = f"/tmp/opn_{nonce}_apply.php"

        local_files = []
        try:
            for content in (lean_cert, lean_key, _PHP_APPLY_SCRIPT):
                fd, lpath = tempfile.mkstemp(prefix='opn_')
                try:
                    os.chmod(lpath, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    f.write(content)
                local_files.append(lpath)

            if not ssh.upload_file(local_files[0], remote_cert):
                return False, {"message": "Failed to upload staged certificate over SSH"}
            if not ssh.upload_file(local_files[1], remote_key):
                return False, {"message": "Failed to upload staged private key over SSH"}
            if not ssh.upload_file(local_files[2], remote_php):
                return False, {"message": "Failed to upload OPNsense PHP helper over SSH"}

            self._run_ssh_cmd(
                ssh,
                f"chmod 600 {shlex.quote(remote_cert)} {shlex.quote(remote_key)} {shlex.quote(remote_php)}",
                log_errors=False,
            )

            php_cmd = " ".join([
                "/usr/local/bin/php",
                shlex.quote(remote_php),
                shlex.quote(target_refid or ''),
                shlex.quote(target_uuid or ''),
                shlex.quote(remote_cert),
                shlex.quote(remote_key),
                shlex.quote(descr or ''),
                shlex.quote('1' if bind_webgui else '0'),
                shlex.quote(','.join(clean_old)),
            ])
            ok, out = self._run_ssh_cmd(ssh, php_cmd)
            if not ok:
                return False, {"message": f"OPNsense PHP apply failed: {out}"}

            if 'CERTAUTO_JSON_START' in out and 'CERTAUTO_JSON_END' in out:
                raw_json = out.split('CERTAUTO_JSON_START', 1)[1].split('CERTAUTO_JSON_END', 1)[0].strip()
                parsed = json.loads(raw_json)
                return bool(parsed.get('success')), parsed
            return False, {"message": f"Unexpected PHP helper output: {out[:200]}"}
        except Exception as e:
            return False, {"message": str(e)}
        finally:
            try:
                self._run_ssh_cmd(
                    ssh,
                    f"rm -f {shlex.quote(remote_cert)} {shlex.quote(remote_key)} {shlex.quote(remote_php)}",
                    log_errors=False,
                )
            except Exception:
                pass
            for lpath in local_files:
                try:
                    if os.path.exists(lpath):
                        os.remove(lpath)
                except OSError:
                    pass

    def _reload_affected_services(self, base_url: str, auth: tuple[str, str], ssh, services: set[str]) -> tuple[list[str], list[str], bool]:
        """
        Reloads all affected OPNsense services.
        Non-WebGUI services run first; 'webgui' ALWAYS runs last.
        Returns (reloaded, failed, webgui_needs_manual).
        """
        reloaded: list[str] = []
        failed: list[str] = []
        webgui_needs_manual = False

        non_gui = sorted(s for s in services if s != 'webgui')
        for svc in non_gui:
            done = False
            if svc in _REST_RECONFIGURE_SERVICES:
                try:
                    resp = requests.post(
                        f"{base_url}/{svc}/service/reconfigure",
                        json={},
                        auth=auth,
                        verify=False,
                        timeout=15,
                    )
                    if 200 <= resp.status_code < 300:
                        self.logger.info(f"OPNsense: Reloaded '{svc}' via REST reconfigure.")
                        reloaded.append(svc)
                        done = True
                except Exception as e:
                    self.logger.warning(f"OPNsense: REST reconfigure for '{svc}' failed: {e}")

            if not done and ssh:
                for cmd in _CONFIGCTL_COMMANDS.get(svc, []):
                    ok, out = self._run_ssh_cmd(ssh, cmd, log_errors=False)
                    if ok:
                        self.logger.info(f"OPNsense: Reloaded '{svc}' via SSH ({cmd}).")
                        reloaded.append(svc)
                        done = True
                        break
                    self.logger.warning(f"OPNsense: '{cmd}' failed: {out}")

            if not done:
                failed.append(svc)

        if 'webgui' in services:
            if ssh:
                try:
                    ok, out = self._run_ssh_cmd(ssh, 'configctl webgui restart', log_errors=False)
                    if ok:
                        self.logger.info("OPNsense: Restarted 'webgui' via SSH (configctl webgui restart).")
                        reloaded.append('webgui')
                    elif any(tok in str(out).lower() for tok in ('closed', 'reset', 'eof', 'broken pipe', 'disconnect')):
                        self.logger.info("OPNsense: WebGUI restart dropped SSH connection (expected); treating as success.")
                        reloaded.append('webgui')
                    else:
                        self.logger.error(f"OPNsense: WebGUI restart failed: {out}")
                        failed.append('webgui')
                except Exception as e:
                    if any(tok in str(e).lower() for tok in ('closed', 'reset', 'eof', 'broken pipe', 'disconnect')):
                        reloaded.append('webgui')
                    else:
                        failed.append('webgui')
            else:
                webgui_needs_manual = True

        return reloaded, failed, webgui_needs_manual

    def renew(self, cert_path: str, key_path: str) -> dict:
        host = self.config.get('host')
        api_key = self.config.get('api_key')
        api_secret = self.config.get('api_secret')

        if not all([host, api_key, api_secret]):
            self.logger.error("Missing required config for OPNsense (host, api_key, api_secret)")
            return {"success": False, "message": "Missing required config for OPNsense (host, api_key, api_secret)"}

        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                cert_content = f.read()
            with open(key_path, 'r', encoding='utf-8') as f:
                key_content = f.read()
        except Exception as e:
            self.logger.error(f"Failed to read certificate files: {e}")
            return {"success": False, "message": f"Failed to read certificate files: {e}"}

        lean_cert = self._extract_leaf_cert(cert_content)
        lean_key = self._extract_private_key(key_content)
        incoming_cn, incoming_ids = self._extract_cert_identities(lean_cert)

        base_url = self._get_base_url(host)
        auth = (api_key, api_secret)
        ssh = self._get_ssh_helper()

        update_mode = str(self.config.get('update_mode') or 'in_place').strip().lower()
        auto_reload = self.config.get('auto_reload_services', True) is not False
        consolidate_refs = self.config.get('auto_consolidate_refs', True) is not False

        # 1. Inspect existing OPNsense certificates & config.xml references
        xml_text = self._fetch_config_xml(base_url, auth, ssh=ssh)
        xml_certs, ref_services, ref_paths = self._parse_config_references(xml_text)
        api_rows = self._search_certs_api(base_url, auth)
        inventory = self._merge_cert_inventory(api_rows, xml_certs, ref_services, ref_paths)

        target = self._select_target_cert(inventory, incoming_cn, incoming_ids)
        target_uuid = target.get('uuid', '') if target else ''
        target_refid = target.get('refid', '') if target else ''
        target_descr = (target.get('descr') if target else '') or str(self.config.get('cert_descr') or '').strip()
        if not target_descr:
            target_descr = f"AutoRenew-{incoming_cn or cert_path[-10:]}"

        stale_refids = self._find_stale_duplicate_refs(inventory, target, incoming_cn) if consolidate_refs else []
        affected_services: set[str] = set(target.get('services', set())) if target else set()
        for old_r in stale_refids:
            affected_services.update(ref_services.get(old_r, set()))

        updated_via = ''
        consolidated_count = 0
        final_uuid = target_uuid
        final_refid = target_refid

        # 2. Apply certificate update
        if update_mode == 'in_place' and target is not None:
            self.logger.info(
                f"OPNsense: Updating certificate in-place (descr='{target_descr}', uuid='{target_uuid}', refid='{target_refid}')..."
            )
            rest_ok, rest_msg = self._update_via_rest_set(base_url, auth, target_uuid, target_descr, lean_cert, lean_key)
            if rest_ok:
                updated_via = 'rest_set'
                # Verify refid was preserved
                if target_refid:
                    after_rows = self._search_certs_api(base_url, auth)
                    after_match = next((r for r in after_rows if str(r.get('uuid') or '') == target_uuid), None)
                    if after_match and after_match.get('refid') and str(after_match['refid']) != target_refid:
                        self.logger.warning("OPNsense: REST /set altered refid; falling back to SSH PHP config.inc...")
                        rest_ok = False
                        rest_msg = "refid changed by REST /set"

            if not rest_ok and ssh:
                self.logger.info(f"OPNsense: REST in-place update unavailable ({rest_msg}); applying via SSH PHP config.inc...")
                php_ok, php_res = self._apply_via_ssh_php(
                    ssh,
                    target_refid,
                    target_uuid,
                    lean_cert,
                    lean_key,
                    target_descr,
                    bind_webgui=False,
                    old_refids=stale_refids,
                )
                if not php_ok:
                    return {"success": False, "message": f"In-place update failed (REST: {rest_msg}; SSH: {php_res.get('message')})"}
                updated_via = 'ssh_php'
                final_refid = php_res.get('refid') or target_refid
                consolidated_count = int(php_res.get('replaced_refs') or 0)
            elif rest_ok and stale_refids and ssh:
                # REST updated cert body in-place; consolidate any stale duplicate refs over SSH
                php_ok, php_res = self._apply_via_ssh_php(
                    ssh,
                    target_refid,
                    target_uuid,
                    lean_cert,
                    lean_key,
                    target_descr,
                    bind_webgui=False,
                    old_refids=stale_refids,
                )
                if php_ok:
                    consolidated_count = int(php_res.get('replaced_refs') or 0)
                    updated_via = 'rest_set+ssh_consolidate'
                else:
                    self.logger.warning(f"OPNsense: Stale reference consolidation failed: {php_res.get('message')}")
            elif not rest_ok:
                return {"success": False, "message": f"OPNsense in-place update failed: {rest_msg}"}
        else:
            # First-time import or explicit add_new mode
            new_descr = target_descr if target is None else f"AutoRenew-{incoming_cn or cert_path[-10:]}"
            self.logger.info(f"OPNsense: Importing new certificate '{new_descr}' via REST /trust/cert/add...")
            add_ok, new_uuid, add_msg = self._add_via_rest(base_url, auth, lean_cert, lean_key, new_descr)
            if not add_ok:
                return {"success": False, "message": f"OPNsense certificate import failed: {add_msg}"}
            final_uuid = new_uuid
            updated_via = 'rest_add'

            # Resolve new refid from search or config.xml
            new_rows = self._search_certs_api(base_url, auth)
            new_match = next((r for r in new_rows if str(r.get('uuid') or '') == new_uuid), None)
            if new_match and new_match.get('refid'):
                final_refid = str(new_match['refid'])
            if not final_refid:
                fresh_xml = self._fetch_config_xml(base_url, auth, ssh=ssh)
                fresh_certs, _, _ = self._parse_config_references(fresh_xml)
                match_xc = next((c for c in fresh_certs if c.get('uuid') == new_uuid), None)
                if match_xc:
                    final_refid = match_xc.get('refid', '')

            old_to_swap = list(stale_refids)
            if target_refid and target_refid != final_refid and _SAFE_ID_RE.fullmatch(target_refid):
                old_to_swap.append(target_refid)

            if ssh and final_refid:
                bind_gui = (target is None) or ('webgui' in affected_services)
                if bind_gui:
                    affected_services.add('webgui')
                php_ok, php_res = self._apply_via_ssh_php(
                    ssh,
                    final_refid,
                    final_uuid,
                    lean_cert,
                    lean_key,
                    new_descr,
                    bind_webgui=bind_gui,
                    old_refids=old_to_swap if consolidate_refs else [],
                )
                if php_ok:
                    consolidated_count = int(php_res.get('replaced_refs') or 0)
                    if php_res.get('webgui_bound'):
                        affected_services.add('webgui')
                    updated_via = 'rest_add+ssh_bind'
                else:
                    self.logger.warning(f"OPNsense: Failed to bind/consolidate new cert over SSH: {php_res.get('message')}")

        # 3. Reload affected services
        reloaded: list[str] = []
        failed_reloads: list[str] = []
        manual_activation = False

        if auto_reload and affected_services:
            reloaded, failed_reloads, manual_activation = self._reload_affected_services(
                base_url, auth, ssh, affected_services
            )
        elif not target and not ssh:
            manual_activation = True

        # 4. Check expired AutoRenew-* / CertAutomator-* certs
        expired_count = len(self._get_expired_certs())

        parts = [f"Certificate renewed via {updated_via}"]
        if final_refid:
            parts.append(f"(refid: {final_refid})")
        msg = " ".join(parts) + "."
        if consolidated_count > 0:
            msg += f" Consolidated {consolidated_count} stale reference(s)."
        if reloaded:
            msg += f" Reloaded: {', '.join(reloaded)}."
        if failed_reloads:
            msg += f" Failed reloads: {', '.join(failed_reloads)}."
        if manual_activation:
            msg += " Configure SSH credentials to auto-restart WebGUI (or activate manually in System > Settings > Administration)."
        if expired_count > 0:
            msg += f" Found {expired_count} expired managed certificate(s)."

        return {
            "success": True,
            "message": msg,
            "uuid": final_uuid,
            "refid": final_refid,
            "mode": update_mode,
            "updated_via": updated_via,
            "reloaded_services": reloaded,
            "failed_reloads": failed_reloads,
            "consolidated_refs": consolidated_count,
            "manual_activation": manual_activation,
            "expired_count": expired_count,
        }

    def check_remote_expiry(self) -> dict:
        from .network_utils import check_ssl_expiry
        host = self._clean_host(self.config.get('host'))
        port = int(self.config.get('https_port') or self.config.get('port') or 443)
        return check_ssl_expiry(host, port=port)

    def cleanup_expired(self) -> dict:
        """Deletes expired AutoRenew- / CertAutomator- certificates."""
        host = self.config.get('host')
        if not host:
            return {"success": False, "message": "No host config"}

        expired_certs = self._get_expired_certs()
        if not expired_certs:
            return {"success": True, "message": "No expired certificates found", "count": 0}

        base_url = self._get_base_url(host)
        auth = (self.config.get('api_key'), self.config.get('api_secret'))

        deleted_count = 0
        errors = []
        for cert in expired_certs:
            cert_uuid = cert['uuid']
            descr = cert.get('descr', 'Unknown')
            try:
                self.logger.info(f"Deleting expired cert: {descr} ({cert_uuid})")
                resp = requests.post(f"{base_url}/trust/cert/del/{cert_uuid}", json={}, auth=auth, verify=False, timeout=10)
                if resp.status_code == 200:
                    res_json = resp.json()
                    if res_json.get('result') == 'deleted':
                        deleted_count += 1
                    else:
                        errors.append(f"Failed to delete {descr}: {res_json}")
                else:
                    errors.append(f"HTTP {resp.status_code} deleting {descr}")
            except Exception as e:
                errors.append(f"Exception deleting {descr}: {e}")

        msg = f"Deleted {deleted_count} expired certificates."
        if errors:
            msg += f" Errors: {'; '.join(errors)}"
        return {"success": True, "message": msg, "count": deleted_count}

    def _get_expired_certs(self):
        host = self.config.get('host')
        api_key = self.config.get('api_key')
        api_secret = self.config.get('api_secret')
        if not all([host, api_key, api_secret]):
            return []

        base_url = self._get_base_url(host)
        auth = (api_key, api_secret)
        try:
            payload = {"current": 1, "rowCount": 999, "searchPhrase": ""}
            resp = requests.post(f"{base_url}/trust/cert/search", json=payload, auth=auth, verify=False, timeout=10)
            if resp.status_code != 200:
                self.logger.error(f"Failed to search certs: {resp.status_code}")
                return []

            rows = resp.json().get('rows', [])
            expired = []
            now = time.time()
            for row in rows:
                descr = row.get('descr', '')
                try:
                    valid_to = float(row.get('valid_to', 0))
                except (TypeError, ValueError):
                    valid_to = 0
                if ('AutoRenew-' in descr or 'CertAutomator-' in descr) and valid_to and valid_to < now:
                    expired.append(row)
            return expired
        except Exception as e:
            self.logger.error(f"Error checking expired certs: {e}")
            return []

    @staticmethod
    def provision_api_key(host, user, password):
        """
        Scrapes OPNsense WebGUI to generate an API key for the user.
        Returns: (api_key, api_secret)
        """
        session = requests.Session()
        session.verify = False
        base_url = f"https://{OPNSenseHandler._clean_host(host)}"

        try:
            resp_init = session.get(base_url, timeout=10)
            csrf_token = resp_init.headers.get('X-CSRFToken') or resp_init.cookies.get('X-CSRFToken')

            headers = {
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            }
            if csrf_token:
                headers['X-CSRFToken'] = csrf_token

            login_data = {
                "usernamefld": user,
                "passwordfld": password,
                "login": "Login",
            }
            login_resp = session.post(base_url + '/', data=login_data, headers=headers, timeout=10)

            if "login" in login_resp.url and "dashboard" not in login_resp.url:
                if "Username" in login_resp.text and "Password" in login_resp.text:
                    raise Exception("Login failed (Invalid Credentials or Form mismatch)")

            if 'X-CSRFToken' in login_resp.headers:
                headers['X-CSRFToken'] = login_resp.headers['X-CSRFToken']
            headers['Content-Type'] = 'application/json'

            user_uuid = None
            search_url = f"{base_url}/api/core/user/searchUser"
            search_payload = {"current": 1, "rowCount": -1, "searchPhrase": user}

            try:
                user_resp = session.post(search_url, json=search_payload, headers=headers, timeout=10)
                if user_resp.status_code == 200:
                    for r in user_resp.json().get('rows', []):
                        if r['name'] == user:
                            user_uuid = r['uuid']
                            break
            except Exception:
                pass

            if not user_uuid:
                leg_resp = session.get(f"{base_url}/system_usermanager.php", timeout=10)
                if leg_resp.status_code == 200:
                    pattern = r'href="system_usermanager\.php\?act=edit&(?:amp;)?userid=([a-fA-F0-9-]+)"[^>]*?>\s*' + re.escape(user) + r'\s*<'
                    match = re.search(pattern, leg_resp.text, re.IGNORECASE)
                    if match:
                        user_uuid = match.group(1)

            if not user_uuid:
                raise Exception(f"User '{user}' not found (tried API and Legacy scraping).")

            key_resp = session.post(f"{base_url}/api/core/user/createApiKey", json={"uuid": user_uuid}, headers=headers, timeout=10)
            if key_resp.status_code == 200:
                content = key_resp.text
            else:
                key_resp = session.get(f"{base_url}/system_usermanager.php?act=newapikey&userid={user_uuid}", timeout=10)
                if key_resp.status_code == 200:
                    content = key_resp.text
                else:
                    raise Exception(f"Failed to create API key via API ({key_resp.status_code}) or Legacy.")

            api_key = None
            api_secret = None
            for line in content.splitlines():
                if line.startswith('key='):
                    api_key = line.split('=', 1)[1].strip()
                if line.startswith('secret='):
                    api_secret = line.split('=', 1)[1].strip()

            if not api_key or not api_secret:
                raise Exception("Failed to parse API key/secret from response. (Are permissions correct?)")

            return api_key, api_secret
        except Exception as e:
            raise Exception(f"OPNsense Provisioning Error: {e}")
