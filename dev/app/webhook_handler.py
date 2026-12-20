import json
import logging
from urllib.parse import urlparse

import requests

from .base_handler import CertificateHandler


class GenericWebhookHandler(CertificateHandler):
    """Generic HTTP/HTTPS webhook handler for pushing certificates to custom endpoints."""

    def renew(self, cert_path: str, key_path: str, chain_path: str = None) -> dict:
        service_config = self.config
        logger = self.logger

        # 1. Get Config & Validate URL scheme
        url = str(service_config.get('url') or '').strip()
        method = str(service_config.get('method') or 'POST').upper()
        headers_raw = service_config.get('headers', '{}')
        body_template = service_config.get('body_template', '{}')
        verify_ssl = service_config.get('verify_ssl', True)

        if not url:
            return {"success": False, "message": "URL is required for Webhook handler."}

        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            return {"success": False, "message": "Webhook URL must use http:// or https:// with a valid host."}

        if method not in ('POST', 'PUT', 'PATCH'):
            return {"success": False, "message": f"Unsupported webhook HTTP method: {method}"}

        # 2. Load Cert Data
        try:
            with open(cert_path, 'r', encoding='utf-8') as f:
                cert_pem = f.read()
            with open(key_path, 'r', encoding='utf-8') as f:
                key_pem = f.read()
            chain_pem = ""
            if chain_path:
                with open(chain_path, 'r', encoding='utf-8') as f:
                    chain_pem = f.read()
        except Exception as e:
            return {"success": False, "message": f"Failed to read certificate files: {e}"}

        # 3. Prepare Payload & Validate Headers (reject CRLF injection)
        try:
            payload_str = (
                str(body_template)
                .replace('{CERT}', cert_pem)
                .replace('{KEY}', key_pem)
                .replace('{CHAIN}', chain_pem)
            )

            if isinstance(headers_raw, str):
                try:
                    headers = json.loads(headers_raw)
                except Exception:
                    logger.warning("Invalid JSON in headers, using empty dict.")
                    headers = {}
            else:
                headers = headers_raw or {}

            if not isinstance(headers, dict):
                return {"success": False, "message": "Webhook headers must be a JSON object."}

            clean_headers = {}
            for k, v in headers.items():
                ks = str(k)
                vs = str(v)
                if any(ch in ks or ch in vs for ch in ('\r', '\n')):
                    return {"success": False, "message": "Webhook headers must not contain CR/LF characters."}
                clean_headers[ks] = vs

        except Exception as e:
            return {"success": False, "message": f"Template preparation failed: {e}"}

        # 4. Send Request
        try:
            logger.info(f"Sending {method} webhook to {url}")
            response = requests.request(
                method=method,
                url=url,
                headers=clean_headers,
                data=payload_str,
                verify=verify_ssl,
                timeout=30
            )

            if 200 <= response.status_code < 300:
                return {"success": True, "message": f"Webhook successful: {response.status_code}"}
            return {"success": False, "message": f"Webhook failed: {response.status_code} - {response.text[:200]}"}

        except Exception as e:
            return {"success": False, "message": f"Webhook validation error: {e}"}
