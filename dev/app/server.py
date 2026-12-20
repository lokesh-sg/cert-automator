from flask import Flask, request, jsonify, render_template, send_from_directory, session, redirect, url_for
from flask_wtf.csrf import CSRFProtect, generate_csrf
import os
import sys
import hmac
import secrets
import threading
import time
import logging
from logging.handlers import RotatingFileHandler
import json
from .cert_manager import CertManager
from .cert_validator import CertValidator
from .config_manager import ConfigManager

app = Flask(__name__, static_folder='static', template_folder='templates')

# --- Security Configuration ---
# 1. Session & Secret Management
SECRET_ENV = os.getenv('FLASK_SECRET')
if not SECRET_ENV and os.getenv('NODE_ENV') == 'production':
    raise RuntimeError("Security Alert: FLASK_SECRET environment variable MUST be set in production mode.")
if SECRET_ENV:
    app.secret_key = SECRET_ENV
else:
    # Generate a cryptographically strong ephemeral secret instead of a hardcoded fallback
    app.secret_key = secrets.token_hex(32)
    logging.getLogger(__name__).warning(
        "FLASK_SECRET is not set; using an ephemeral random secret key. "
        "Set FLASK_SECRET in your environment for persistent sessions across restarts."
    )


class _RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for authentication endpoints."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 900):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float):
        cutoff = now - self.window_seconds
        entries = [t for t in self._attempts.get(key, []) if t > cutoff]
        if entries:
            self._attempts[key] = entries
        else:
            self._attempts.pop(key, None)
        return entries

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            entries = self._prune(key, now)
            if len(entries) >= self.max_attempts:
                retry_after = max(1, int(self.window_seconds - (now - entries[0])))
                return False, retry_after
            return True, 0

    def record_failure(self, key: str):
        now = time.monotonic()
        with self._lock:
            entries = self._prune(key, now)
            entries.append(now)
            self._attempts[key] = entries

    def reset(self, key: str):
        with self._lock:
            self._attempts.pop(key, None)


_auth_limiter = _RateLimiter(max_attempts=10, window_seconds=900)


def _get_client_ip() -> str:
    return request.remote_addr or 'unknown'


def _get_json_dict():
    """Safely parses a JSON request body ensuring it is a dict."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def _write_auth_file(auth_data: dict):
    """Writes AUTH_FILE and restricts permissions to owner read/write (0600)."""
    with open(AUTH_FILE, 'w') as f:
        json.dump(auth_data, f, indent=2)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


def _verify_password_constant_time(stored_auth: dict, candidate_password: str) -> bool:
    """Verifies candidate_password against in-memory master password (constant-time) or envelope."""
    mem_pw = manager.config_mgr.master_password
    if mem_pw and hmac.compare_digest(candidate_password.encode('utf-8'), mem_pw.encode('utf-8')):
        return True
    if "password_envelope" in stored_auth:
        try:
            decrypted_mvk = manager.config_mgr.crypto.decrypt_envelope(
                stored_auth["password_envelope"], candidate_password
            )
            return bool(decrypted_mvk)
        except Exception:
            return False
    return False

# 2. Strict Session Cookie Hardening
from datetime import timedelta
app.permanent_session_lifetime = timedelta(hours=2)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('USE_HTTPS', 'false').lower() == 'true',
)

# 3. Global CSRF Protection
csrf = CSRFProtect(app)

# 4. Initialize registry globally
app.temp_registry = {} 
# Note: Removed CORS(app) to enforce Same-Origin security. API is accessed from same domain.

# Configuration
def resolve_path(env_key, default_relative, docker_absolute=None):
    """
    Resolves a path with priority:
    1. Environment Variable (Explicit)
    2. Docker Mount Point (if exists & absolute)
    3. Local Relative Path (Default)
    """
    val = os.getenv(env_key)
    if val:
        return os.path.abspath(val)
    
    # Smart Fallback: Check if we are running in a container with standard mounts
    if docker_absolute and os.path.exists(docker_absolute) and os.path.isdir(docker_absolute):
        # Verify write access to be sure
        if os.access(docker_absolute, os.W_OK):
            return docker_absolute
            
    # Default to local relative path for Dev
    return os.path.abspath(default_relative)

CONFIG_PATH = os.path.abspath(os.getenv('CONFIG_PATH', 'config.yaml'))

# Certs: Env -> /certs (Docker) -> certs (Local)
CERT_DIR = resolve_path('CERT_DIR', 'certs', '/certs')

# Backups: Env -> /backup (Docker) -> backups (Local)
# Note: Docker Compose maps ./backup:/backup (Singular)
BACKUP_DIR = resolve_path('BACKUP_DIR', 'backups', '/backup')

_log_env = os.getenv('LOG_FILE')
if _log_env:
    LOG_FILE = os.path.abspath(_log_env)
else:
    # Logs: Docker maps ./logs:/app/logs, so default 'logs' in 'app' works for both if configured that way.
    # But usually LOG_DIR env is set.
    _log_dir = os.path.abspath(os.getenv('LOG_DIR', 'logs'))
    LOG_FILE = os.path.join(_log_dir, "cert_automate.log")

AUTH_FILE = os.path.abspath(os.getenv('AUTH_PATH', 'auth.json'))

def get_version():
    ver = "Dev Mode"
    try:
        v_path = os.path.join(os.path.dirname(__file__), "version.json")
        if os.path.exists(v_path):
             with open(v_path, 'r') as f:
                 ver = json.load(f).get("version", "Dev Mode")
    except: pass
    return ver

def is_auth_configured():
    """Checks if AUTH_FILE exists and contains valid JSON with a username."""
    if not os.path.exists(AUTH_FILE):
        return False
    try:
        with open(AUTH_FILE, 'r') as f:
            content = f.read().strip()
            if not content: return False
            data = json.loads(content)
            return bool(data.get('username'))
    except:
        return False

# Initialize Manager (Starts LOCKED unless env var provided)
# Configure Logger to file and stdout (for Docker logs)
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler = RotatingFileHandler(LOG_FILE, maxBytes=10*1024*1024, backupCount=5)
file_handler.setFormatter(formatter)
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setFormatter(formatter)

root_logger = logging.getLogger()
root_logger.addHandler(file_handler)
root_logger.addHandler(console_handler)
root_logger.setLevel(logging.INFO)

master_password = os.getenv('MASTER_PASSWORD') # Initialize Cert Manager
logger = logging.getLogger(__name__)

app.cert_manager = CertManager(CONFIG_PATH, CERT_DIR, master_password=master_password, backup_dir=BACKUP_DIR)
manager = app.cert_manager
app.validator = CertValidator()
validator = app.validator

# Startup Logs for Path Debugging
logger.info(f"--- PATH CONFIGURATION ---")
logger.info(f"CERT_DIR:   {CERT_DIR}")
logger.info(f"BACKUP_DIR: {BACKUP_DIR}")
logger.info(f"LOG_FILE:   {LOG_FILE}")
logger.info(f"CONFIG:     {CONFIG_PATH}")
logger.info(f"--------------------------")

# Helper to verify auth / envelopes
def unlock_with_secret(provided_password: str = None, provided_recovery_key: str = None):
    if not is_auth_configured():
        return False, "System not set up", False, None
    try:
        with open(AUTH_FILE, 'r') as f:
            auth_data = json.load(f)
            
        mvk = None
        crypto = manager.config_mgr.crypto
        migrated = False
        new_recovery_key = None
        
        if provided_password and "password_envelope" in auth_data:
            try:
                mvk = crypto.decrypt_envelope(auth_data["password_envelope"], provided_password)
            except Exception:
                return False, "Invalid Password", False, None
        elif provided_recovery_key and "recovery_envelope" in auth_data:
            try:
                mvk = crypto.decrypt_envelope(auth_data["recovery_envelope"], provided_recovery_key.strip())
            except Exception:
                return False, "Invalid Recovery Key", False, None
        elif provided_password and not auth_data.get("password_envelope"):
            # Legacy direct password migration
            if manager.unlock(password=provided_password):
                # Perform Auto-Migration to Dual Envelope
                mvk = crypto.generate_mvk()
                new_recovery_key = crypto.generate_recovery_key()
                
                auth_data["password_envelope"] = crypto.encrypt_envelope(mvk, provided_password)
                auth_data["recovery_envelope"] = crypto.encrypt_envelope(mvk, new_recovery_key)
                
                _write_auth_file(auth_data)
                    
                # Re-encrypt config with MVK
                manager.config_mgr.mvk = mvk
                manager.config_mgr.master_password = provided_password
                manager.config_mgr.save_config()
                try:
                    manager.migrate_all_cert_packs_to_mvk()
                except Exception as mig_err:
                    logger.warning(f"Cert pack migration error on legacy upgrade: {mig_err}")
                migrated = True
                
                logger.info("--- MIGRATION NOTICE ---")
                logger.info(f"Auto-migrated legacy vault to Dual-Envelope. Recovery key issued to user via dashboard UI (not logged for security).")
                logger.info("------------------------")
                return True, auth_data.get("username"), migrated, new_recovery_key
            return False, "Invalid Password", False, None

        if mvk:
            if manager.unlock(mvk=mvk):
                manager.config_mgr.master_password = provided_password
                try:
                    manager.migrate_all_cert_packs_to_mvk()
                except Exception as mig_err:
                    logger.warning(f"Cert pack migration error on unlock: {mig_err}")
                return True, auth_data.get("username"), False, None
                
        return False, "Decryption Failed", False, None
    except Exception as e:
        return False, f"Auth Error: {str(e)}", False, None

# Auto-unlock on startup if MASTER_PASSWORD or RECOVERY_KEY environment variable is set
_startup_recovery_key = os.getenv('RECOVERY_KEY')
if (master_password or _startup_recovery_key) and manager.is_locked and is_auth_configured():
    _ok, _msg, _, _ = unlock_with_secret(provided_password=master_password, provided_recovery_key=_startup_recovery_key)
    if _ok:
        logger.info("Vault automatically unlocked on startup via environment variable.")
    else:
        logger.warning(f"Auto-unlock via environment variable failed: {_msg}")

# --- Middleware ---
@app.before_request
def check_auth():
    # Only allow static assets and core login/setup flow without auth
    WHITELIST = ['login', 'setup', 'do_setup', 'do_login', 'do_recover', 'health_check', 'download_temp_file']
    PATH_WHITELIST = ['/login', '/setup', '/setup', '/login']
    
    if request.path in PATH_WHITELIST or request.endpoint in WHITELIST or request.path.startswith('/static/'):
        return

    if not session.get('logged_in'):
        if request.is_json:
            return jsonify({"error": "Unauthorized"}), 401
        return redirect('/login')

@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    if request.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'
    return response


@app.route('/')
def index():
    if not is_auth_configured():
        return redirect('/setup')
        
    if manager.is_locked:
         return redirect('/login')
         
    return render_template('index.html', app_version=get_version())

@app.route('/setup')
def setup_page():
    if is_auth_configured():
         return redirect('/')
    return render_template('setup.html', app_version=get_version())

@app.route('/login')
def login_page():
     if not is_auth_configured():
         return redirect('/setup')
     if not manager.is_locked and session.get('logged_in'):
          return redirect('/')
     return render_template('login.html', app_version=get_version())

@app.route('/setup', methods=['POST'], endpoint='do_setup')
def do_setup():
    if is_auth_configured():
        return jsonify({"success": False, "message": "System is already configured"}), 403

    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({"success": False, "message": "Missing fields"}), 400

    if not isinstance(username, str) or not isinstance(password, str) or len(password) < 8:
        return jsonify({"success": False, "message": "Password must be at least 8 characters long"}), 400
        
    crypto = manager.config_mgr.crypto
    mvk = crypto.generate_mvk()
    recovery_key = crypto.generate_recovery_key()
    
    password_envelope = crypto.encrypt_envelope(mvk, password)
    recovery_envelope = crypto.encrypt_envelope(mvk, recovery_key)
    
    _write_auth_file({
        "username": username,
        "password_envelope": password_envelope,
        "recovery_envelope": recovery_envelope
    })
        
    logger.info("--- SECURITY NOTICE ---")
    logger.info(f"Emergency Recovery Key issued to user via setup UI (not logged for security). Store it safely.")
    logger.info("-----------------------")

    if manager.unlock(mvk=mvk):
        manager.config_mgr.master_password = password
        manager.config_mgr.save_config()
        session.clear()
        session.permanent = True
        session['logged_in'] = True
        session['username'] = username
        return jsonify({"success": True, "reset_token": recovery_key})
    else:
        return jsonify({"success": False, "message": "Failed to initialize vault."}), 500

@app.route('/login', methods=['POST'], endpoint='do_login')
def do_login():
    client_ip = _get_client_ip()
    allowed, retry_after = _auth_limiter.check(client_ip)
    if not allowed:
        resp = jsonify({"success": False, "message": "Too many failed attempts. Please try again later."})
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    username = data.get('username')
    password = data.get('password')
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"success": False, "message": "Invalid credentials"}), 401
    
    if not is_auth_configured():
        return jsonify({"success": False, "message": "System not set up. Please go to /setup"}), 400
        
    with open(AUTH_FILE, 'r') as f:
        stored_auth = json.load(f)

    stored_user = str(stored_auth.get('username', ''))
    user_ok = hmac.compare_digest(username.encode('utf-8'), stored_user.encode('utf-8'))
    if not user_ok:
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Invalid credentials"}), 401

    success, _msg, migrated, recovery_key = unlock_with_secret(provided_password=password)
    if success:
        _auth_limiter.reset(client_ip)
        session.clear()
        session.permanent = True
        session['logged_in'] = True
        session['username'] = stored_user
        response_payload = {"success": True}
        if migrated:
            response_payload["migrated"] = True
            response_payload["recovery_key"] = recovery_key
        return jsonify(response_payload)
    else:
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Invalid credentials"}), 401

@app.route('/api/recover', methods=['POST'], endpoint='do_recover')
def recover_password():
    client_ip = _get_client_ip()
    allowed, retry_after = _auth_limiter.check(client_ip)
    if not allowed:
        resp = jsonify({"success": False, "message": "Too many failed attempts. Please try again later."})
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    recovery_key = data.get('recovery_key')
    new_password = data.get('new_password')
    
    if not recovery_key or not new_password:
        return jsonify({"success": False, "message": "Recovery Key and New Password required"}), 400

    if not isinstance(new_password, str) or len(new_password) < 8:
        return jsonify({"success": False, "message": "Password must be at least 8 characters long"}), 400

    if not is_auth_configured():
        return jsonify({"success": False, "message": "System not set up"}), 400

    with open(AUTH_FILE, 'r') as f:
        auth_data = json.load(f)

    crypto = manager.config_mgr.crypto
    try:
        mvk = crypto.decrypt_envelope(auth_data["recovery_envelope"], str(recovery_key).strip())
    except Exception:
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Invalid Emergency Recovery Key"}), 401

    # Re-wrap MVK with new password
    new_password_envelope = crypto.encrypt_envelope(mvk, new_password)
    auth_data["password_envelope"] = new_password_envelope
    
    _write_auth_file(auth_data)

    # Unlock manager with MVK (All existing configs and keys remain 100% readable!)
    if manager.unlock(mvk=mvk):
        _auth_limiter.reset(client_ip)
        manager.config_mgr.master_password = new_password
        try:
            manager.migrate_all_cert_packs_to_mvk()
        except Exception as mig_err:
            logger.warning(f"Cert pack migration error on recovery: {mig_err}")
        session.clear()
        session.permanent = True
        session['logged_in'] = True
        session['username'] = auth_data.get('username', 'admin')
        return jsonify({"success": True, "message": "Master Password updated. Vault unlocked!"})
    else:
        return jsonify({"success": False, "message": "Vault unlock failed post-recovery"}), 500
        
@app.route('/api/reset', methods=['POST'])
def reset_system():
    client_ip = _get_client_ip()
    allowed, retry_after = _auth_limiter.check(client_ip)
    if not allowed:
        resp = jsonify({"success": False, "message": "Too many failed attempts. Please try again later."})
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    confirm = data.get('confirm_reset')
    password = data.get('password')
    token = data.get('token')
    
    if not confirm:
         return jsonify({"success": False, "message": "Confirmation required"}), 400

    # 1. Verify either Master Password OR Emergency Recovery Key via Dual-Envelope
    authenticated = False
    if password:
        ok, _, _, _ = unlock_with_secret(provided_password=password)
        if ok:
            authenticated = True
    elif token:
        ok, _, _, _ = unlock_with_secret(provided_recovery_key=token)
        if ok:
            authenticated = True
            logging.warning("System reset triggered via Emergency Recovery Key!")
        
    if not authenticated:
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Unauthorized reset. Invalid password or emergency token."}), 401

    _auth_limiter.reset(client_ip)
    try:
        import shutil
        import datetime
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Backup Config
        if os.path.exists(CONFIG_PATH):
            backup_conf = f"{CONFIG_PATH}.reset_backup_{timestamp}"
            shutil.copy2(CONFIG_PATH, backup_conf)
            os.remove(CONFIG_PATH)
            
        # Backup Auth
        if os.path.exists(AUTH_FILE):
             backup_auth = f"{AUTH_FILE}.reset_backup_{timestamp}"
             shutil.copy2(AUTH_FILE, backup_auth)
             os.remove(AUTH_FILE)
        
        # Also clear session
        session.clear()
        
        return jsonify({"success": True, "message": f"System reset. Config backed up to *.reset_backup_{timestamp}"})
    except Exception as e:
         return jsonify({"success": False, "message": f"Reset failed: {str(e)}"}), 500

@app.route('/api/change-password', methods=['POST'])
def change_password():
    if manager.is_locked:
        return jsonify({"success": False, "message": "System is locked"}), 401

    client_ip = _get_client_ip()
    allowed, retry_after = _auth_limiter.check(client_ip)
    if not allowed:
        resp = jsonify({"success": False, "message": "Too many failed attempts. Please try again later."})
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429
        
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    current_password = data.get('current_password')
    new_password = data.get('new_password')
    
    if not current_password or not new_password:
        return jsonify({"success": False, "message": "Missing fields"}), 400

    if not isinstance(new_password, str) or len(new_password) < 8:
        return jsonify({"success": False, "message": "Password must be at least 8 characters long"}), 400
        
    # 1. Verify Current Password (constant-time check against memory or envelope)
    stored_auth = {}
    if os.path.exists(AUTH_FILE):
        try:
            with open(AUTH_FILE, 'r') as f:
                stored_auth = json.load(f)
        except Exception:
            stored_auth = {}

    if not _verify_password_constant_time(stored_auth, str(current_password)):
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Current password incorrect"}), 401

    _auth_limiter.reset(client_ip)
    try:
        # 2. Update password_envelope in AUTH_FILE if Dual-Envelope is active
        if stored_auth:
            mvk = manager.config_mgr.mvk
            if mvk:
                stored_auth["password_envelope"] = manager.config_mgr.crypto.encrypt_envelope(mvk, new_password)
                _write_auth_file(stored_auth)

        # 3. Update Password in Memory & Save Config
        manager.config_mgr.master_password = new_password
        manager.config_mgr.save_config()
        
        return jsonify({"success": True, "message": "Password updated successfully"})
    except Exception as e:
        # Revert on failure to be safe
        manager.config_mgr.master_password = current_password
        return jsonify({"success": False, "message": f"Update failed: {str(e)}"}), 500

@app.route('/api/recovery-key', methods=['POST'])
def manage_recovery_key():
    if manager.is_locked:
        return jsonify({"success": False, "message": "System is locked"}), 401

    client_ip = _get_client_ip()
    allowed, retry_after = _auth_limiter.check(client_ip)
    if not allowed:
        resp = jsonify({"success": False, "message": "Too many failed attempts. Please try again later."})
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429
        
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    action = data.get('action', 'view')  # 'view' or 'regenerate'
    current_password = data.get('current_password')
    
    if not current_password:
        return jsonify({"success": False, "message": "Master password is required for security"}), 400
        
    # Verify master password
    stored_auth = {}
    if os.path.exists(AUTH_FILE):
        try:
            with open(AUTH_FILE, 'r') as f:
                stored_auth = json.load(f)
        except Exception:
            stored_auth = {}

    if not _verify_password_constant_time(stored_auth, str(current_password)):
        _auth_limiter.record_failure(client_ip)
        return jsonify({"success": False, "message": "Invalid password"}), 401

    _auth_limiter.reset(client_ip)
    mvk = manager.config_mgr.mvk
    if not mvk:
        return jsonify({"success": False, "message": "Vault key not loaded"}), 500

    crypto = manager.config_mgr.crypto

    if action == 'regenerate':
        new_recovery_key = crypto.generate_recovery_key()
        new_recovery_envelope = crypto.encrypt_envelope(mvk, new_recovery_key)
        
        with open(AUTH_FILE, 'r') as f:
            auth_data = json.load(f)
        auth_data["recovery_envelope"] = new_recovery_envelope
        _write_auth_file(auth_data)
            
        logger.info("Emergency Recovery Key was regenerated by authenticated user.")
        return jsonify({
            "success": True, 
            "recovery_key": new_recovery_key, 
            "message": "New Emergency Recovery Key generated and saved."
        })
    else:
        return jsonify({"success": False, "message": "Invalid action"}), 400

@app.route('/logout')
def logout():
    session.clear()
    # We don't strictly "lock" the manager here to allow other concurrent sessions if we had them or background tasks,
    # BUT for this single-user app, we probably should LOCK it for security?
    # If we lock it, background scheduled tasks (if any) might fail.
    # Current scope: No background scheduler mentioned. So let's just clear session.
    # Actually user might expect logout to re-lock the vault.
    # manager.config_mgr.is_locked = True
    # Let's NOT lock the server process, just the session.
    return redirect('/login')


@app.route('/api/status', methods=['GET'])
def get_status():
    if manager.is_locked:
        return jsonify({"locked": True})
        
    services = [ConfigManager.mask_secrets(s) for s in manager.config_mgr.get_services()]
    cert_status = manager.check_certificates_status()
    return jsonify({
        "locked": False,
        "certs_ready": cert_status["default_ready"],
        "cert_details": cert_status,
        "services": services,
        "is_unlocked": not manager.is_locked
    })

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy"})

@app.route('/api/renew/all', methods=['POST'])
def renew_all():
    results = manager.renew_all()
    return jsonify(results)

@app.route('/api/renew/<service_name>', methods=['POST'])
def renew_one(service_name):
    result = manager.renew_service(service_name)
    return jsonify(result)

@app.route('/api/check/<service_name>', methods=['POST'])
def check_service(service_name):
    result = manager.check_service_expiry(service_name)
    return jsonify(result)

@app.route('/api/cleanup/<service_name>', methods=['POST'])
def cleanup_service(service_name):
    result = manager.cleanup_service(service_name)
    return jsonify(result)

@app.route('/api/health-check', methods=['POST'])
def trigger_health_check():
    """Manually triggers the daily health check logic."""
    try:
        success = manager.perform_daily_health_check()
        return jsonify({"success": True, "message": "Health check triggered successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route('/api/upload', methods=['POST'])
def upload_certs():
    # Expected: 'cert', 'key', optional 'chain'
    if 'cert' not in request.files or 'key' not in request.files:
        return jsonify({"success": False, "message": "Missing Certificate or Private Key"}), 400
        
    cert_file = request.files['cert']
    key_file = request.files['key']
    
    # Handle chain parts
    chain_data = b""
    
    # Legacy 'chain' field
    if 'chain' in request.files and request.files['chain']:
        chain_data += request.files['chain'].read()
        
    # Discrete Inter/Root
    if 'inter' in request.files and request.files['inter']:
        cd = request.files['inter'].read()
        if cd:
            if chain_data and not chain_data.endswith(b'\n'): chain_data += b'\n'
            chain_data += cd
            
    if 'root' in request.files and request.files['root']:
        cd = request.files['root'].read()
        if cd:
            if chain_data and not chain_data.endswith(b'\n'): chain_data += b'\n'
            chain_data += cd
            
    if not chain_data: chain_data = None
    
    cert_data = cert_file.read()
    key_data = key_file.read()

    # 1. Load Object
    cert_obj = validator.load_cert(cert_data)
    if not cert_obj:
        return jsonify({"success": False, "message": "Invalid Certificate File (PEM format required)"}), 400

    key_obj = validator.load_key(key_data)
    if not key_obj:
         return jsonify({"success": False, "message": "Invalid Private Key File (PEM format required)"}), 400

    # 2. Key Match
    if not validator.validate_key_match(cert_obj, key_obj):
        return jsonify({"success": False, "message": "Private Key does NOT match the Certificate!"}), 400

    # 3. Chain
    full_chain_bytes = validator.combine_chain(cert_data, chain_data)

    # 4. Save (Secured at rest using manager)
    try:
        manager.save_cert_pack('default', full_chain_bytes, validator.normalize_pem(key_data))
    except Exception as e:
        return jsonify({"success": False, "message": f"Failed to save files: {e}"}), 500
    
    # 5. Get Details
    details = validator.get_cert_details(cert_obj)
    
    # Enrich details for UI inspection
    response_data = {
        "success": True, 
        "message": "Certificate Validated & Saved successfully",
        "details": {
            "chain_length": validator.count_chain(full_chain_bytes),
            "key_match": True,  # We validated this above at step 2
            "details": [details] # Wrap in list to match inspect format? Or frontend handles single object?
                                 # Frontend showModal line 1386: if (details.details) ... else ... single
                                 # It handles both structure.
                                 # But wait, line 1357 in JS: showModal(data.details, true);
                                 # inspect endpoint returns: { found: true, chain_length: N, key_match: T, details: [...] }
                                 # Here I am returning "details": details_object.
                                 # So in JS `data.details` is JUST the cert object.
                                 # I should match the structure expected by showModal.
        }
    }
    
    # Re-structuring response to match inspect format expected by showModal
    full_details_package = {
        "chain_length": validator.count_chain(full_chain_bytes),
        "key_match": True,
        # If we have a chain, we might want to return details for ALL certs in chain?
        # For now, let's just return the leaf details as single object or list?
        # validator.get_chain_details(full_chain_bytes) would be better.
        "details": validator.get_chain_details(full_chain_bytes)
    }

    return jsonify({
        "success": True, 
        "message": "Certificate Validated & Saved successfully",
        "details": full_details_package
    })

# --- Certificate Pack Management ---
@app.route('/api/certificates', methods=['GET'])
def list_certificates():
    packs = manager.list_cert_packs()
    return jsonify({"success": True, "packs": packs})

@app.route('/api/certificates/upload', methods=['POST'])
def upload_certificate_pack():
    if 'cert_file' not in request.files or 'key_file' not in request.files:
        return jsonify({"success": False, "message": "Missing certificate or key file"}), 400
        
    cert_file = request.files['cert_file']
    key_file = request.files['key_file']
    # Chain is optional (but recommended) - currently we append to cert_file if provided in UI logic
    # The current validator combines them, let's reuse validator logic if possible or just save raw?
    # Better to validate.
    
    from werkzeug.utils import secure_filename
    pack_name = secure_filename(request.form.get('name'))
    if not pack_name:
        return jsonify({"success": False, "message": "Valid Pack name required"}), 400

    try:
        cert_data = cert_file.read()
        key_data = key_file.read()
        
        # Validation
        cert_obj = validator.load_cert(cert_data)
        key_obj = validator.load_key(key_data)
        
        if not cert_obj or not key_obj:
             return jsonify({"success": False, "message": "Invalid Certificate or Key format"}), 400
             
        if not validator.validate_key_match(cert_obj, key_obj):
             return jsonify({"success": False, "message": "Private Key does not match Certificate"}), 400
             
        # Combine Chain (Leaf + [Inter] + [Root])
        full_chain = cert_data
        
        if 'inter_file' in request.files:
            inter_data = request.files['inter_file'].read()
            if inter_data:
                # Ensure newline separation
                if not full_chain.endswith(b'\n'): full_chain += b'\n'
                full_chain += inter_data
                
        if 'root_file' in request.files:
            root_data = request.files['root_file'].read()
            if root_data:
                # Ensure newline separation
                if not full_chain.endswith(b'\n'): full_chain += b'\n'
                full_chain += root_data
        
        saved_name = manager.save_cert_pack(pack_name, full_chain, key_data)
        return jsonify({"success": True, "message": f"Pack '{saved_name}' saved."})
        
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route('/api/certificates/<name>', methods=['DELETE'])
def delete_certificate_pack(name):
    try:
        if name == 'default':
             return jsonify({"success": False, "message": "Cannot delete default pack"}), 400
             
        if manager.delete_cert_pack(name):
            return jsonify({"success": True, "message": f"Pack '{name}' deleted."})
        else:
            return jsonify({"success": False, "message": "Pack not found"}), 404
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route('/api/cert/inspect', methods=['GET'])
def inspect_cert():
    pack_name = request.args.get('pack')
    
    try:
        # Use manager to check if valid (covers .enc and .pem)
        if not manager.validate_certs(pack_name):
             return jsonify({"found": False, "message": f"No certificates found for pack '{pack_name or 'Default'}'."})

        cert_path, key_path = manager.get_cert_paths(pack_name)
        
        # Read Cert (Always Plain)
        with open(cert_path, 'rb') as f: cert_data = f.read()
        
        # Read Key (Handles both encrypted .enc and plain .pem via manager)
        try:
            key_data = manager.get_private_key_data(pack_name)
        except Exception as e:
            return jsonify({"found": True, "valid": False, "message": f"Failed to decrypt key: {str(e)}"})

        cert_obj = validator.load_cert(cert_data)
        key_obj = validator.load_key(key_data)
        
        if not cert_obj or not key_obj:
             return jsonify({"found": True, "valid": False, "message": "Corrupted or Invalid PEM files"})
             
        match = validator.validate_key_match(cert_obj, key_obj)
        chain_len = validator.count_chain(cert_data)
        
        # Get details for ALL certs in the chain
        chain_details = validator.get_chain_details(cert_data)
        
        return jsonify({
            "found": True,
            "valid": True,
            "key_match": match,
            "chain_length": chain_len,
            "details": chain_details
        })
    except ValueError as e:
        return jsonify({"found": False, "message": str(e)}), 400
    except Exception as e:
        return jsonify({"found": False, "message": str(e)})

@app.route('/api/services/add', methods=['POST'])
def add_service():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        manager.config_mgr.add_service(data)
        return jsonify({"success": True, "message": "Service added successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

@app.route('/api/services/update', methods=['POST'])
def update_service():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        name = data.get('name')
        if not name:
             return jsonify({"success": False, "message": "Service Name is required"}), 400
        
        # Split old_name from data if we are renaming
        original_name = data.get('original_name', name)
        
        # Remove original_name from data to not save it
        if 'original_name' in data:
            del data['original_name']

        manager.config_mgr.update_service(original_name, data)
        return jsonify({"success": True, "message": "Service updated successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

@app.route('/api/services/bulk-update-pack', methods=['POST'])
def bulk_update_services_pack():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        service_names = data.get('service_names', [])
        cert_pack_id = data.get('cert_pack_id')
        
        if not cert_pack_id:
            return jsonify({"success": False, "message": "Certificate Pack ID is required"}), 400
            
        success = manager.config_mgr.bulk_update_services_pack(service_names, cert_pack_id)
        return jsonify({"success": True, "message": f"Updated {len(service_names)} services"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

@app.route('/api/services/delete', methods=['POST'])
def delete_service():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        name = data.get('name')
        manager.config_mgr.delete_service(name)
        return jsonify({"success": True, "message": "Service deleted successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

# --- Certificate Sources Management ---
@app.route('/api/sources', methods=['GET'])
def get_sources():
    if manager.is_locked:
        return jsonify({"success": False, "message": "System is locked"}), 401
    sources = [ConfigManager.mask_secrets(s) for s in manager.config_mgr.get_sources()]
    return jsonify({"success": True, "sources": sources})

@app.route('/api/sources/add', methods=['POST'])
def add_source():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        manager.config_mgr.add_source(data)
        return jsonify({"success": True, "message": "Certificate Source added successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
        
@app.route('/api/sources/update', methods=['POST'])
def update_source():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        source_id = data.get('id')
        if not source_id:
             return jsonify({"success": False, "message": "Source ID is required"}), 400
             
        manager.config_mgr.update_source(source_id, data)
        return jsonify({"success": True, "message": "Certificate Source updated successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

@app.route('/api/sources/delete', methods=['POST'])
def delete_source():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        source_id = data.get('id')
        if not source_id:
             return jsonify({"success": False, "message": "Source ID is required"}), 400
             
        manager.config_mgr.delete_source(source_id)
        return jsonify({"success": True, "message": "Certificate Source deleted successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400

@app.route('/api/sources/pull/<source_id>', methods=['POST'])
def pull_source(source_id):
    result = manager.pull_certificate_from_source(source_id)
    
    # Auto-Sync logic for manual UI triggers
    downstream_count = 0
    if result.get('success') and result.get('changed') and 'pack_name' in result:
        pack_name = result['pack_name']
        services = manager.get_services()
        for svc in services:
            pack = svc.get('cert_pack_id') or svc.get('cert_pack')
            if pack == pack_name and svc.get('enabled', True):
                name = svc.get('name')
                manager.logger.info(f"API Auto-Sync: Pack '{pack_name}' updated. Pushing to '{name}'...")
                manager.renew_service(name)
                downstream_count += 1
        
        if downstream_count > 0:
            result['message'] += f" and automatically pushed to {downstream_count} dependent service(s)!"
            result['downstream_updated'] = downstream_count
            
    return jsonify(result)


@app.route('/api/provision', methods=['POST'])
def provision_credentials():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
        svc_type = data.get('type')
        host = data.get('host')
        user = data.get('user')
        password = data.get('password')
        
        if not all([svc_type, host, user, password]):
            return jsonify({"success": False, "message": "Missing required fields (type, host, user, password)"}), 400
            
        if svc_type == 'proxmox':
            from .proxmox_handler import ProxmoxHandler
            token_id, token_secret, node_name = ProxmoxHandler.provision_token(host, user, password)
            return jsonify({
                "success": True,
                "message": f"Token generated for node '{node_name}'",
                "credentials": {
                    "token_id": token_id,
                    "token_secret": token_secret,
                    "node": node_name
                }
            })
        elif svc_type == 'truenas':
            from .truenas_handler import TrueNASHandler
            api_key = TrueNASHandler.provision_api_key(host, user, password)
            return jsonify({
                "success": True,
                "message": "API Key generated successfully",
                "credentials": {
                    "api_key": api_key
                }
            })
        elif svc_type == 'portainer':
            from .portainer_handler import PortainerHandler
            jwt = PortainerHandler.provision_token(host, user, password)
            return jsonify({
                "success": True, 
                "message": "JWT Token retrieved successfully",
                "credentials": {
                    "access_token": jwt # naming it access_token for generic usage
                }
            })
        elif svc_type == 'opnsense':
            from .opnsense_handler import OPNSenseHandler
            key, secret = OPNSenseHandler.provision_api_key(host, user, password)
            return jsonify({
                "success": True,
                "message": "OPNsense API Key retrieved successfully",
                "credentials": {
                    "api_key": key,
                    "api_secret": secret
                }
            })
        else:
            return jsonify({"success": False, "message": f"Provisioning not supported for type: {svc_type}"}), 400
            
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/types', methods=['GET'])
def get_types():
    try:
        # HANDLERS is imported at top level now (or we will add it)
        # But to be safe let's use the local import if top failed? 
        # No, let's fix top level.
        from .cert_manager import HANDLERS
        
        base_handlers = list(HANDLERS.keys())
        current_types = manager.config_mgr.get_service_types()
        
        return jsonify({
            'success': True,
            'types': current_types,
            'base_handlers': base_handlers
        })
    except Exception as e:
        import traceback
        logging.error(f"API Error /types: {e}\n{traceback.format_exc()}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/types', methods=['POST'])
def add_type():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({'success': False, 'message': 'Invalid JSON payload'}), 400
        name = data.get('name')
        base_handler = data.get('base_handler')
        
        if not name or not base_handler:
            return jsonify({'success': False, 'message': 'Name and base_handler required'}), 400
            
        manager.config_mgr.add_service_type(name, base_handler)
        return jsonify({'success': True, 'message': f"Service type '{name}' added"})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/types', methods=['DELETE'])
def delete_type():
    try:
        data = _get_json_dict()
        if data is None:
            return jsonify({'success': False, 'message': 'Invalid JSON payload'}), 400
        name = data.get('name')
        
        if not name:
            return jsonify({'success': False, 'message': 'Name required'}), 400
            
        manager.config_mgr.remove_service_type(name)
        return jsonify({'success': True, 'message': f"Service type '{name}' deleted"})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 404
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/detect-paths', methods=['POST'])
def detect_paths():
    data = _get_json_dict()
    if data is None:
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400
    svc_type = data.get('type')
    host = data.get('host')
    user = data.get('user')
    password = data.get('password')
    
    if not all([svc_type, host, user, password]):
        return jsonify({"success": False, "message": "Missing required fields"}), 400
        
    try:
        if svc_type == 'portainer':
            from .portainer_handler import PortainerHandler
            result = PortainerHandler.detect_paths(host, user, password)
            return jsonify({"success": True, "paths": result})
        else:
             return jsonify({"success": False, "message": "Detection not supported for this type"}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route('/api/logs', methods=['GET'])
def get_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            lines = f.readlines()
            # Return last 100 lines
            return jsonify({"logs": lines[-100:]})
    return jsonify({"logs": []})

@app.route('/api/download/<token>', defaults={'filename': None}, methods=['GET'])
@app.route('/api/download/<token>/<filename>', methods=['GET'])
def download_temp_file(token, filename):
    import time
    registry = getattr(app, 'temp_registry', {})
    file_info = registry.get(token)
    
    # 1. Token Validation & Expiry (Default 5 mins)
    if not file_info or time.time() > file_info.get('expires', 0):
        if token in registry: del registry[token]
        return jsonify({"success": False, "message": "Invalid or expired token"}), 404
        
    file_path = file_info.get('path')
    if not file_path or not os.path.exists(file_path):
        if token in registry: del registry[token]
        return jsonify({"success": False, "message": "File not found"}), 404
        
    # Security: Strict Path Normalization & Symlink-safe Traversal Check
    file_path = os.path.realpath(file_path)
    # Ensure it's not a directory or sensitive system file
    if not os.path.isfile(file_path):
         return jsonify({"success": False, "message": "Access Denied"}), 403
         
    # Check if download is strictly within /tmp boundary (prevents /tmp2 bypass & symlinks)
    tmp_root = os.path.realpath('/tmp')
    try:
        is_safe = os.path.commonpath([tmp_root, file_path]) == tmp_root
    except ValueError:
        is_safe = False
    if not is_safe:
        root_logger.warning(f"Security: Blocked download attempt outside allowed dirs: {file_path}")
        return jsonify({"success": False, "message": "Security Violation"}), 403
    
    # Auto-expunge token (One-Time-Use)
    del registry[token]
    
    directory = os.path.dirname(file_path)
    filename = os.path.basename(file_path)
    
    # Log size for debugging
    size = os.path.getsize(file_path)
    logging.info(f"Serving file {filename} ({size} bytes)")
    
    return send_from_directory(
        directory, 
        filename, 
        as_attachment=False, 
        mimetype='application/x-pkcs12'
    )


_scheduler_started = False
_scheduler_lock = None

def start_scheduler():
    global _scheduler_started, _scheduler_lock
    import time
    import threading
    import datetime

    if _scheduler_lock is None:
        _scheduler_lock = threading.Lock()

    with _scheduler_lock:
        if _scheduler_started:
            return
        _scheduler_started = True
    
    def run_schedule():
        root_logger.info("Scheduler: Background watchdog thread started. Waiting for vault unlock...")
        # WAIT FOR UNLOCK (System starts locked unless unlocked via UI or MASTER_PASSWORD env)
        while manager.is_locked:
            time.sleep(5) # Check every 5 seconds

        # Delay to ensure UI loads first (User Experience)
        time.sleep(10)

        # RUN ONCE ON STARTUP (After Unlock)
        try:
            root_logger.info("System Unlocked. Running initial Health, Source Pull & Expiry Check...")
            manager.perform_daily_health_check()
        except Exception as e:
            root_logger.error(f"Startup Health Check Failed: {e}")

        while True:
            # Calculate sleep duration until next 12:30 AM
            now = datetime.datetime.now()
            target = now.replace(hour=0, minute=30, second=0, microsecond=0)
            if now >= target:
                target += datetime.timedelta(days=1)
            
            wait_seconds = (target - now).total_seconds()
            root_logger.info(f"Scheduler: Sleeping {wait_seconds:.0f}s until next check at {target}")
            
            time.sleep(wait_seconds)
            
            # Wait if system was reset/locked in the meantime
            while manager.is_locked:
                time.sleep(10)

            # Run Nightly
            try:
                root_logger.info("Scheduler: Running Nightly Health, Source Pull & Expiry Check...")
                manager.perform_daily_health_check()
            except Exception as e:
                root_logger.error(f"Scheduler Task Failed: {e}")

    t = threading.Thread(target=run_schedule, daemon=True, name="CertAutomator-Scheduler")
    t.start()

# Start background scheduler when module is loaded (works for both Gunicorn WSGI and direct execution)
if not os.environ.get("WERKZEUG_RUN_MAIN") == "false":
    start_scheduler()

if __name__ == '__main__':
    app.temp_registry = {}
    app.run(host='0.0.0.0', port=5050, debug=False)
