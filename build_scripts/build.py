import os
import shutil
"""
Build script for CertAutomator.
Handles version bumping, changelog updates, and artifact packaging.
"""
import json
import datetime

VERSION_FILE = "build_scripts/version_info.json"
SOURCE_DIR = "dev/app"
PROD_DIR = "prod/app"
CODE_BACKUP_DIR = "code_backup"

def load_version():
    if os.path.exists(VERSION_FILE):
        with open(VERSION_FILE, 'r') as f:
            return json.load(f)
    return {"major": 1, "minor": 1, "patch": 0, "last_date": "", "daily_build": 0}

def _write_json_fresh(path, data, indent=None):
    """Unlinks before writing and updates mtime so SMB/BuildKit/Git never reuse stale same-size caches."""
    if os.path.exists(path):
        os.remove(path)
    with open(path, 'w') as f:
        if indent is not None:
            json.dump(data, f, indent=indent)
        else:
            json.dump(data, f)
    try:
        os.utime(path, None)
    except OSError:
        pass

def save_version(version):
    _write_json_fresh(VERSION_FILE, version, indent=4)

def increment_build(version):
    today = datetime.datetime.now().strftime("%Y%m%d")
    
    if version.get('last_date') == today:
        version['daily_build'] += 1
    else:
        version['last_date'] = today
        version['daily_build'] = 1
        
    return version

def copy_source(version, source_path, output_dir):
    ver_str = f"v{version['major']}.{version['minor']}.{version.get('patch', 0)}.{version['last_date']}.{version['daily_build']:02d}"
    dest_path = os.path.join(output_dir, f"cert_automate_{ver_str}")
    
    if os.path.exists(dest_path):
        shutil.rmtree(dest_path)
        
    shutil.copytree(source_path, dest_path, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'venv', '.DS_Store'))
    return dest_path

def deploy_to_prod(source_path, prod_path):
    if os.path.exists(prod_path):
        shutil.rmtree(prod_path)
    shutil.copytree(source_path, prod_path, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'venv', '.DS_Store', 'auth.json', 'config.yaml', 'logs'))

def main():
    print("Starting package process...")
    
    # 1. Load and increment version
    version = load_version()
    new_version = increment_build(version)
    save_version(new_version)
    
    ver_str = f"v{new_version['major']}.{new_version['minor']}.{new_version.get('patch', 0)}.{new_version['last_date']}.{new_version['daily_build']:02d}"
    print(f"Build version: {ver_str}")

    # 1.5 Write version.json BEFORE backup and prod copy so snapshots always carry the current version
    app_version_data = {"version": ver_str}
    _write_json_fresh(os.path.join(SOURCE_DIR, "version.json"), app_version_data)
    print(" wrote version.json to dev/app.")

    # 2. Archive to /code_backup (Unzipped)
    os.makedirs(CODE_BACKUP_DIR, exist_ok=True)
    backup_path = copy_source(new_version, SOURCE_DIR, CODE_BACKUP_DIR)
    print(f"Backed up code to: {backup_path}")

    # 3. Deploy to /prod
    deploy_to_prod(SOURCE_DIR, PROD_DIR)
    print(f"Deployed to: {PROD_DIR}")

    # 3.5 Ensure prod/app/version.json has a fresh mtime and exact build string
    _write_json_fresh(os.path.join(PROD_DIR, "version.json"), app_version_data)
    print(" synced version.json to prod/app.")

    # 4. Also copy Dockerfile to prod if not present or updated
    dev_dockerfile = "dev/Dockerfile"
    prod_dockerfile = "prod/Dockerfile"
    if os.path.exists(dev_dockerfile):
        shutil.copy2(dev_dockerfile, prod_dockerfile)
        print("Copied Dockerfile to prod.")
    
    # Copy docker-compose to prod if it doesn't exist, but usually prod config differs
    # We will copy dev template but user needs to edit it
    dev_compose = "dev/docker-compose.yml"
    prod_compose = "prod/docker-compose.yml"
    if not os.path.exists(prod_compose) and os.path.exists(dev_compose):
        shutil.copy2(dev_compose, prod_compose)
        print("Initialized prod/docker-compose.yml (Check configuration!)")

    print("[SUCCESS] Build and Deployment complete.")

if __name__ == "__main__":
    main()
