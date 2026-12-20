# Release Process

**Author**: Lokesh G  
**Updated**: 2026-12-20

Follow this checklist to ship a new version of CertAutomator safely.

## 1. Prepare & Build
- [ ] **Sanitize**: Ensure `dev/app` is clean and tests pass (`py_compile`, unit tests, dependency CVE check).
- [ ] **Changelog**: Update `dev/CHANGELOG.md` and sync `cp dev/CHANGELOG.md documentation/changelog.md`.
- [ ] **Version & Build**: Update `base_version` in `build_scripts/version_info.json` (if bumping major/minor/patch) and run:
  ```bash
  python3 build_scripts/build.py
  ```
  This automatically increments the daily build number (`vX.Y.Z.YYYYMMDD.BB`), generates `dev/app/version.json`, syncs `prod/app/`, updates `prod/Dockerfile`, and archives a snapshot into `code_backup/`.

## 2. Git Release
Stage only tracked source/documentation files (never use `git add -f` or stage secrets/backups):

```bash
git add build_scripts/version_info.json dev/CHANGELOG.md dev/Dockerfile dev/app/ \
  documentation/ prod/Dockerfile README.md
git diff --cached --stat
git commit -m "Release vX.Y.Z (Build YYYYMMDD.BB): Description"
git tag vX.Y.Z.YYYYMMDD.BB
git tag -f vX.Y.Z
git push origin main
git push origin vX.Y.Z.YYYYMMDD.BB
git push origin --force refs/tags/vX.Y.Z
```

## 3. Docker Release
Build and push the multi-arch image (`linux/amd64,linux/arm64`) to Docker Hub:

```bash
# Setup Builder (Once)
docker buildx create --name cert-builder --use

# Build & Push Multi-Arch
docker buildx build --builder cert-builder \
  --platform linux/amd64,linux/arm64 \
  -t lokeshsg/cert-automator:vX.Y.Z \
  -t lokeshsg/cert-automator:vX.Y.Z.YYYYMMDD.BB \
  -t lokeshsg/cert-automator:latest \
  -f dev/Dockerfile dev/ --push
```

## 4. Releases Page, Docker Hub Overview & Wiki
- [ ] Update the GitHub Release notes for tag `vX.Y.Z` (title + changelog highlights).
- [ ] Update the Docker Hub General Overview from `documentation/deployment/README_DOCKERHUB.md` (if changed).
- [ ] Update the **[GitHub Wiki](https://github.com/lokesh-sg/cert-automator/wiki)** if features, endpoints, or configuration options changed.
