#!/usr/bin/env bash
set -uo pipefail
mkdir -p reports
chmod 777 reports
rc=0
# Scan tracked source only, not runtime credentials.
docker run --rm -v "$PWD:/src:ro" -v "$PWD/reports:/out" ghcr.io/gitleaks/gitleaks:v8.24.2 dir /src --redact --report-format json --report-path /out/secrets.json --exit-code 1 || rc=1
docker run --rm ghcr.io/gitleaks/gitleaks:v8.24.2 version > reports/gitleaks-version.txt || rc=1
python -m venv /tmp/sg-security-venv || exit 1
source /tmp/sg-security-venv/bin/activate
python -m pip install --disable-pip-version-check bandit==1.8.3 pip-audit==2.8.0 > reports/install.txt 2>&1 || exit 1
bandit --version > reports/bandit-version.txt
pip-audit --version > reports/pip-audit-version.txt
bandit -r app -ll -f json -o reports/sast.json || rc=1
pip-audit -r requirements.txt -f json -o reports/dependencies.json || rc=1
exit "$rc"
