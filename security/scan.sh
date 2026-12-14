#!/usr/bin/env bash
set -euo pipefail
mode=${1:?mode}
mkdir -p reports
chmod 777 reports
printf 'UTC=%s\nURL=%s/%s/actions/runs/%s\nSHA=%s\nMODE=%s\n' "$(date -u +%FT%TZ)" "$GITHUB_SERVER_URL" "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID" "$GITHUB_SHA" "$mode" > reports/run.txt
if [[ ${TARGET:-http://127.0.0.1:8000} != http://127.0.0.1:8000 ]]; then echo 'REJECTED: target outside scope' | tee reports/scope.txt; exit 1; fi
echo 'Authorized target: ephemeral local staging only' > reports/scope.txt
export DB_PASSWORD=$(openssl rand -hex 32) JWT_SECRET=$(openssl rand -hex 32) ADMIN_PASSWORD=$(openssl rand -hex 32)
for s in "$DB_PASSWORD" "$JWT_SECRET" "$ADMIN_PASSWORD"; do echo "::add-mask::$s"; done
trap 'docker compose down -v' EXIT
docker compose up --build -d
for i in {1..60}; do curl -fsS http://127.0.0.1:8000/health && break; sleep 2; done
curl -fsS http://127.0.0.1:8000/health > reports/health.json
TOKEN=$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" http://127.0.0.1:8000/api/login | jq -er .access_token)
jq ' .servers=[{"url":"http://127.0.0.1:8000"}] ' reports/openapi.json > reports/openapi-scan.json
echo "::add-mask::$TOKEN"
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/openapi.json > reports/openapi.json
jq -e '.openapi and .paths' reports/openapi.json >/dev/null
jq ' .servers=[{"url":"http://127.0.0.1:8000"}] ' reports/openapi.json > reports/openapi-scan.json
for path in docs openapi.json api/users; do code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8000/$path"); echo "$path anonymous $code" >> reports/access.txt; [[ $code == 401 || $code == 403 ]]; done
zap=ghcr.io/zaproxy/zaproxy:2.16.1
docker pull "$zap"
docker image inspect "$zap" --format '{{json .RepoDigests}}' > reports/zap-image.txt
docker run --rm "$zap" zap.sh -version > reports/zap-version.txt 2>&1
rc=0
if [[ $mode == passive ]]; then
 docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" "$zap" zap-baseline.py -t http://127.0.0.1:8000 -J web.json -r web.html -I || rc=$?
else
 docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" "$zap" zap-full-scan.py -t http://127.0.0.1:8000 -J web.json -r web.html -I || rc=$?
 # Schema is retrieved with ephemeral admin credentials; scanner requests are anonymous.
 api=0
 docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" "$zap" zap-api-scan.py -t /zap/wrk/openapi-scan.json -f openapi -J api.json -r api.html -I || api=$?
 echo "API exit=$api" >> reports/run.txt
 [[ $api == 0 ]] || rc=1
fi
echo "ZAP exit=$rc" >> reports/run.txt
[[ $rc == 0 ]]
