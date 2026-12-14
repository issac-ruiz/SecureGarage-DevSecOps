$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$resolved = docker run --rm python:3.12-slim python -c "import subprocess,sys; subprocess.check_call([sys.executable,'-m','pip','install','--quiet','--upgrade','fastapi','uvicorn','psycopg[binary]','PyJWT','argon2-cffi'],stdout=sys.stderr); subprocess.check_call([sys.executable,'-m','pip','freeze'])"
if ($LASTEXITCODE -ne 0 -or -not ($resolved -match '^fastapi==') -or -not ($resolved -match '^starlette==')) { throw 'No se pudieron resolver las dependencias' }
$resolved | Set-Content -Encoding ASCII requirements.txt
Write-Host 'Dependencias resueltas y fijadas. El pipeline verificara vulnerabilidades.'
