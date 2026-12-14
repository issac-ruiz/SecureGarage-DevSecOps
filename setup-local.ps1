if (Test-Path .env) { Write-Host '.env already exists'; exit }
function New-Secret { $b=New-Object byte[] 32; $r=[System.Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b); $r.Dispose(); return ([BitConverter]::ToString($b)).Replace('-','').ToLower() }
@("DB_PASSWORD=$(New-Secret)","JWT_SECRET=$(New-Secret)","ADMIN_PASSWORD=$(New-Secret)") | Set-Content -Encoding ASCII .env
Write-Host 'Local credentials generated in .env. Do not commit or share this file.'
