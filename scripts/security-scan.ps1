$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Escaneo DevSecOps (.NET 10 NuGet Audit & Secret Check) ===" -ForegroundColor Cyan

Write-Host "[1/3] Ejecutando NuGet Audit nativo de .NET 10..." -ForegroundColor Yellow
dotnet package list --vulnerable --include-transitive

Write-Host "[2/3] Validando configuracion de aislamiento en Docker Compose..." -ForegroundColor Yellow
docker compose --profile vulnerable --profile secure config --quiet
Write-Host "docker compose config: VALID" -ForegroundColor Green

Write-Host "[3/3] Verificando ausencia de claves reales de Stripe (sk_live_) en codigo fuente..." -ForegroundColor Yellow
$liveSecrets = Get-ChildItem -Path src,labs,tests,docs,features -Recurse -File |
    Select-String -Pattern "sk_live_[A-Za-z0-9]+"
if ($liveSecrets) {
    throw "ERROR CRITICO: Se detecto un patron de clave real sk_live_."
}
Write-Host "Escaneo de secretos: PASS (Cero credenciales reales detectadas)." -ForegroundColor Green
