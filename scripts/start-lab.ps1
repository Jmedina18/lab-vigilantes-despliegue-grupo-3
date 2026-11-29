param(
    [switch]$IncludeDemoProfiles
)

$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Iniciando Laboratorio en Docker Compose ===" -ForegroundColor Cyan

./scripts/generate-lab-certificates.ps1

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Archivo .env generado automaticamente a partir de .env.example" -ForegroundColor Yellow
}

if ($IncludeDemoProfiles) {
    Write-Host "IncludeDemoProfiles se conserva por compatibilidad; ambos entornos ya se inician siempre." -ForegroundColor DarkGray
}
docker compose up -d --build

docker compose ps
Write-Host "Presentacion HTTP local:  http://127.0.0.1:5080" -ForegroundColor Green
Write-Host "Presentacion HTTPS/TLS: https://localhost:5443" -ForegroundColor Green
Write-Host "Validar CA: curl.exe --cacert artifacts/tls/ca.crt https://localhost:5443/health/live" -ForegroundColor Cyan
