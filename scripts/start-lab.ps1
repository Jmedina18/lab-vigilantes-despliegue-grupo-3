param(
    [switch]$IncludeDemoProfiles
)

$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Iniciando Laboratorio en Docker Compose ===" -ForegroundColor Cyan

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Archivo .env generado automaticamente a partir de .env.example" -ForegroundColor Yellow
}

if ($IncludeDemoProfiles) {
    docker compose --profile vulnerable --profile secure up -d --build
} else {
    docker compose up -d --build
}

docker compose ps
Write-Host "Presentacion disponible exclusivamente en loopback: http://127.0.0.1:8080" -ForegroundColor Green
