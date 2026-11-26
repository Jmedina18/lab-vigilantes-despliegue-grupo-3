param(
    [switch]$IncludeDemoProfiles
)

$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Iniciando Laboratorio ===" -ForegroundColor Cyan

if ($IncludeDemoProfiles) {
    docker compose --profile vulnerable --profile secure up -d --build
} else {
    docker compose up -d --build
}

docker compose ps
Write-Host "Presentacion disponible exclusivamente en loopback: http://127.0.0.1:8080" -ForegroundColor Green
