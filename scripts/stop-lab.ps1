$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Deteniendo Laboratorio ===" -ForegroundColor Cyan
docker compose --profile vulnerable --profile secure down
Write-Host "Contenedores detenidos." -ForegroundColor Green
