$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Bootstrap & Environment Verification ===" -ForegroundColor Cyan

dotnet --version
git --version
docker --version
docker compose version

Write-Host "Restaurando paquetes NuGet (.NET 10.0.404)..." -ForegroundColor Yellow
dotnet restore
dotnet build --no-restore
Write-Host "Entorno verificado y compilado exitosamente." -ForegroundColor Green
