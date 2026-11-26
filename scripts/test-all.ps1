$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Ejecucion Integral de Pruebas ===" -ForegroundColor Cyan

dotnet restore
dotnet build --no-restore
dotnet test --no-build --logger "console;verbosity=normal"
