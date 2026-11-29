param(
    [string]$OutputDir = "artifacts/exports",
    [string]$ControlBaseUrl = "http://127.0.0.1:5080"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
New-Item -ItemType Directory -Force -Path "artifacts/logs" | Out-Null
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")

# 1. Descargar todas las evidencias dinámicas registradas en PostgreSQL como archivos .json individuales en artifacts/exports/
try {
    $liveEvidences = Invoke-RestMethod -Uri "$ControlBaseUrl/api/v1/evidence" -TimeoutSec 5
    foreach ($ev in $liveEvidences) {
        $evFile = Join-Path $OutputDir "$($ev.id).json"
        & curl.exe -s -o $evFile "$ControlBaseUrl/api/v1/evidence/$($ev.id)/download"
        $hash = (Get-FileHash $evFile -Algorithm SHA256).Hash
        Write-Host "Evidencia descargada: $evFile (SHA-256: $hash)" -ForegroundColor Cyan
    }

    # Descargar también la bitácora de auditoría en artifacts/logs/
    $logJsonFile = Join-Path "artifacts/logs" "audit-events-$timestamp.json"
    $logCsvFile  = Join-Path "artifacts/logs" "audit-events-$timestamp.csv"
    & curl.exe -s -o $logJsonFile "$ControlBaseUrl/api/v1/audit/events/download?format=json"
    & curl.exe -s -o $logCsvFile  "$ControlBaseUrl/api/v1/audit/events/download?format=csv"
    Write-Host "Bitácora de auditoría exportada en: $logJsonFile y $logCsvFile" -ForegroundColor Green
} catch {
    Write-Host "Aviso: Control Plane no disponible en $ControlBaseUrl; exportando artefactos locales offline." -ForegroundColor Yellow
}

# 2. Exportar el paquete consolidado de muestras locales en artifacts/exports/
$destFile = Join-Path $OutputDir "evidence-bundle-$timestamp.json"
$samples = Get-ChildItem -Path "evidence/samples/*.json" | ForEach-Object {
    [PSCustomObject]@{
        fileName = $_.Name
        content  = (Get-Content $_.FullName -Raw | ConvertFrom-Json)
    }
}

$bundle = [PSCustomObject]@{
    exportedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
    project       = "VigilantesDelDespliegue"
    sanitized     = $true
    artifacts     = $samples
}

$bundle | ConvertTo-Json -Depth 10 | Set-Content -Path $destFile -Encoding UTF8
Write-Host "Paquete de evidencia sanitizada exportado en: $destFile" -ForegroundColor Green
