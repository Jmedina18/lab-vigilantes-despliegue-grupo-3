param(
    [string]$OutputDir = "artifacts/exports"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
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
