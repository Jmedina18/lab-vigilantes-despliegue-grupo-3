param(
    [ValidateSet("Docker", "Local")]
    [string]$Mode = "Docker"
)

$ErrorActionPreference = "Stop"
$controlBase = if ($Mode -eq "Docker") { "http://127.0.0.1:5080" } else { "http://127.0.0.1:5100" }

$createdText = (& curl.exe -sS -X POST "$controlBase/api/v1/cloud/backups" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "No fue posible crear el respaldo logico: $createdText"
}

$created = $createdText | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace($created.id)) {
    throw "La respuesta no contiene un identificador de respaldo: $createdText"
}

$verifiedText = (& curl.exe -sS -X POST "$controlBase/api/v1/cloud/backups/$($created.id)/verify" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "No fue posible verificar el respaldo: $verifiedText"
}

$verified = $verifiedText | ConvertFrom-Json
if (-not ($verified.fileExists -and $verified.hashValid -and $verified.jsonValid -and $verified.restoreTestPassed)) {
    throw "El respaldo no superó integridad y simulacro de restauración: $verifiedText"
}

Write-Host "Respaldo creado en el servidor cloud simulado: $($created.id)" -ForegroundColor Green
Write-Host "SHA-256: $($created.sha256)" -ForegroundColor Cyan
Write-Host "Simulacro de restauracion: PASS" -ForegroundColor Green
Write-Host "Archivo: $($created.fileName)" -ForegroundColor Cyan
if ($Mode -eq "Docker") {
    Write-Host "Almacenamiento esperado: volumen Docker cloud_backup_storage, montado en /app/data/backups." -ForegroundColor DarkGray
} else {
    Write-Host "Almacenamiento local esperado: labs/CloudEmulator.Api/bin/<Configuracion>/net10.0/artifacts/backups/." -ForegroundColor DarkGray
}
Write-Host "Metadata disponible en: $controlBase/api/v1/cloud/backups" -ForegroundColor DarkGray
