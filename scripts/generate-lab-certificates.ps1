param(
    [string]$OutputDirectory = "artifacts/tls",
    [string]$PfxPassword = "SYNTHETIC_TLS_PFX_PASS_FOR_CLASSROOM_ONLY",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$resolvedOutput = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputDirectory))
$requiredFiles = @("ca.crt", "server.crt", "server.key", "server.pfx")
$complete = ($requiredFiles | Where-Object { -not (Test-Path (Join-Path $resolvedOutput $_)) }).Count -eq 0

if ($complete -and -not $Force) {
    Write-Host "Certificados TLS ya disponibles en $resolvedOutput" -ForegroundColor Green
    exit 0
}

New-Item -ItemType Directory -Force -Path $resolvedOutput | Out-Null
dotnet run --project tools/LabCertificateGenerator/LabCertificateGenerator.csproj --configuration Release -- $resolvedOutput $PfxPassword
if ($LASTEXITCODE -ne 0) {
    throw "No fue posible generar la CA y el certificado TLS del laboratorio."
}

Write-Host "CA local autofirmada y certificado de servidor generados correctamente." -ForegroundColor Green
