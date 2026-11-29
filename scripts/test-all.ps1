param(
    [switch]$Restore,
    [switch]$Build
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$runId = Get-Date -Format "yyyyMMdd-HHmmss"
$resultsDirectory = Join-Path $repoRoot "TestResults\$runId"

$suites = @(
    @{ Name = "Domain.Tests"; Project = "tests/Domain.Tests/Domain.Tests.csproj"; Purpose = "Ciclo de vida, SHA-256, alertas y reglas del checklist" },
    @{ Name = "Application.Tests"; Project = "tests/Application.Tests/Application.Tests.csproj"; Purpose = "Redaccion de datos, reglas deterministas e integridad de auditoria" },
    @{ Name = "Architecture.Tests"; Project = "tests/Architecture.Tests/Architecture.Tests.csproj"; Purpose = "Dependencias permitidas entre capas y aislamiento Control/Demo Plane" },
    @{ Name = "Integration.Tests"; Project = "tests/Integration.Tests/Integration.Tests.csproj"; Purpose = "API, auditoria, alertas y escenarios Vulnerable/Secure reales o reproducibles" },
    @{ Name = "EndToEnd.Tests"; Project = "tests/EndToEnd.Tests/EndToEnd.Tests.csproj"; Purpose = "Flujo Web/API y validacion de artefactos DevSecOps" }
)

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command,
        [Parameter(Mandatory = $true)]
        [string]$FailureMessage
    )

    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage (ExitCode=$LASTEXITCODE)"
    }
}

Write-Host "=== VigilantesDelDespliegue :: Ejecucion Integral de Pruebas ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $resultsDirectory -Force | Out-Null

Push-Location $repoRoot
try {
    if ($Restore) {
        Invoke-CheckedCommand -FailureMessage "Fallo dotnet restore" -Command { dotnet restore }
    }
    else {
        Write-Host "Restore omitido: se usara la cache local existente. Use -Restore solo para preparar paquetes." -ForegroundColor DarkGray
    }

    if ($Build -or $Restore) {
        Invoke-CheckedCommand -FailureMessage "Fallo dotnet build" -Command { dotnet build --no-restore }
    }
    else {
        Write-Host "Build omitido para operacion offline: se usaran los binarios existentes. Use -Build para recompilar." -ForegroundColor DarkGray
    }

    $testExitCode = 0
    foreach ($suite in $suites) {
        Write-Host "`n=== $($suite.Name) :: $($suite.Purpose) ===" -ForegroundColor Yellow
        dotnet test $suite.Project `
            --no-build `
            --no-restore `
            --logger "console;verbosity=normal" `
            --logger "trx;LogFileName=$($suite.Name).trx" `
            --results-directory $resultsDirectory

        if ($LASTEXITCODE -ne 0) {
            $testExitCode = $LASTEXITCODE
        }
    }

    Write-Host "`n=== RESUMEN FINAL: PRUEBAS REALIZADAS ===" -ForegroundColor Cyan
    $totalPassed = 0
    $totalFailed = 0
    $totalSkipped = 0

    foreach ($suite in $suites) {
        $trxPath = Join-Path $resultsDirectory "$($suite.Name).trx"
        if (-not (Test-Path -LiteralPath $trxPath)) {
            Write-Host "[SIN REPORTE] $($suite.Name)" -ForegroundColor Red
            $totalFailed++
            continue
        }

        [xml]$trx = Get-Content -LiteralPath $trxPath -Raw
        $results = @($trx.SelectNodes("//*[local-name()='UnitTestResult']"))
        $passed = @($results | Where-Object { $_.outcome -eq "Passed" }).Count
        $failed = @($results | Where-Object { $_.outcome -eq "Failed" }).Count
        $skipped = @($results | Where-Object { $_.outcome -notin @("Passed", "Failed") }).Count

        $totalPassed += $passed
        $totalFailed += $failed
        $totalSkipped += $skipped

        Write-Host "`n$($suite.Name) - $($suite.Purpose)" -ForegroundColor White
        Write-Host "Resultado: $passed PASS | $failed FAIL | $skipped OMITIDAS"
        foreach ($result in ($results | Sort-Object testName)) {
            $color = if ($result.outcome -eq "Passed") { "Green" } elseif ($result.outcome -eq "Failed") { "Red" } else { "DarkYellow" }
            Write-Host "  [$($result.outcome.ToUpperInvariant())] $($result.testName)" -ForegroundColor $color
        }
    }

    Write-Host "`nTOTAL: $totalPassed PASS | $totalFailed FAIL | $totalSkipped OMITIDAS" -ForegroundColor Cyan
    Write-Host "Reportes TRX: $resultsDirectory"

    if ($testExitCode -ne 0 -or $totalFailed -ne 0) {
        exit 1
    }
}
finally {
    Pop-Location
}
