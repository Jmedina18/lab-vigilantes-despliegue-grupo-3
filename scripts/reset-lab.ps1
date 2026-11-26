param(
    [string]$ApiBaseUrl = "http://127.0.0.1:5100"
)

$ErrorActionPreference = "Stop"
Write-Host "=== VigilantesDelDespliegue :: Reinicio Reproducible del Laboratorio ===" -ForegroundColor Cyan

try {
    $response = Invoke-RestMethod -Uri "$ApiBaseUrl/api/v1/lab/reset" -Method Post -ContentType "application/json" -Body '{"actorId":"operator"}' -TimeoutSec 5
    Write-Host "Estado restaurado via API: $($response.status) (CorrelationId: $($response.correlationId))" -ForegroundColor Green
} catch {
    Write-Host "API no activa en $ApiBaseUrl; el estado local se reiniciara al arrancar." -ForegroundColor Yellow
}
