using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Application.Contracts;
using Demo.Contracts;
using Domain.Enums;

namespace Infrastructure.Scenarios.Executors;

public sealed class BurstHttpScenarioExecutor : IDemoScenario
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly int _burstCount;

    public string Id => "rate-limiting";
    public string Name => "Rate Limiting: Ráfaga Real de 6 Solicitudes a /demo/rate-limit";
    public string ModuleId => "MOD-05";

    public BurstHttpScenarioExecutor(IHttpClientFactory httpClientFactory, int burstCount = 6)
    {
        _httpClientFactory = httpClientFactory;
        _burstCount = burstCount;
    }

    public ScenarioCommand GetCommand(SecurityMode mode)
    {
        return new ScenarioCommand(
            DisplayCommand: LabCurlCommands.ExecuteScenario(Id, mode.ToString()),
            ScenarioId: Id,
            Mode: mode.ToString(),
            ExecutorType: nameof(BurstHttpScenarioExecutor),
            IsEditable: false);
    }

    public async Task<ScenarioResult> ExecuteAsync(ScenarioContext context, CancellationToken cancellationToken)
    {
        var isVulnerable = context.Mode == SecurityMode.Vulnerable;
        var clientName = isVulnerable
            ? HttpScenarioExecutor.VulnerableClientName
            : HttpScenarioExecutor.SecureClientName;

        var client = _httpClientFactory.CreateClient(clientName);
        HttpScenarioExecutor.ValidateAllowedTarget(client.BaseAddress);

        var command = GetCommand(context.Mode);
        var sw = Stopwatch.StartNew();
        var statuses = new List<int>(_burstCount);
        var stdout = new StringBuilder();
        stdout.AppendLine($"PS C:\\Vigilantes> {command.DisplayCommand}");
        stdout.AppendLine($"Control Plane: 1 POST recibido; iniciando {_burstCount} GET HTTP reales contra {client.BaseAddress}demo/rate-limit.");
        stdout.AppendLine("La salida siguiente se construye con las respuestas recibidas; no es una respuesta predefinida.");
        stdout.AppendLine();

        string lastBody = string.Empty;
        for (var i = 1; i <= _burstCount; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/demo/rate-limit");
            req.Headers.Add("X-Correlation-ID", context.CorrelationId.ToString("D"));
            req.Headers.Add("X-Lab-Audit-Origin", "ScenarioOrchestrator");

            using var resp = await client.SendAsync(req, cancellationToken);
            var code = (int)resp.StatusCode;
            statuses.Add(code);
            lastBody = await resp.Content.ReadAsStringAsync(cancellationToken);

            var tag = code == 429 ? "429 Too Many Requests [THROTTLED - SEC-RATE-001]" : $"{code} {resp.ReasonPhrase}";
            stdout.AppendLine($"Request #{i} -> HTTP {tag}");
        }

        sw.Stop();
        var elapsedMs = Math.Max(1L, sw.ElapsedMilliseconds);
        var finalStatus = statuses[^1];
        var throttled = statuses.Contains(429);

        stdout.AppendLine();
        stdout.AppendLine($"Summary: {statuses.Count(s => s == 200)}x 200 OK, {statuses.Count(s => s == 429)}x 429 Too Many Requests");
        if (!string.IsNullOrWhiteSpace(lastBody))
        {
            stdout.AppendLine($"Last Payload: {lastBody}");
        }

        var stderr = throttled
            ? "HTTP 429 Too Many Requests activado en la solicitud #6 por FixedWindowLimiter (5 req / 10s)."
            : "ADVERTENCIA: Las 6 solicitudes fueron aceptadas (200 OK) sin control de tasa.";

        var terminalResult = new CommandExecutionResult(
            Command: command.DisplayCommand,
            ExitCode: throttled ? 1 : 0,
            HttpStatus: finalStatus,
            StandardOutput: stdout.ToString().TrimEnd(),
            StandardError: stderr,
            DurationMs: elapsedMs,
            CorrelationId: context.CorrelationId,
            EvidenceType: nameof(EvidenceOriginType.Real));

        var observationJson = JsonSerializer.Serialize(new
        {
            executor = nameof(BurstHttpScenarioExecutor),
            origin = nameof(EvidenceOriginType.Real),
            targetService = clientName,
            path = "/demo/rate-limit",
            requestsSent = _burstCount,
            statuses,
            throttled,
            finalHttpStatus = finalStatus,
            durationMs = elapsedMs,
            correlationId = context.CorrelationId
        });

        var summary = isVulnerable
            ? $"Ráfaga real contra Vulnerable.Api: {statuses.Count(s => s == 200)}/{_burstCount} respuestas 200 OK (sin límite de tasa)."
            : $"Ráfaga real contra Secure.Api: {statuses.Count(s => s == 200)} respuestas 200 OK y respuesta #{_burstCount} bloqueada con HTTP {finalStatus}.";

        return new ScenarioResult(
            ScenarioId: Id,
            Mode: context.Mode,
            Succeeded: true,
            HttpStatusObserved: finalStatus,
            DurationMs: elapsedMs,
            IsSimulated: false,
            TriggeredRuleId: SecurityRuleIds.RateLimitExceededOrMissing,
            Severity: isVulnerable ? SecuritySeverity.High : SecuritySeverity.Medium,
            Summary: summary,
            RawObservationJson: observationJson,
            TerminalResult: terminalResult,
            OriginType: EvidenceOriginType.Real);
    }

    public Task ResetAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
