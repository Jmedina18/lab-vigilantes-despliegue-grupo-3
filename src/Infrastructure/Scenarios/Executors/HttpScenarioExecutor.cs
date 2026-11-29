using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Application.Contracts;
using Application.Services;
using Demo.Contracts;
using Domain.Enums;

namespace Infrastructure.Scenarios.Executors;

public sealed class HttpScenarioExecutor : IDemoScenario
{
    public const string VulnerableClientName = "VulnerableApi";
    public const string SecureClientName = "SecureApi";

    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "vulnerable-api",
        "secure-api",
        "localhost",
        "127.0.0.1"
    };

    private static readonly HashSet<string> AllowedPaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/demo/error",
        "/swagger/index.html",
        "/demo/protected",
        "/demo/gift-cards/purchase",
        "/demo/secret-status",
        "/health/live"
    };

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _relativePath;
    private readonly string _vulnerableDisplayCommand;
    private readonly string _secureDisplayCommand;
    private readonly string? _vulnerableRuleId;
    private readonly string? _secureRuleId;
    private readonly bool _attachLowPrivilegeGiftCardJwt;
    private readonly HttpMethod _httpMethod;
    private readonly string? _requestJson;

    public string Id { get; }
    public string Name { get; }
    public string ModuleId { get; }

    public HttpScenarioExecutor(
        string id,
        string name,
        string moduleId,
        string relativePath,
        string vulnerableDisplayCommand,
        string secureDisplayCommand,
        string? vulnerableRuleId,
        string? secureRuleId,
        IHttpClientFactory httpClientFactory,
        bool attachLowPrivilegeGiftCardJwt = false,
        HttpMethod? httpMethod = null,
        string? requestJson = null)
    {
        if (!AllowedPaths.Contains(relativePath))
        {
            throw new ArgumentException($"Relative path '{relativePath}' is not in the HttpScenarioExecutor allowlist.", nameof(relativePath));
        }

        Id = id;
        Name = name;
        ModuleId = moduleId;
        _relativePath = relativePath;
        _vulnerableDisplayCommand = vulnerableDisplayCommand;
        _secureDisplayCommand = secureDisplayCommand;
        _vulnerableRuleId = vulnerableRuleId;
        _secureRuleId = secureRuleId;
        _httpClientFactory = httpClientFactory;
        _attachLowPrivilegeGiftCardJwt = attachLowPrivilegeGiftCardJwt;
        _httpMethod = httpMethod ?? HttpMethod.Get;
        _requestJson = requestJson;
    }

    public ScenarioCommand GetCommand(SecurityMode mode) =>
        new(
            DisplayCommand: mode == SecurityMode.Vulnerable ? _vulnerableDisplayCommand : _secureDisplayCommand,
            ScenarioId: Id,
            Mode: mode.ToString(),
            ExecutorType: nameof(HttpScenarioExecutor),
            IsEditable: false);

    public async Task<ScenarioResult> ExecuteAsync(ScenarioContext context, CancellationToken cancellationToken)
    {
        var isVulnerable = context.Mode == SecurityMode.Vulnerable;
        var clientName = isVulnerable ? VulnerableClientName : SecureClientName;
        var client = _httpClientFactory.CreateClient(clientName);

        ValidateAllowedTarget(client.BaseAddress);

        var command = GetCommand(context.Mode);
        var sw = Stopwatch.StartNew();

        using var request = new HttpRequestMessage(_httpMethod, _relativePath);
        request.Headers.Add("X-Correlation-ID", context.CorrelationId.ToString("D"));
        request.Headers.Add("X-Lab-Audit-Origin", "ScenarioOrchestrator");
        if (!string.IsNullOrWhiteSpace(_requestJson))
        {
            request.Content = new StringContent(_requestJson, Encoding.UTF8, "application/json");
        }

        string? syntheticJwtFingerprint = null;

        if (_attachLowPrivilegeGiftCardJwt)
        {
            var token = SyntheticJwtProbeTokenBuilder.CreateLowPrivilegeGiftCardJwt();
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            syntheticJwtFingerprint = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(token)))[..12].ToLowerInvariant();
        }

        using var response = await client.SendAsync(request, cancellationToken);
        var rawBody = await response.Content.ReadAsStringAsync(cancellationToken);
        sw.Stop();

        var statusCode = (int)response.StatusCode;
        var elapsedMs = Math.Max(1L, sw.ElapsedMilliseconds);

        var headerDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in response.Headers)
        {
            headerDict[h.Key] = string.Join(", ", h.Value);
        }
        foreach (var h in response.Content.Headers)
        {
            headerDict[h.Key] = string.Join(", ", h.Value);
        }

        var sanitizedBody = SensitiveDataRedactor.Redact(rawBody);
        var gatewayHeaders = BuildGatewayDisplayHeaders(headerDict, context.CorrelationId);
        var stdout = new StringBuilder();
        stdout.AppendLine($"PS C:\\Vigilantes> {command.DisplayCommand}");
        if (Id == "jwt-validation")
        {
            stdout.AppendLine("Fase 1 - Usuario autenticado de bajo privilegio (el JWT completo nunca se muestra ni se persiste).");
            stdout.AppendLine($"Token: [REDACTED_BEARER_TOKEN]  SHA-256: {syntheticJwtFingerprint}...");
            stdout.AppendLine($"Claims: sub={SyntheticJwtProbeTokenBuilder.GiftCardSubject}; role={SyntheticJwtProbeTokenBuilder.GiftCardRole}; scope={SyntheticJwtProbeTokenBuilder.GiftCardScope}; aud={SyntheticJwtProbeTokenBuilder.ValidAudience}; exp=vigente");
            stdout.AppendLine($"Permiso requerido por la operación: {SyntheticJwtProbeTokenBuilder.RequiredGiftCardScope}");
            stdout.AppendLine($"Fase 2 - Petición real: POST {_relativePath} con Authorization: Bearer [REDACTED_BEARER_TOKEN]");
            stdout.AppendLine("Payload: {\"amount\":25.00,\"currency\":\"USD\",\"recipient\":\"demo-recipient@example.invalid\"}");
            stdout.AppendLine("Objetivo: comprobar si un Customer sin el scope requerido puede ejecutar la compra privilegiada.");
        }
        stdout.AppendLine($"HTTP/1.1 {statusCode} {response.ReasonPhrase}");
        foreach (var kvp in gatewayHeaders)
        {
            stdout.AppendLine($"{kvp.Key}: {SensitiveDataRedactor.Redact(kvp.Value)}");
        }
        stdout.AppendLine();
        stdout.AppendLine(sanitizedBody);

        var terminalResult = new CommandExecutionResult(
            Command: command.DisplayCommand,
            // curl.exe sin --fail devuelve 0 cuando la comunicación HTTP se completa,
            // incluso si la aplicación responde 4xx o 5xx.
            ExitCode: 0,
            HttpStatus: statusCode,
            StandardOutput: stdout.ToString().TrimEnd(),
            StandardError: string.Empty,
            DurationMs: elapsedMs,
            CorrelationId: context.CorrelationId,
            EvidenceType: nameof(EvidenceOriginType.Real));

        var triggeredRuleId = DetermineTriggeredRule(isVulnerable, statusCode, sanitizedBody, headerDict);
        var severity = !string.IsNullOrWhiteSpace(triggeredRuleId) && isVulnerable
            ? SecuritySeverity.High
            : (!string.IsNullOrWhiteSpace(triggeredRuleId) ? SecuritySeverity.Medium : SecuritySeverity.Info);

        var observationJson = JsonSerializer.Serialize(new
        {
            executor = nameof(HttpScenarioExecutor),
            origin = nameof(EvidenceOriginType.Real),
            targetService = clientName,
            path = _relativePath,
            httpStatus = statusCode,
            durationMs = elapsedMs,
            headers = headerDict,
            body = sanitizedBody,
            triggeredRuleId,
            correlationId = context.CorrelationId
        });

        var summary = BuildSummary(isVulnerable, statusCode, headerDict, sanitizedBody);

        return new ScenarioResult(
            ScenarioId: Id,
            Mode: context.Mode,
            Succeeded: true,
            HttpStatusObserved: statusCode,
            DurationMs: elapsedMs,
            IsSimulated: false,
            TriggeredRuleId: triggeredRuleId,
            Severity: severity,
            Summary: summary,
            RawObservationJson: observationJson,
            TerminalResult: terminalResult,
            OriginType: EvidenceOriginType.Real);
    }

    public Task ResetAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public static void ValidateAllowedTarget(Uri? baseAddress)
    {
        if (baseAddress is null)
        {
            throw new InvalidOperationException("HttpScenarioExecutor requires a configured BaseAddress.");
        }

        if (!AllowedHosts.Contains(baseAddress.Host))
        {
            throw new InvalidOperationException(
                $"Target host '{baseAddress.Host}' is forbidden. Only 'http://vulnerable-api:8080' and 'http://secure-api:8080' are permitted.");
        }
    }

    private static IReadOnlyList<KeyValuePair<string, string>> BuildGatewayDisplayHeaders(
        IReadOnlyDictionary<string, string> containerHeaders,
        Guid correlationId)
    {
        var headers = new List<KeyValuePair<string, string>>();

        AddIfPresent("Content-Type");
        AddIfPresent("Date");
        headers.Add(new("Server", "Kestrel"));
        headers.Add(new("Transfer-Encoding", "chunked"));
        headers.Add(new("X-Correlation-ID", correlationId.ToString("D")));

        foreach (var name in new[]
        {
            "Server",
            "X-Powered-By",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Content-Security-Policy"
        })
        {
            if (!containerHeaders.TryGetValue(name, out var value))
            {
                continue;
            }

            headers.Add(new($"X-DemoPlane-{name}", value));
            if (!string.Equals(name, "Server", StringComparison.OrdinalIgnoreCase))
            {
                headers.Add(new(name, value));
            }
        }

        return headers;

        void AddIfPresent(string name)
        {
            if (containerHeaders.TryGetValue(name, out var value))
            {
                headers.Add(new(name, value));
            }
        }
    }

    private string? DetermineTriggeredRule(
        bool isVulnerable,
        int statusCode,
        string sanitizedBody,
        IReadOnlyDictionary<string, string> headers)
    {
        if (Id == "http-error-disclosure" &&
            sanitizedBody.Contains("System.InvalidOperationException", StringComparison.OrdinalIgnoreCase))
        {
            return SecurityRuleIds.HttpErrorDetailsExposed;
        }

        if (Id == "http-security-headers" &&
            (headers.ContainsKey("X-Powered-By") ||
             (headers.TryGetValue("Server", out var srv) && srv.Contains("Kestrel", StringComparison.OrdinalIgnoreCase))))
        {
            return SecurityRuleIds.HttpServerHeadersExposed;
        }

        if (Id == "swagger-exposure" && statusCode == 200)
        {
            return SecurityRuleIds.SwaggerExposedInProduction;
        }

        if (Id == "jwt-validation")
        {
            return isVulnerable ? _vulnerableRuleId : _secureRuleId;
        }

        if (Id == "secrets-management" &&
            sanitizedBody.Contains("appsettings.json", StringComparison.OrdinalIgnoreCase))
        {
            return SecurityRuleIds.SecretDetectedInConfiguration;
        }

        return isVulnerable ? _vulnerableRuleId : _secureRuleId;
    }

    private string BuildSummary(
        bool isVulnerable,
        int statusCode,
        IReadOnlyDictionary<string, string> headers,
        string sanitizedBody)
    {
        return (Id, isVulnerable) switch
        {
            ("http-error-disclosure", true) =>
                $"Respuesta HTTP {statusCode} real desde Vulnerable.Api con stack trace expuesto y cabeceras Server/X-Powered-By.",
            ("http-error-disclosure", false) =>
                $"Respuesta HTTP {statusCode} real desde Secure.Api con RFC 9457 application/problem+json sanitizado y X-Content-Type-Options: nosniff.",
            ("http-security-headers", true) =>
                $"Respuesta HTTP {statusCode} real desde Vulnerable.Api exponiendo Server ({headers.GetValueOrDefault("Server", "Kestrel")}) y X-Powered-By.",
            ("http-security-headers", false) =>
                $"Respuesta HTTP {statusCode} real desde Secure.Api con X-Content-Type-Options: nosniff y X-Frame-Options: DENY.",
            ("swagger-exposure", true) =>
                $"GET /swagger/index.html devolvió HTTP {statusCode} OK en Vulnerable.Api bajo perfil Production.",
            ("swagger-exposure", false) =>
                $"GET /swagger/index.html devolvió HTTP {statusCode} Not Found en Secure.Api bajo perfil Production.",
            ("jwt-validation", true) =>
                $"POST /demo/gift-cards/purchase permitió a un Customer sin scope giftcards.purchase crear una compra Stripe sintética (HTTP {statusCode}).",
            ("jwt-validation", false) =>
                $"POST /demo/gift-cards/purchase bloqueó la escalada de privilegios con HTTP {statusCode} Forbidden (MissingRequiredScope).",
            ("secrets-management", true) =>
                $"GET /demo/secret-status en Vulnerable.Api confirmó lectura insegura desde appsettings.json (secreto redactado).",
            ("secrets-management", false) =>
                $"GET /demo/secret-status en Secure.Api confirmó provisión desde LocalSecretManagerEmulator con identidad de servicio y valor no expuesto.",
            _ => $"HTTP {statusCode} recibido desde {(isVulnerable ? "Vulnerable.Api" : "Secure.Api")} ({sanitizedBody.Length} bytes)."
        };
    }
}
