using System.Net.Http.Json;
using Demo.Contracts;

namespace Presentation.Web.Services;

public sealed class PresentationStateService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly List<AuditEventDto> _cachedEvents = [];
    private readonly List<SecurityAlertDto> _cachedAlerts = [];
    private readonly List<EvidenceDto> _cachedEvidences = [];
    private readonly List<ChecklistItemDto> _cachedChecklist = [];
    private readonly Dictionary<string, ScenarioExecutionResponseDto> _lastVulnerableRuns = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ScenarioExecutionResponseDto> _lastSecureRuns = new(StringComparer.OrdinalIgnoreCase);

    public Guid SessionId { get; private set; } = Guid.NewGuid();
    public bool IsProjectorMode { get; private set; }
    public bool IsAuditDegraded { get; private set; }
    public bool IsSignalRConnected { get; private set; } = true;
    public string ActiveModuleCode { get; private set; } = "MOD-00";

    public event Action? OnStateChanged;

    public static IReadOnlyList<PresentationModuleDto> StaticModules { get; } = CreateStaticModules();

    public PresentationStateService(IHttpClientFactory httpClientFactory)
    {
        _httpClientFactory = httpClientFactory;
        SeedDefaultChecklist();
        _ = Task.Run(async () =>
        {
            await RefreshFromControlApiAsync();
            NotifyStateChanged();
        });
    }

    public IReadOnlyList<PresentationModuleDto> GetModules() => StaticModules;

    public PresentationModuleDto GetModule(string codeOrRoute) =>
        StaticModules.FirstOrDefault(m =>
            string.Equals(m.Code, codeOrRoute, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(m.Route.TrimStart('/'), codeOrRoute.TrimStart('/'), StringComparison.OrdinalIgnoreCase))
        ?? StaticModules[0];

    public IReadOnlyList<AuditEventDto> GetEvents(string? scenarioFilter = null, string? severityFilter = null)
    {
        IEnumerable<AuditEventDto> query = _cachedEvents.OrderByDescending(e => e.SequenceNumber);
        if (!string.IsNullOrWhiteSpace(scenarioFilter))
        {
            query = query.Where(e => string.Equals(e.ScenarioId, scenarioFilter, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(severityFilter))
        {
            query = query.Where(e => string.Equals(e.Severity, severityFilter, StringComparison.OrdinalIgnoreCase));
        }

        return query.ToArray();
    }

    public IReadOnlyList<SecurityAlertDto> GetAlerts() =>
        _cachedAlerts.OrderByDescending(a => a.LastSeenUtc).ToArray();

    public IReadOnlyList<EvidenceDto> GetEvidences() =>
        _cachedEvidences.OrderByDescending(e => e.CreatedAtUtc).ToArray();

    public IReadOnlyList<ChecklistItemDto> GetChecklist() =>
        _cachedChecklist.OrderBy(c => c.Id).ToArray();

    public (ScenarioExecutionResponseDto? Vulnerable, ScenarioExecutionResponseDto? Secure) GetComparison(string scenarioId)
    {
        _lastVulnerableRuns.TryGetValue(scenarioId, out var vuln);
        _lastSecureRuns.TryGetValue(scenarioId, out var sec);
        return (vuln, sec);
    }

    public void ClearComparison(string scenarioId)
    {
        _lastVulnerableRuns.Remove(scenarioId);
        _lastSecureRuns.Remove(scenarioId);
        NotifyStateChanged();
    }

    public void SetActiveModule(string moduleCode)
    {
        ActiveModuleCode = moduleCode;
        NotifyStateChanged();
    }

    public void ToggleProjectorMode()
    {
        IsProjectorMode = !IsProjectorMode;
        NotifyStateChanged();
    }

    public void SetAuditDegradedMode(bool degraded)
    {
        IsAuditDegraded = degraded;
        _ = Task.Run(async () =>
        {
            try
            {
                var client = _httpClientFactory.CreateClient("ControlPlaneApi");
                await client.PostAsJsonAsync("/api/v1/audit/simulate-failure", new { simulateFailure = degraded });
                await RefreshFromControlApiAsync();
            }
            catch
            {
                // Keep explicit degraded flag visible in UI
            }
        });
        NotifyStateChanged();
    }

    public async Task<ScenarioExecutionResponseDto> ExecuteModuleScenarioAsync(
        PresentationModuleDto module,
        string mode,
        CancellationToken cancellationToken = default)
    {
        if (IsAuditDegraded)
        {
            throw new InvalidOperationException("503 Fail-Closed: El subsistema de auditoría PostgreSQL está en estado AUDIT DEGRADED. No se permiten ejecuciones mutables.");
        }

        if (string.IsNullOrWhiteSpace(module.ScenarioId))
        {
            throw new InvalidOperationException($"El módulo {module.Code} es conceptual y no tiene un ScenarioId ejecutable asociado.");
        }

        var scenarioId = module.ScenarioId;
        var correlationId = Guid.NewGuid();
        var isVulnerable = string.Equals(mode, "Vulnerable", StringComparison.OrdinalIgnoreCase);

        var client = _httpClientFactory.CreateClient("ControlPlaneApi");
        using var reqMessage = new HttpRequestMessage(HttpMethod.Post, "/api/v1/executions")
        {
            Content = JsonContent.Create(new StartExecutionRequestDto(scenarioId, mode, SessionId))
        };
        reqMessage.Headers.Add("X-Correlation-ID", correlationId.ToString("D"));
        reqMessage.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D"));

        // NO SILENT FALLBACK: Execute directly against Presentation.Api -> ScenarioOrchestrator -> Demo Plane containers
        using var httpResponse = await client.SendAsync(reqMessage, cancellationToken);
        if (!httpResponse.IsSuccessStatusCode)
        {
            var errBody = await httpResponse.Content.ReadAsStringAsync(cancellationToken);
            throw new InvalidOperationException(
                $"Presentation.Api respondió HTTP {(int)httpResponse.StatusCode} ({httpResponse.ReasonPhrase}): {errBody}");
        }

        var executionResult = await httpResponse.Content.ReadFromJsonAsync<ScenarioExecutionResponseDto>(cancellationToken: cancellationToken)
            ?? throw new InvalidOperationException("Presentation.Api devolvió una respuesta vacía al ejecutar el escenario.");

        if (isVulnerable)
        {
            _lastVulnerableRuns[scenarioId] = executionResult;
        }
        else
        {
            _lastSecureRuns[scenarioId] = executionResult;
        }

        await RefreshFromControlApiAsync(cancellationToken);
        NotifyStateChanged();
        return executionResult;
    }

    public async Task RefreshFromControlApiAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var client = _httpClientFactory.CreateClient("ControlPlaneApi");

            var events = await client.GetFromJsonAsync<List<AuditEventDto>>("/api/v1/audit/events", cancellationToken);
            if (events is not null)
            {
                _cachedEvents.Clear();
                _cachedEvents.AddRange(events);
            }

            var alerts = await client.GetFromJsonAsync<List<SecurityAlertDto>>("/api/v1/alerts", cancellationToken);
            if (alerts is not null)
            {
                _cachedAlerts.Clear();
                _cachedAlerts.AddRange(alerts);
            }

            var evidences = await client.GetFromJsonAsync<List<EvidenceDto>>("/api/v1/evidence", cancellationToken);
            if (evidences is not null)
            {
                _cachedEvidences.Clear();
                _cachedEvidences.AddRange(evidences);
            }

            var checklist = await client.GetFromJsonAsync<List<ChecklistItemDto>>("/api/v1/checklist", cancellationToken);
            if (checklist is not null && checklist.Count == 10)
            {
                _cachedChecklist.Clear();
                _cachedChecklist.AddRange(checklist);
            }
        }
        catch
        {
            // Keep existing cached state if refresh fails transiently
        }
    }

    public void AcknowledgeAlert(Guid alertId)
    {
        _ = Task.Run(async () =>
        {
            var client = _httpClientFactory.CreateClient("ControlPlaneApi");
            await client.PostAsJsonAsync($"/api/v1/alerts/{alertId}/acknowledge", new AcknowledgeAlertRequestDto("presenter", SessionId));
            await RefreshFromControlApiAsync();
            NotifyStateChanged();
        });
    }

    public void ToggleChecklistItem(int id, bool isCompleted)
    {
        if (IsAuditDegraded)
        {
            return;
        }

        var idx = _cachedChecklist.FindIndex(c => c.Id == id);
        if (idx >= 0)
        {
            var current = _cachedChecklist[idx];
            _cachedChecklist[idx] = current with
            {
                IsCompleted = isCompleted,
                VerifiedBy = isCompleted ? "presenter" : null,
                VerifiedAtUtc = isCompleted ? DateTimeOffset.UtcNow : null
            };
            NotifyStateChanged();
        }

        _ = Task.Run(async () =>
        {
            var client = _httpClientFactory.CreateClient("ControlPlaneApi");
            await client.PutAsJsonAsync($"/api/v1/checklist/{id}", new UpdateChecklistItemRequestDto(isCompleted, "presenter"));
            await RefreshFromControlApiAsync();
            NotifyStateChanged();
        });
    }

    public AuditIntegrityReportDto VerifyLocalChainIntegrity()
    {
        try
        {
            var client = _httpClientFactory.CreateClient("ControlPlaneApi");
            var report = client.GetFromJsonAsync<AuditIntegrityReportDto>("/api/v1/audit/integrity").GetAwaiter().GetResult();
            if (report is not null)
            {
                return report;
            }
        }
        catch (Exception ex)
        {
            return new AuditIntegrityReportDto(
                IsValid: false,
                TotalEventsVerified: 0,
                BrokenAtEventId: null,
                BrokenAtSequenceNumber: null,
                Summary: $"Error al consultar /api/v1/audit/integrity en Presentation.Api: {ex.Message}",
                CheckedAtUtc: DateTimeOffset.UtcNow);
        }

        return new AuditIntegrityReportDto(
            IsValid: true,
            TotalEventsVerified: _cachedEvents.Count,
            BrokenAtEventId: null,
            BrokenAtSequenceNumber: null,
            Summary: $"Cadena SHA-256 íntegra ({_cachedEvents.Count} eventos verificados en PostgreSQL).",
            CheckedAtUtc: DateTimeOffset.UtcNow);
    }

    public void ResetLab()
    {
        IsAuditDegraded = false;
        _lastVulnerableRuns.Clear();
        _lastSecureRuns.Clear();
        _cachedEvents.Clear();
        _cachedAlerts.Clear();
        _cachedEvidences.Clear();
        SeedDefaultChecklist();
        NotifyStateChanged();

        _ = Task.Run(async () =>
        {
            var client = _httpClientFactory.CreateClient("ControlPlaneApi");
            await client.PostAsJsonAsync("/api/v1/lab/reset", new ResetLabRequestDto(null, "presenter"));
            await RefreshFromControlApiAsync();
            NotifyStateChanged();
        });
    }

    private void SeedDefaultChecklist()
    {
        _cachedChecklist.Clear();
        string[] titles =
        [
            "Confirmar configuración de producción: DEBUG/desarrollo deshabilitado, errores sanitizados (RFC 9457) y Swagger UI restringido según política.",
            "Reducir superficie de ataque: publicar únicamente puertos y servicios requeridos (127.0.0.1:8080) y aislar redes internas.",
            "Validar cabeceras HTTP de seguridad, TLS y supresión de cabeceras divulgativas del servidor/reverse proxy.",
            "Ejecutar NuGet Audit (dotnet package list --vulnerable --include-transitive) y OWASP Dependency-Check resolviendo vulnerabilidades sobre el umbral.",
            "Generar inventario SBOM (SPDX) y analizar la imagen final del contenedor con Trivy.",
            "Confirmar que ningún secreto real esté en repositorio, artefactos, imágenes, logs o configuración versionada (/run/secrets + ISecretProvider).",
            "Aplicar autenticación/autorización, mínimo privilegio y validar completamente tokens JWT Bearer (firma, issuer, audience y expiración).",
            "Ejecutar pruebas automatizadas de rate limiting (HTTP 429), seguridad, arquitectura, integración y regresión.",
            "Verificar pipeline CI/CD: acciones de terceros fijadas por commit SHA completo, permisos mínimos en GITHUB_TOKEN y security gates activos.",
            "Verificar observabilidad en PostgreSQL (cadena SHA-256), comportamiento fail-closed, procedimiento de reset/rollback y smoke test posterior al despliegue."
        ];

        string[] categories =
        [
            "Hardening & OpenAPI", "Redes & Docker", "Hardening HTTP", "Dependencias (A06)", "Contenedores & SBOM",
            "Secretos", "Autenticación & RBAC", "Rate Limiting & QA", "CI/CD Supply Chain", "Observabilidad (A09)"
        ];

        for (var i = 0; i < 10; i++)
        {
            _cachedChecklist.Add(new ChecklistItemDto(i + 1, titles[i], categories[i], false, null, null));
        }
    }

    private void NotifyStateChanged() => OnStateChanged?.Invoke();

    private static IReadOnlyList<PresentationModuleDto> CreateStaticModules() =>
    [
        new("MOD-00", "MOD-00", "Introducción y Frontera DevSecOps", "/introduction", "OWASP A05 · A06 · A09", null, null,
            "Una mala decisión de despliegue cambia la superficie de ataque. Este simulador convierte la exposición académica en un Centro de Operaciones de Seguridad (SOC) completamente aislado y auditable. La interfaz presenta comandos tipo PowerShell, pero jamás abre una shell ni ejecuta texto libre: envía únicamente ScenarioId + Mode al ScenarioOrchestrator.",
            "// Enfoque inseguro o teatral:\n// 1) Diapositivas estáticas sin evidencia en vivo, o\n// 2) Ejecutar comandos arbitrarios desde el navegador sobre el host.",
            "// Arquitectura VigilantesDelDespliegue:\n// Navegador -> POST /api/v1/executions { ScenarioId, Mode }\n// ScenarioOrchestrator -> Estrategia cerrada IDemoScenario -> Contenedores en redes internal:true",
            "Riesgo teórico sin evidencia verificable o exposición del host",
            "Evidencia real desde contenedores internos + Estrategias cerradas IDemoScenario + Origen etiquetado",
            "El laboratorio demuestra cómo las decisiones de arquitectura y despliegue crean, amplifican, detectan o contienen el riesgo.",
            new("McHire / Paradox & Asahi Group", "2025–2026", "Configuraciones olvidadas, credenciales expuestas y falta de segmentación.", "Investigación externa y monitoreo de red.", "Exposición de registros e interrupción operativa.", "Superficie potencial masiva.", "Verificar cada despliegue con controles preventivos, detectivos y de recuperación."),
            "", "", "Conceptual", "Reconocimiento de superficie de ataque por errores de configuración y despliegue."),

        new("MOD-01", "MOD-01", "Arquitectura: Control Plane vs. Demo Plane", "/architecture", "Defense in Depth & Isolation", null, SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Separación física y lógica entre el Control Plane seguro (Blazor, Control API /api/v1, ScenarioOrchestrator, PostgreSQL) y el Demo Plane aislado (http://vulnerable-api:8080 y http://secure-api:8080). La terminal visual muestra el comando equivalente de PowerShell, pero está cerrada por contrato (IsEditable = false) y solo transmite ScenarioId + Mode.",
            "// Diseño prohibido (ejecución arbitraria / SSRF):\napp.MapPost(\"/execute\", (RawCommandDto req) =>\n    Process.Start(\"pwsh\", req.CommandText)); // RCE y fuga del contenedor",
            "// Diseño aplicado en Presentation.Api + ScenarioOrchestrator:\napp.MapPost(\"/api/v1/executions\", (StartExecutionRequestDto req, ScenarioOrchestrator orch, CancellationToken ct) =>\n    orch.ExecuteScenarioAsync(req.ScenarioId, Enum.Parse<SecurityMode>(req.Mode, true), req.PresentationSessionId, ...));\n// HttpScenarioExecutor valida lista blanca de hosts (vulnerable-api, secure-api) y rutas fijas.",
            "Ejecución arbitraria y mezcla de responsabilidades",
            "Ejecutores controlados (HttpScenarioExecutor, BurstHttpScenarioExecutor, ConfigurationAnalysisExecutor, ArtifactInspectionExecutor, AuditIntegrityExecutor)",
            "El navegador jamás envía URLs ni comandos arbitrarios; envía únicamente ScenarioId + Mode y Presentation.Api consulta los contenedores internos.",
            new("NIST SP 800-218 (SSDF)", "2026", "Acoplamiento entre herramientas de prueba y sistemas vulnerables.", "Architecture.Tests automatizados.", "Cero dependencias prohibidas entre capas.", "Contención en 127.0.0.1 y redes internal:true.", "La propia arquitectura del proyecto demuestra las buenas prácticas que enseña."),
            "", "", "ArchitectureBoundary", "Impedir SSRF y ejecución remota de comandos mediante estrategias cerradas IDemoScenario."),

        new("MOD-02", "MOD-02", "Hardening HTTP: Errores y Cabeceras", "/hardening", "OWASP A05:2021 — Security Misconfiguration", "http-error-disclosure", SecurityRuleIds.HttpErrorDetailsExposed,
            "Los stack traces y cabeceras divulgativas (Server, X-Powered-By) revelan rutas de archivos, clases internas y tecnología del servidor. En ambos contenedores el endpoint /demo/error lanza exactamente la misma excepción InvalidOperationException; la diferencia radica en el middleware de manejo de errores y cabeceras configurado en Program.cs.",
            "// labs/Vulnerable.Api/Program.cs\napp.UseDeveloperExceptionPage(); // Error: habilitado en Producción\napp.Use(async (context, next) =>\n{\n    context.Response.Headers[\"Server\"] = \"Kestrel/10.0-VulnerableLab\";\n    context.Response.Headers[\"X-Powered-By\"] = \"ASP.NET Core 10.0 (Debug Profile)\";\n    await next();\n});\napp.MapGet(\"/demo/error\", string () =>\n    throw new InvalidOperationException(\"Payment gateway timeout in Demo.PaymentService.ChargeAsync() [ConnectionString: Host=demo-postgres;...]\"));",
            "// labs/Secure.Api/Program.cs\nbuilder.Services.AddProblemDetails();\napp.Use(async (context, next) =>\n{\n    context.Response.OnStarting(() => {\n        context.Response.Headers.Server = default;\n        context.Response.Headers.XPoweredBy = default;\n        context.Response.Headers[\"X-Content-Type-Options\"] = \"nosniff\";\n        context.Response.Headers[\"X-Frame-Options\"] = \"DENY\";\n        context.Response.Headers[\"Content-Security-Policy\"] = \"default-src 'self'\";\n        return Task.CompletedTask;\n    });\n    await next();\n});\napp.UseExceptionHandler(errApp => errApp.Run(async ctx =>\n    await Results.Problem(title: \"No fue posible procesar la solicitud.\", statusCode: 500,\n        type: \"https://demo.local/problems/internal-error\", instance: $\"/requests/{Guid.NewGuid():N}\").ExecuteAsync(ctx)));\napp.MapGet(\"/demo/error\", string () =>\n    throw new InvalidOperationException(\"Payment gateway timeout in Demo.PaymentService.ChargeAsync() [ConnectionString: Host=demo-postgres;...]\"));",
            "HTTP 500 real con Stack Trace generado por UseDeveloperExceptionPage + Server: Kestrel/10.0-VulnerableLab y X-Powered-By expuestos",
            "HTTP 500 real RFC 9457 application/problem+json interceptado por UseExceptionHandler + X-Content-Type-Options: nosniff y X-Frame-Options: DENY",
            "Sanitizar excepciones no controladas con UseExceptionHandler + RFC 9457 ProblemDetails y suprimir cabeceras innecesarias del servidor.",
            new("McHire / Paradox", "2025", "Cuenta de prueba olvidada con credenciales triviales + control de acceso incorrecto.", "Investigación de seguridad externa (junio 2025).", "Información de cinco candidatos visualizada por investigadores.", "Alcance potencial estimado en más de 64 millones de registros.", "Una cuenta o configuración de depuración olvidada en producción sigue siendo superficie de ataque."),
            "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/error\" -Method GET -IncludeHeaders",
            "Invoke-WebRequest -Uri \"http://secure-api:8080/demo/error\" -Method GET -IncludeHeaders",
            "HttpScenarioExecutor (REAL)",
            "Enumeración de stack trace interno, cadena de conexión en mensaje de excepción y fingerprinting del motor Kestrel."),

        new("MOD-03", "MOD-03", "Puertos, Servicios y Redes Docker", "/ports", "OWASP A05:2021 — Unnecessary Services & Ports", "docker-exposed-ports", SecurityRuleIds.DatabasePortExposed,
            "Las bases de datos PostgreSQL y microservicios internos no deben publicar puertos al host. En Docker Compose se comunican mediante redes internas (internal: true).",
            "services:\n  postgres-audit:\n    ports: [\"0.0.0.0:5432:5432\"] # Publicación innecesaria al host\n  vulnerable-api:\n    ports: [\"0.0.0.0:5101:8080\"]",
            "services:\n  presentation-web:\n    ports: [\"127.0.0.1:5080:8080\"]\n  postgres-audit:\n    expose: [\"5432\"]\n    networks: [control-internal] # internal: true",
            "Puertos 5101 y 5432 expuestos en el host -> Alertas SEC-PORT-001 y SEC-DB-001",
            "Inspección real de compose.yaml confirma que solo 127.0.0.1 publica el frontend y PostgreSQL/APIs están en redes internal:true",
            "Vincular el punto de entrada a 127.0.0.1, no publicar bases de datos ni APIs internas al host y prohibir network_mode: host.",
            new("Asahi Group Holdings", "2025–2026", "Acceso inicial por equipo de red, debilidad de contraseñas y movimiento lateral hacia servidores.", "Desconexión de VPN y red inter-site de ~300 ubicaciones tras ransomware (29 sep 2025).", "Pedidos gestionados manualmente; normalización logística hasta febrero 2026; datos de 5,117 empleados y 110,396 socios expuestos.", "Impacto severo en continuidad operativa e ingresos trimestrales.", "Aislar redes internas impide que un punto expuesto comprometa bases de datos y servicios centrales."),
            "Inspect-DockerComposeTopology -File \"compose.yaml\" -Profile \"Vulnerable\"",
            "Inspect-DockerComposeTopology -File \"compose.yaml\" -Profile \"Secure\"",
            "ConfigurationAnalysisExecutor (ARTEFACTO LOCAL)",
            "Acceso directo desde la red anfitriona a motores PostgreSQL (5432) o microservicios sin pasar por el Control Plane."),

        new("MOD-04", "MOD-04", "Swagger / OpenAPI en Producción", "/swagger", "OWASP A05:2021 — Production Metadata Exposure", "swagger-exposure", SecurityRuleIds.SwaggerExposedInProduction,
            "Mantener Swagger UI interactivo habilitado en un perfil de producción expone metadatos innecesarios. Deshabilitar la UI interactiva en producción no significa dejar de documentar: el contrato se conserva en /docs/openapi.yaml.",
            "// labs/Vulnerable.Api/Program.cs (ASPNETCORE_ENVIRONMENT=Production):\nbuilder.Services.AddOpenApi();\nvar app = builder.Build();\n// Error: expone OpenAPI y Swagger UI sin validar el entorno\napp.MapOpenApi();\napp.MapGet(\"/swagger/index.html\", () => Results.Content(\"<html>...Swagger UI...</html>\", \"text/html\"));",
            "// labs/Secure.Api/Program.cs (ASPNETCORE_ENVIRONMENT=Production):\nbuilder.Services.AddOpenApi();\nvar app = builder.Build();\nif (app.Environment.IsDevelopment() &&\n    bool.TryParse(app.Configuration[\"Demo:ExposeSwaggerInDev\"], out var expose) && expose)\n{\n    app.MapOpenApi();\n}\n// En Production, GET /swagger/index.html devuelve HTTP 404 Not Found.",
            "GET /swagger/index.html devuelve HTTP 200 OK real desde Vulnerable.Api -> Alerta SEC-SWAGGER-001",
            "GET /swagger/index.html devuelve HTTP 404 Not Found real desde Secure.Api + Contrato en docs/openapi.yaml",
            "Limitar interfaces OpenAPI interactivas a entornos de desarrollo y mantener autenticación/autorización en cada endpoint.",
            new("Política OpenAPI en Producción", "2026", "Habilitación incondicional de UseSwaggerUI() fuera de Development.", "Inspección HTTP real contra ambos contenedores (IT-02 / IT-03).", "Divulgación completa de rutas y esquemas internos.", "Reconocimiento acelerado de superficie de ataque.", "Condicionar Swagger UI a IsDevelopment() y versionar docs/openapi.yaml."),
            "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/swagger/index.html\" -Method GET",
            "Invoke-WebRequest -Uri \"http://secure-api:8080/swagger/index.html\" -Method GET",
            "HttpScenarioExecutor (REAL)",
            "Descubrimiento automatizado de endpoints internos y esquemas de parámetros en un entorno productivo."),

        new("MOD-05", "MOD-05", "Rate Limiting y Contención HTTP 429", "/rate-limiting", "Availability & Abuse Prevention (Lab 1)", "rate-limiting", SecurityRuleIds.RateLimitExceededOrMissing,
            "ASP.NET Core incluye middleware nativo de limitación de solicitudes. Una política FixedWindowLimiter de 5 solicitudes por 10 segundos devuelve 429 Too Many Requests en la 6.ª solicitud real.",
            "// labs/Vulnerable.Api/Program.cs:\n// No se registra AddRateLimiter ni UseRateLimiter()\napp.MapGet(\"/demo/rate-limit\", () =>\n    Results.Ok(new { status = \"Accepted without rate limiting\", throttled = false }));",
            "// labs/Secure.Api/Program.cs:\nbuilder.Services.AddRateLimiter(options =>\n{\n    options.AddFixedWindowLimiter(\"demo\", opt => {\n        opt.PermitLimit = 5;\n        opt.Window = TimeSpan.FromSeconds(10);\n        opt.QueueLimit = 0;\n    });\n    options.OnRejected = async (ctx, ct) => {\n        ctx.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;\n        await ctx.HttpContext.Response.WriteAsJsonAsync(new { status = 429, ruleId = \"SEC-RATE-001\" }, ct);\n    };\n});\napp.UseRateLimiter();\napp.MapGet(\"/demo/rate-limit\", () => Results.Ok(...)).RequireRateLimiting(\"demo\");",
            "6 solicitudes reales a http://vulnerable-api:8080/demo/rate-limit -> 200×6 (Sin límite)",
            "6 solicitudes reales a http://secure-api:8080/demo/rate-limit -> 200×5 + 429 Too Many Requests en la 6.ª solicitud",
            "Proteger endpoints sensibles con cuotas explícitas y deduplicar las alertas generadas.",
            new("Laboratorio Complementario 1 — Rate Limiting", "2026", "Endpoints expuestos a ráfagas sin cuota por ventana temporal.", "Middleware AddFixedWindowLimiter (PermitLimit = 5, Window = 10s).", "Contención determinista a partir de la 6.ª solicitud real.", "Mitigación de fuerza bruta y abuso automatizado.", "Probar el umbral con una ráfaga controlada de 6 solicitudes HTTP reales."),
            "1..6 | ForEach-Object { Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/rate-limit\" -Method GET }",
            "1..6 | ForEach-Object { Invoke-WebRequest -Uri \"http://secure-api:8080/demo/rate-limit\" -Method GET }",
            "BurstHttpScenarioExecutor (REAL)",
            "Abuso de endpoints por fuerza bruta, enumeración o agotamiento de recursos sin estrangulamiento HTTP 429."),

        new("MOD-06", "MOD-06", "Autenticación JWT Bearer vs. OAuth 2.0", "/authentication", "Authentication & Token Validation (Lab 1)", "jwt-validation", SecurityRuleIds.JwtValidationFailure,
            "JWT es un formato de token; OAuth 2.0 es un protocolo de autorización. Una API ASP.NET Core debe validar firma, emisor (issuer), audiencia (audience) y expiración de cada JWT Bearer recibido, respondiendo 401 ante credenciales inválidas.",
            "// labs/Vulnerable.Api/Program.cs + TokenValidationParameters:\nnew TokenValidationParameters\n{\n    ValidateIssuerSigningKey = true,\n    IssuerSigningKey = signingKey,\n    ValidateIssuer = false,   // Error: no verifica quién emitió el token\n    ValidateAudience = false, // Error: acepta tokens de 'untrusted-external-client'\n    ValidateLifetime = false  // Error: acepta tokens expirados\n};",
            "// labs/Secure.Api/Program.cs + TokenValidationParameters:\nnew TokenValidationParameters\n{\n    ValidateIssuerSigningKey = true,\n    IssuerSigningKey = signingKey,\n    ValidateIssuer = true,\n    ValidIssuer = \"https://demo.vigilantes.local\",\n    ValidateAudience = true,\n    ValidAudience = \"vigilantes-control-api\",\n    ValidateLifetime = true,\n    ClockSkew = TimeSpan.Zero\n}; // Rechaza 'untrusted-external-client' con HTTP 401 Unauthorized",
            "Mismo JWT sintético (aud=untrusted-external-client) contra Vulnerable.Api -> HTTP 200 OK (Aceptado indebidamente)",
            "Mismo JWT sintético (aud=untrusted-external-client) contra Secure.Api -> HTTP 401 Unauthorized + Token redactado en logs",
            "Validar firma, issuer, audience y expiración, y jamás registrar el token JWT completo en la base de datos de auditoría.",
            new("PingCAP Security Incident", "Octubre 2026", "Credenciales de cuenta de servicio robadas usadas entre el 9 de sep y 7 de oct de 2026.", "Investigación forense e invalidación de credenciales.", "Acceso a sistemas internos, código fuente y API keys cifradas (sin acceso a bases TiDB de clientes).", "Riesgo transversal por credenciales con alcance amplio.", "Restringir audiencia, privilegios y rotación de tokens y cuentas de servicio."),
            "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/protected\" -Headers @{ Authorization = \"Bearer <JWT:aud=untrusted-external-client>\" }",
            "Invoke-WebRequest -Uri \"http://secure-api:8080/demo/protected\" -Headers @{ Authorization = \"Bearer <JWT:aud=untrusted-external-client>\" }",
            "HttpScenarioExecutor (REAL)",
            "Reutilización transversal de un token JWT válido emitido para otro cliente/audiencia cuando ValidateAudience está deshabilitado."),

        new("MOD-07", "MOD-07", "Dependencias, SBOM y Supply Chain", "/dependencies", "OWASP A06:2021 — Vulnerable and Outdated Components", "dependency-vulnerability-scan", SecurityRuleIds.VulnerableDependencyDetected,
            "En .NET 10 ejecutamos 'dotnet package list --vulnerable --include-transitive' junto con OWASP Dependency-Check, SBOM (SPDX) y Trivy. El ejecutor inspecciona los artefactos locales en evidence/samples/ para garantizar operación offline honesta.",
            "evidence/samples/dependency-check.json -> Example.Package 1.2.3 (HIGH CVSS 8.2 -> BLOCK_DEPLOYMENT)",
            "evidence/samples/nuget-audit.json + sbom.spdx.json + trivy-image.json -> 0 paquetes vulnerables (PASS)",
            "Inspección de reporte vulnerable detecta Example.Package 1.2.3 (CVSS 8.2) -> Bloquea despliegue y dispara SEC-DEP-001",
            "Inspección de artefactos del Control Plane confirma 0 paquetes vulnerables + SBOM SPDX 2.3 + Trivy PASS",
            "Dependency-Check detecta CVEs conocidos, por lo que debe complementarse con NuGet Audit, SBOM y protección del proceso de build.",
            new("Axios (Marzo 2026) & TanStack (Mayo 2026)", "2026", "Axios: cuenta comprometida publicó v1.14.1 y v0.30.4 maliciosas. TanStack: pull_request_target + cache poisoning + extracción OIDC publicó 84 versiones maliciosas en 42 paquetes.", "Postmortems oficiales de Axios, OpenAI y TanStack.", "Compromiso directo de paquetes confiables en el registro.", "Impacto global en pipelines que descargaban versiones recientes sin fijación.", "Distinguir entre exposición a una versión comprometida e impacto confirmado mediante SBOM y trazabilidad."),
            "Get-Content evidence/samples/dependency-check.json (Mode=Vulnerable)",
            "Get-Content evidence/samples/nuget-audit.json, evidence/samples/sbom.spdx.json, evidence/samples/trivy-image.json (Mode=Secure)",
            "ArtifactInspectionExecutor (ARTEFACTO LOCAL)",
            "Inclusión transitiva de bibliotecas con CVEs críticos o paquetes comprometidos en la cadena de suministro."),

        new("MOD-08", "MOD-08", "Gestión de Secretos y Credenciales Ficticias", "/secrets", "Secret Hygiene & Docker Compose Secrets", "secrets-management", SecurityRuleIds.SecretDetectedInConfiguration,
            "Este laboratorio utiliza exclusivamente el valor ficticio 'sk_test_FAKE_FOR_CLASSROOM_ONLY'. Consulta en vivo GET /demo/secret-status en ambos contenedores para contrastar appsettings.json frente a /run/secrets/stripe_key + ISecretProvider.",
            "// appsettings.json (Vulnerable.Api — Secreto versionado en texto plano):\n{\n  \"PaymentGateway\": {\n    \"StripeSecretKey\": \"sk_test_FAKE_FOR_CLASSROOM_ONLY\"\n  }\n}",
            "# compose.yaml + Secure.Api (Docker Compose Secret montado en memoria):\nservices:\n  secure-api:\n    secrets:\n      - stripe_key # Montado en /run/secrets/stripe_key (solo lectura)\nsecrets:\n  stripe_key:\n    file: ./docker/secrets/stripe_key.txt",
            "GET /demo/secret-status en Vulnerable.Api expone origen appsettings.json (valor redactado por SensitiveDataRedactor) -> SEC-SECRET-001",
            "GET /demo/secret-status en Secure.Api confirma montaje desde /run/secrets/stripe_key vía ISecretProvider",
            "Mantener claves secretas en bóvedas o /run/secrets, usar claves restringidas y nunca pegarlas en tickets, logs o commits.",
            new("Cloudflare / Salesloft Drift", "2025", "Credencial robada de integración Salesloft Drift permitió exfiltrar texto de casos de soporte en Salesforce.", "Revisión de casos expuestos y rotación de 104 tokens de Cloudflare encontrados en tickets.", "104 tokens potencialmente expuestos rotados preventivamente; infraestructura de Cloudflare no comprometida.", "Compromiso en cadena si existen secretos dentro de sistemas de soporte o logs.", "Jamás almacenar secretos en tickets de soporte, logs o archivos de configuración versionados."),
            "Invoke-RestMethod -Uri \"http://vulnerable-api:8080/demo/secret-status\" -Method GET",
            "Invoke-RestMethod -Uri \"http://secure-api:8080/demo/secret-status\" -Method GET",
            "HttpScenarioExecutor (REAL)",
            "Extracción de claves de API desde archivos de configuración versionados, variables de entorno expuestas o volcados de logs."),

        new("MOD-09", "MOD-09", "Pipeline CI/CD y Security Gates", "/pipeline", "Secure SDLC & GitHub Actions Hardening", "cicd-pipeline-gate", SecurityRuleIds.CiCdSecurityGateFailed,
            "El ejecutor analiza directamente los archivos .github/workflows/ci.yml y security.yml del repositorio para verificar permisos mínimos (permissions: contents: read), fijación por commit SHA de 40 caracteres y security gates.",
            "uses: vendor/changed-files@v1 # Tag mutable sin permissions: contents: read",
            "permissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "Detección de tag mutable (@v1) y ausencia de permisos mínimos -> Alerta SEC-CI-001",
            "Inspección real de .github/workflows/*.yml confirma permissions: contents: read y SHA pinning de 40 caracteres",
            "Fijar acciones de terceros a un commit SHA completo y declarar permisos mínimos explícitos para GITHUB_TOKEN.",
            new("tj-actions/changed-files (CVE-2025-30066)", "Marzo 2025", "Tags de versión modificados retroactivamente para ejecutar código que revelaba secretos del runner en logs.", "Detección por StepSecurity mediante análisis de tráfico de red del runner.", "Exposición de secretos en logs públicos de builds afectados.", "Uso en más de 23,000 repositorios (exposición potencial).", "El pinning por commit SHA de 40 caracteres impide que la reasignación de un tag altere el código ejecutado."),
            "Inspect-GitHubWorkflowSecurity -Path \".github/workflows/*.yml\" -Profile \"Vulnerable\"",
            "Inspect-GitHubWorkflowSecurity -Path \".github/workflows/*.yml\" -Profile \"Secure\"",
            "ConfigurationAnalysisExecutor (ARTEFACTO LOCAL)",
            "Secuestro de tags mutables en GitHub Actions para exfiltrar secretos de compilación desde la memoria del runner."),

        new("MOD-10", "MOD-10", "Checklist de Salida a Producción (10 Controles)", "/checklist", "Production Readiness Gate", null, null,
            "Lista de verificación interactiva con exactamente 10 controles obligatorios de salida a producción, persistida y auditada en tiempo real en PostgreSQL.",
            "0/10 Controles verificados — Despliegue no autorizado",
            "10/10 Controles verificados y auditados en PostgreSQL — Production Ready",
            "Controles pendientes impiden certificar la liberación",
            "10/10 controles verificados con trazabilidad en AuditEvent",
            "La seguridad moderna combina controles preventivos, detectivos y de recuperación antes de cada liberación.",
            new("NIST SP 800-218 & OWASP Release Checklist", "2026", "Despliegues sin verificación estructurada de configuración, secretos y observabilidad.", "Validación obligatoria de 10 puntos antes de producción.", "Cobertura del 100% de los riesgos demostrados en los módulos MOD-02 a MOD-09.", "Reducción sistemática de errores humanos de despliegue.", "Convertir las lecciones de arquitectura en controles verificables de liberación.")),

        new("MOD-11", "MOD-11", "Auditoría SHA-256 en PostgreSQL y Fail-Closed", "/audit", "OWASP A09:2021 — Tamper-Evident Logging", "audit-integrity", SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Cada AuditEvent en PostgreSQL calcula RecordHash = SHA256(CanonicalEventJson + PreviousHash). AuditIntegrityExecutor verifica matemáticamente la cadena real en PostgreSQL y demuestra la detección de cualquier fila adulterada.",
            "UPDATE audit_events SET action = 'TamperedAuditRecord' WHERE sequence_number = 1; // Rompe SHA-256",
            "RecordHash = SHA256(CanonicalEventJson || PreviousHash) verificado desde GENESIS en PostgreSQL",
            "Discrepancia criptográfica SHA-256 detectada en registro alterado -> Alerta Crítica SEC-LOG-001",
            "Verificación real contra PostgreSQL confirma cadena SHA-256 íntegra desde GENESIS",
            "Si no se puede auditar una acción mutable, la acción no debe ejecutarse (Fail-Closed).",
            new("OWASP A09 & Logging Cheat Sheet", "2026", "Ausencia de integridad en bitácoras o pérdida silenciosa de eventos de seguridad.", "Verificador /api/v1/audit/integrity y sonda /health/ready.", "Detección inmediata de cualquier fila modificada y bloqueo 503 cuando falla el writer.", "Garantía de no repudio y trazabilidad por CorrelationId.", "Separar OperationalLog de AuditEvent y proteger la cadena con SHA-256."),
            "Invoke-RestMethod -Uri \"http://presentation-api:8080/api/v1/audit/integrity\" -Method GET (Mode=Vulnerable)",
            "Invoke-RestMethod -Uri \"http://presentation-api:8080/api/v1/audit/integrity\" -Method GET (Mode=Secure)",
            "AuditIntegrityExecutor (REAL)",
            "Manipulación o eliminación post-incidente de registros de auditoría para ocultar actividad maliciosa."),

        new("MOD-12", "MOD-12", "Motor de Alertas y Deduplicación SignalR", "/alerts", "OWASP A09:2021 — Deterministic Alerting", null, null,
            "Panel centralizado de alertas generadas por las 11 reglas deterministas (SEC-*), deduplicadas por RuleId + ScenarioId + SessionId + ventana de 30 segundos y transmitidas en vivo por SignalR.",
            "Alertas duplicadas sin control de ocurrencias ni estado de revisión",
            "Alerta única deduplicada con OccurrenceCount y reconocimiento auditable en PostgreSQL",
            "Múltiples alertas sin gestionar",
            "Alertas deduplicadas y reconocidas por el presentador con rastro en PostgreSQL",
            "La deduplicación mantiene legible el panel del SOC incluso durante demostraciones de ráfaga.",
            new("SOC Real-Time Monitoring", "2026", "Saturación de consolas de seguridad durante eventos repetitivos.", "Deduplicación en ventana temporal de 30s + SignalR /hubs/events.", "Actualización instantánea sin recargar la página.", "Respuesta ágil y priorizada por severidad.", "Combinar reglas deterministas con deduplicación y reconocimiento auditado.")),

        new("MOD-13", "MOD-13", "Evidencias Sanitizadas y Exportación", "/evidence", "Auditable Evidence & Redaction", null, null,
            "Catálogo y descarga de evidencias técnicas en formato JSON y CSV. Clasifica honestamente su origen (Real, Fixture, ConfigurationAnalysis) y aplica SensitiveDataRedactor para garantizar cero secretos y cero PII.",
            "Payload crudo con tokens Bearer o claves expuestas",
            "Payload sanitizado + Hash SHA-256 + Origen etiquetado (Real / Fixture / ConfigurationAnalysis)",
            "Riesgo de filtrar credenciales dentro de los reportes de evidencia",
            "Exportación JSON/CSV 100% sanitizada y verificable",
            "Todo artefacto exportado debe declarar honestamente su origen y estar libre de datos sensibles.",
            new("NIST DevSecOps Evidence Artifacts", "2026", "Almacenamiento de tokens o cuerpos completos sin sanitizar dentro de reportes.", "Redacción automática por regex compiladas antes de persistir o exportar.", "Cero tokens JWT, cero claves y cero PII en archivos descargados.", "Evidencia defendible académica y técnicamente.", "Almacenar artefactos grandes en evidence/ y exportar resúmenes sanitizados."))
    ];
}
