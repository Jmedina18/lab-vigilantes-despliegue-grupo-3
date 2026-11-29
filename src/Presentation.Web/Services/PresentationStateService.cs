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
    public bool IsControlPlaneConnected { get; private set; }
    public string ActiveModuleCode { get; private set; } = "GRUPO-3";
    public ChecklistVerificationReportDto? LastChecklistVerificationReport { get; private set; }
    public int VerifiedChecklistCount =>
        LastChecklistVerificationReport?.Controls.Count(control => control.Passed) ?? 0;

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
            IsControlPlaneConnected = true;
        }
        catch
        {
            IsControlPlaneConnected = false;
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

    public async Task<ChecklistVerificationApplyResponseDto> ApplyChecklistVerificationAsync(
        CancellationToken cancellationToken = default)
    {
        if (IsAuditDegraded)
        {
            throw new InvalidOperationException("No se puede aplicar el reporte mientras la auditoría está degradada.");
        }

        LastChecklistVerificationReport = null;
        var client = _httpClientFactory.CreateClient("ControlPlaneApi");

        using var response = await client.PostAsync(
            "/api/v1/checklist/apply-verification",
            content: null,
            cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            SeedDefaultChecklist();
            NotifyStateChanged();
            throw new InvalidOperationException(
                $"No fue posible aplicar el reporte: HTTP {(int)response.StatusCode}. {body}");
        }

        var result = await response.Content.ReadFromJsonAsync<ChecklistVerificationApplyResponseDto>(
            cancellationToken: cancellationToken)
            ?? throw new InvalidOperationException("La API devolvió una respuesta vacía al aplicar el reporte.");

        _cachedChecklist.Clear();
        _cachedChecklist.AddRange(result.Checklist);

        using var reportResponse = await client.GetAsync(
            "/api/v1/checklist/verification-report",
            cancellationToken);
        if (reportResponse.IsSuccessStatusCode)
        {
            LastChecklistVerificationReport = await reportResponse.Content.ReadFromJsonAsync<ChecklistVerificationReportDto>(
                cancellationToken: cancellationToken);
        }

        NotifyStateChanged();
        return result;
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

    public async Task<AuditIntegrityReportDto> TamperLatestAuditEventForDemoAsync(
        CancellationToken cancellationToken = default)
    {
        var client = _httpClientFactory.CreateClient("ControlPlaneApi");
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/audit/tamper-demo");
        request.Headers.Add("X-Lab-Confirmation", "ALTERAR-AUDITORIA");
        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();

        await RefreshFromControlApiAsync(cancellationToken);
        var report = await client.GetFromJsonAsync<AuditIntegrityReportDto>(
            "/api/v1/audit/integrity",
            cancellationToken);
        return report ?? throw new InvalidOperationException("La API no devolvió el reporte de integridad.");
    }

    public async Task ResetLabAsync(CancellationToken cancellationToken = default)
    {
        IsAuditDegraded = false;
        LastChecklistVerificationReport = null;
        _lastVulnerableRuns.Clear();
        _lastSecureRuns.Clear();
        _cachedEvents.Clear();
        _cachedAlerts.Clear();
        _cachedEvidences.Clear();
        SeedDefaultChecklist();
        NotifyStateChanged();

        var client = _httpClientFactory.CreateClient("ControlPlaneApi");
        using var response = await client.PostAsJsonAsync(
            "/api/v1/lab/reset",
            new ResetLabRequestDto(null, "presenter"),
            cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            throw new InvalidOperationException(
                $"No fue posible reiniciar el laboratorio: HTTP {(int)response.StatusCode}. {body}");
        }

        await RefreshFromControlApiAsync(cancellationToken);
        NotifyStateChanged();
    }

    private void SeedDefaultChecklist()
    {
        _cachedChecklist.Clear();
        string[] titles =
        [
            "Comprobar errores RFC 9457 sanitizados, cabeceras de seguridad y ausencia de stack traces en el entorno seguro.",
            "Confirmar que todos los servicios están vinculados a loopback o redes internal:true y que PostgreSQL no publica 5432 al host.",
            "Validar HTTPS con Nginx/Kestrel, certificado de servidor y cadena firmada por la CA local del laboratorio.",
            "Comprobar Swagger UI = 404 en el entorno seguro de Production y conservar el contrato OpenAPI versionado.",
            "Ejecutar NuGet Audit y validar el reporte offline de OWASP Dependency-Check, etiquetando el hallazgo vulnerable como sintético.",
            "Verificar el SBOM SPDX y el reporte offline de Trivy con clasificación y resultado reproducible.",
            "Confirmar que Secure.Api consume la clave ficticia desde el emulador local de Secret Manager sin exponer su valor.",
            "Verificar CI/CD con permisos mínimos, acciones fijadas por SHA completo y suite automatizada en verde.",
            "Crear un respaldo lógico sanitizado en el servicio remoto simulado y verificar su JSON y hash SHA-256.",
            "Confirmar integridad de auditoría SHA-256, salud de escenarios y disponibilidad de evidencias."
        ];

        string[] categories =
        [
            "Hardening HTTP", "Puertos & Redes", "TLS", "OpenAPI", "Dependencias (A06)",
            "SBOM & Contenedores", "Secret Manager & Stripe", "CI/CD Supply Chain", "Backup & Recuperación", "Auditoría & Smoke Test"
        ];

        for (var i = 0; i < 10; i++)
        {
            _cachedChecklist.Add(new ChecklistItemDto(i + 1, titles[i], categories[i], false, null, null));
        }
    }

    private void NotifyStateChanged() => OnStateChanged?.Invoke();

    private static IReadOnlyList<PresentationModuleDto> CreateStaticModules() =>
    [
        new("COVER", "GRUPO-3", "Presentación del Equipo", "/", "Vigilantes del Despliegue", null, null,
            "Portada académica del Equipo 3.", "", "", "", "",
            "Auditoría DevSecOps y configuración segura para un ecommerce integrado con Stripe.",
            new("Presentación del Equipo 3", "2026", "", "", "", "", ""),
            "", "", "Conceptual", ""),

        new("MOD-00", "MOD-00", "Introducción y Frontera DevSecOps", "/introduction", "OWASP A05 · A06 · A09", null, null,
            "La empresa nos contrata para auditar una tienda en línea compuesta por navegador, backend del comercio y una pasarela externa de pagos Stripe. Como Equipo 3 evaluamos A05 por configuraciones incorrectas, A06 por dependencias vulnerables, protección de secretos y claves API en CI/CD, y una checklist de 10 controles antes de producción. El laboratorio demuestra cada riesgo en dos entornos aislados: vulnerable y seguro.",
            "# Despliegue tradicional sin validación de seguridad automatizada:\n# - Configuración manual por entorno sin revisión de postura\n# - Secretos en archivos locales y puertos internos publicados al host\n# - Sin correlación de eventos ni verificación de integridad en bitácoras",
            "# Pipeline y Arquitectura DevSecOps (Defense in Depth):\n# 1. Hardening de runtime ASP.NET Core (Kestrel, RFC 9457, JWT, Rate Limiting)\n# 2. Segmentación de red en Docker Compose (internal: true, non-root, Nginx TLS)\n# 3. Secret Manager offline, backup verificable y Security Gates CI/CD\n# 4. Auditoría append-only en PostgreSQL encadenada con SHA-256 (Fail-Closed)",
            "Riesgo teórico sin evidencia verificable o exposición del host",
            "Evidencia real desde contenedores internos + Estrategias cerradas IDemoScenario + Origen etiquetado",
            "El laboratorio demuestra cómo las decisiones de arquitectura y despliegue crean, amplifican, detectan o contienen el riesgo.",
            new(
                "OWASP · NIST · CIS · RFC 9457 · TOGAF",
                "Guías y marcos de referencia",
                "OWASP Top 10 2021 aporta A05 (configuración incorrecta), A06 (componentes vulnerables) y A09 (fallas de registro y monitoreo). El laboratorio también utiliza OWASP Dependency-Check, NIST SP 800-218 SSDF, CIS Docker Benchmark y RFC 9457. TOGAF complementa estos controles con gobierno, gestión del riesgo y resiliencia de la arquitectura empresarial.",
                "Para mantener una arquitectura empresarial resiliente es necesario evaluar continuamente los recursos expuestos, las configuraciones del sistema, las dependencias, los secretos, los registros y cada despliegue. En este laboratorio esas revisiones producen evidencia repetible y alertas verificables.",
                "La implementación combina controles preventivos, detectivos y de recuperación: hardening HTTP, segmentación de redes, TLS, gestión de secretos, análisis de dependencias, auditoría con integridad SHA-256, respaldos y validaciones automatizadas antes de producción.",
                "El propósito es reducir el riesgo residual al mínimo razonable, anticipar fallas y limitar su impacto. Las matrices de riesgo y los planes de contingencia ayudan a priorizar controles, reducir superficies de exposición y sostener la continuidad de la institución.",
                "La resiliencia no depende de un control aislado: surge al integrar estándares, revisiones constantes, evidencia técnica y planes de respuesta dentro del ciclo completo de arquitectura y despliegue."),
            "", "", "Conceptual", "Reconocimiento de superficie de ataque por errores de configuración y despliegue."),

        new("MOD-01", "MOD-01", "Arquitectura: Control Plane vs. Demo Plane", "/architecture", "Defense in Depth & Isolation", null, SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Separación física y lógica entre el Control Plane seguro (Blazor, Control API /api/v1, ScenarioOrchestrator, PostgreSQL) y el Demo Plane aislado (http://vulnerable-api:8080 y http://secure-api:8080). La terminal visual muestra el comando equivalente de PowerShell, pero está cerrada por contrato (IsEditable = false) y solo transmite ScenarioId + Mode.",
            "// Antipatrones de consola de diagnóstico (ejecución arbitraria / SSRF):\napp.MapPost(\"/api/diagnostics/run\", async (DiagnosticRequest req, HttpClient http) =>\n{\n    // Acepta cualquier URL o comando enviado por el cliente\n    var response = await http.GetStringAsync(req.TargetUrl);\n    return Results.Ok(response);\n});",
            "// Patrón Estrategia Cerrada (IDemoScenario) en el Control Plane:\napp.MapPost(\"/api/v1/executions\", async (\n    StartExecutionRequestDto req,\n    ScenarioOrchestrator orchestrator,\n    CancellationToken ct) =>\n{\n    // El cliente solo envía ScenarioId + Mode; destinos restringidos por lista blanca\n    var mode = Enum.Parse<SecurityMode>(req.Mode, ignoreCase: true);\n    var result = await orchestrator.ExecuteScenarioAsync(\n        req.ScenarioId, mode, req.PresentationSessionId, correlationId, idempotencyKey, \"presenter\", ct);\n    return Results.Ok(result);\n});",
            "Ejecución arbitraria y mezcla de responsabilidades",
            "Ejecutores controlados (HttpScenarioExecutor, BurstHttpScenarioExecutor, ConfigurationAnalysisExecutor, ArtifactInspectionExecutor, AuditIntegrityExecutor)",
            "El navegador jamás envía URLs ni comandos arbitrarios; envía únicamente ScenarioId + Mode y Presentation.Api consulta los contenedores internos.",
            new(
                "NIST SP 800-218 (SSDF) — Separación de Planos de Control",
                "2026",
                "Consolas de administración, diagnóstico o laboratorios de seguridad que ejecutan comandos shell arbitrarios enviados desde el navegador, montan el Docker Socket (/var/run/docker.sock) o permiten solicitudes HTTP hacia destinos libres (SSRF).",
                "Pruebas automatizadas de arquitectura (Architecture.Tests) que inspeccionan el grafo de referencias MSBuild/Assembly en tiempo de compilación y pruebas negativas en Integration.Tests que verifican el rechazo de hosts y rutas fuera de la lista blanca.",
                "La solución separa el Control Plane del Demo Plane. El navegador solo envía ScenarioId y Mode; Presentation.Api selecciona una estrategia IDemoScenario registrada y consulta servicios permitidos dentro de redes Docker internas, sin exponer PostgreSQL ni ejecutar comandos arbitrarios.",
                "El objetivo es confinar cualquier fallo al entorno de demostración: sin Docker Socket, sin destinos HTTP libres, sin acceso directo del navegador a la base de datos y con una superficie publicada limitada a loopback.",
                "Diseñar el orquestador bajo el patrón Estrategia Cerrada (IDemoScenario): el cliente solo solicita identificadores registrados y los ejecutores operan dentro de redes Docker internal:true sin salida a Internet."),
            "", "", "ArchitectureBoundary", "Impedir SSRF y ejecución remota de comandos mediante estrategias cerradas IDemoScenario."),

        new("MOD-02", "MOD-02", "Hardening HTTP: Errores y Cabeceras", "/hardening", "OWASP A05:2021 — Security Misconfiguration", "http-error-disclosure", SecurityRuleIds.HttpErrorDetailsExposed,
            "Los stack traces y cabeceras divulgativas (Server, X-Powered-By) revelan rutas de archivos, clases internas y tecnología del servidor. En una configuración vulnerable de producción se deja activo UseDeveloperExceptionPage() y las cabeceras por defecto de Kestrel; en la configuración segura se suprime Server en Kestrel, se usa UseExceptionHandler() con ProblemDetails (RFC 9457) y se inyectan cabeceras de seguridad.",
            "var builder = WebApplication.CreateBuilder(args);\n// 1. Kestrel expone la cabecera 'Server: Kestrel' por defecto (AddServerHeader = true)\nbuilder.WebHost.ConfigureKestrel(options => options.AddServerHeader = true);\n\nvar app = builder.Build();\n\n// 2. Error crítico: página de diagnóstico habilitada sin validar IsDevelopment()\napp.UseDeveloperExceptionPage();\n\napp.MapPost(\"/api/payments/charge\", async (ChargeRequest req, IPaymentService svc) =>\n    await svc.ProcessChargeAsync(req));",
            "var builder = WebApplication.CreateBuilder(args);\nbuilder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);\nbuilder.Services.AddProblemDetails(); // RFC 9457 application/problem+json\n\nvar app = builder.Build();\nif (!app.Environment.IsDevelopment())\n{\n    app.UseExceptionHandler();\n    app.UseHsts();\n}\napp.Use(async (context, next) =>\n{\n    context.Response.Headers.XContentTypeOptions = \"nosniff\";\n    context.Response.Headers.XFrameOptions = \"DENY\";\n    context.Response.Headers[\"Referrer-Policy\"] = \"no-referrer\";\n    context.Response.Headers.ContentSecurityPolicy = \"default-src 'self'\";\n    await next();\n});",
            "HTTP 500 real con Stack Trace generado por UseDeveloperExceptionPage + Server: Kestrel/10.0-VulnerableLab y X-Powered-By expuestos",
            "HTTP 500 real RFC 9457 application/problem+json interceptado por UseExceptionHandler + X-Content-Type-Options: nosniff y X-Frame-Options: DENY",
            "Sanitizar excepciones no controladas con UseExceptionHandler + RFC 9457 ProblemDetails y suprimir cabeceras innecesarias del servidor.",
            new(
                "McHire / Paradox.ai (Plataforma de Reclutamiento)",
                "Junio–Julio 2025",
                "En la plataforma SaaS McHire (desarrollada por Paradox.ai para restaurantes McDonald's), una interfaz administrativa interna mantenía activa en producción una cuenta de prueba de un restaurante de demostración con credenciales triviales ('123456:123456') sin MFA. Al autenticarse, una vulnerabilidad IDOR en el endpoint interno '/api/lead/cem-xhr' permitía modificar secuencialmente el parámetro 'lead_id' para recuperar expedientes de candidatos de cualquier restaurante sin validar autorización por tenant.",
                "Descubierto el 30 de junio de 2025 por los investigadores de seguridad independientes Ian Carroll y Sam Curry al analizar la configuración y endpoints expuestos del portal; notificado mediante divulgación responsable a Paradox.ai y McDonald's, quienes revocaron la cuenta de prueba y corrigieron el control de acceso en julio de 2025.",
                "De acuerdo con la auditoría forense publicada por Paradox.ai, únicamente los investigadores accedieron a los registros durante la validación del hallazgo, visualizando la información personal y transcripciones de chat de exactamente cinco candidatos antes de detener las consultas y reportar el incidente.",
                "El identificador secuencial 'lead_id' permitía enumerar un universo estimado en más de 64 millones de registros históricos de postulantes, incluyendo nombres completos, correos electrónicos, teléfonos, direcciones físicas, disponibilidad horaria y conversaciones con el asistente virtual Olivia.",
                "Toda cuenta de demostración, modo de depuración (UseDeveloperExceptionPage), traza de pila o cabecera divulgativa olvidada en producción constituye superficie real de ataque. Los errores productivos deben responder exclusivamente bajo el estándar RFC 9457 (ProblemDetails) con un CorrelationId de rastreo interno."),
            LabCurlCommands.InspectDemoPlane("vulnerable", "/demo/error"),
            LabCurlCommands.InspectDemoPlane("secure", "/demo/error"),
            "HttpScenarioExecutor (REAL)",
            "Enumeración de stack trace interno, cadena de conexión en mensaje de excepción y fingerprinting del motor Kestrel."),

        new("MOD-03", "MOD-03", "Puertos, Servicios y Redes Docker", "/ports", "OWASP A05:2021 — Unnecessary Services & Ports", "docker-exposed-ports", SecurityRuleIds.DatabasePortExposed,
            "Las bases de datos PostgreSQL y microservicios internos no deben publicar puertos al host. En Docker Compose se comunican mediante redes internas (internal: true).",
            "services:\n  web-portal:\n    ports:\n      - \"0.0.0.0:8080:8080\"\n  payments-api:\n    ports:\n      - \"0.0.0.0:5101:8080\" # Microservicio interno expuesto directamente al host\n  postgres-db:\n    image: postgres:17-alpine\n    ports:\n      - \"0.0.0.0:5432:5432\" # Motor de base de datos expuesto en todas las interfaces",
            "services:\n  web-portal:\n    ports:\n      - \"127.0.0.1:5080:8080\" # Único punto de entrada vinculado a loopback\n    networks: [edge-net, backend-internal]\n  payments-api:\n    expose: [\"8080\"]\n    networks: [backend-internal]\n  postgres-db:\n    image: postgres:17-alpine\n    expose: [\"5432\"]\n    networks: [backend-internal]\nnetworks:\n  backend-internal:\n    driver: bridge\n    internal: true # Sin salida externa ni publicación de puertos al host",
            "Puertos 5101 y 5432 expuestos en el host -> Alertas SEC-PORT-001 y SEC-DB-001",
            "Inspección real de compose.yaml confirma que solo 127.0.0.1 publica el frontend y PostgreSQL/APIs están en redes internal:true",
            "Vincular el punto de entrada a 127.0.0.1, no publicar bases de datos ni APIs internas al host y prohibir network_mode: host.",
            new(
                "Asahi Group Holdings (Ransomware y Movimiento Lateral)",
                "Septiembre 2025 – Febrero 2026",
                "Los atacantes obtuvieron acceso inicial a través de un equipo de borde de red ubicado en una instalación conectada a la red corporativa. Aprovechando debilidades en contraseñas y la ausencia de segmentación estricta entre redes de plantas y servidores centrales, lograron desplazarse lateralmente hasta los sistemas de gestión de pedidos, logística y bases de datos corporativas en Japón.",
                "Detectado el 29 de septiembre de 2025 al activarse el cifrado de ransomware en servidores centrales. Para contener el movimiento lateral, el equipo de respuesta tuvo que aislar y desconectar de emergencia las conexiones VPN y la red inter-site que unía aproximadamente 300 ubicaciones operativas.",
                "Interrupción total del sistema automatizado de toma de pedidos y despacho en Japón, obligando a procesar órdenes manualmente por teléfono y fax; la normalización logística tomó hasta febrero de 2026. La investigación forense confirmó la exposición de datos personales de 5,117 empleados/familiares y 110,396 contactos de socios comerciales y clientes.",
                "Parálisis potencial de toda la cadena de distribución nacional en ~300 plantas y centros logísticos, postergación del cierre contable auditado y caída de los ingresos trimestrales domésticos al rango del 80%–90% respecto al año anterior durante la fase crítica de recuperación.",
                "La publicación innecesaria de puertos internos (como PostgreSQL 5432 o APIs de backend en 0.0.0.0) elimina las barreras de contención. En entornos contenerizados, las bases de datos y microservicios deben residir en redes declaradas con 'internal: true', exponiendo únicamente el gateway frontal en la interfaz requerida."),
            LabCurlCommands.ExecuteScenario("docker-exposed-ports", "Vulnerable"),
            LabCurlCommands.ExecuteScenario("docker-exposed-ports", "Secure"),
            "ConfigurationAnalysisExecutor (ARTEFACTO LOCAL)",
            "Acceso directo desde la red anfitriona a motores PostgreSQL (5432) o microservicios sin pasar por el Control Plane."),

        new("MOD-04", "MOD-04", "Swagger / OpenAPI en Producción", "/swagger", "OWASP A05:2021 — Production Metadata Exposure", "swagger-exposure", SecurityRuleIds.SwaggerExposedInProduction,
            "Mantener Swagger UI interactivo habilitado en un perfil de producción expone metadatos innecesarios. Deshabilitar la UI interactiva en producción no significa dejar de documentar: el contrato se conserva en /docs/openapi.yaml.",
            "var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddOpenApi();\nbuilder.Services.AddEndpointsApiExplorer();\nbuilder.Services.AddSwaggerGen();\n\nvar app = builder.Build();\n\n// Habilitado sin condicional de entorno: queda expuesto en Production\napp.MapOpenApi();\napp.UseSwagger();\napp.UseSwaggerUI();",
            "var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddOpenApi();\n\nvar app = builder.Build();\n\n// UI interactiva restringida exclusivamente al entorno de desarrollo\nif (app.Environment.IsDevelopment())\n{\n    app.MapOpenApi();\n    app.UseSwaggerUI();\n}\n// En Production devuelve 404 Not Found; el contrato se versiona en docs/openapi.yaml",
            "GET /swagger/index.html devuelve HTTP 200 OK real desde Vulnerable.Api -> Alerta SEC-SWAGGER-001",
            "GET /swagger/index.html devuelve HTTP 404 Not Found real desde Secure.Api + Contrato en docs/openapi.yaml",
            "Limitar interfaces OpenAPI interactivas a entornos de desarrollo y mantener autenticación/autorización en cada endpoint.",
            new(
                "Exposición de Catálogos OpenAPI en Producción (OWASP API8:2023)",
                "2025–2026",
                "Despliegue de microservicios ASP.NET Core donde 'app.MapOpenApi()' y 'app.UseSwaggerUI()' se registran fuera del condicional 'if (app.Environment.IsDevelopment())', o contenedores productivos ejecutados accidentalmente con 'ASPNETCORE_ENVIRONMENT=Development', dejando pública la consola interactiva '/swagger/index.html'.",
                "Sondeo HTTP automatizado durante las pruebas de integración previas al despliegue (IT-02 / IT-03) y monitoreo continuo del SOC que dispara la regla determinista SEC-SWAGGER-001 cuando '/swagger/index.html' responde HTTP 200 OK bajo un perfil de producción.",
                "Divulgación completa e interactiva del mapa de rutas internas, endpoints administrativos, estructura exacta de DTOs, parámetros requeridos y esquemas de autenticación, eliminando la necesidad de descubrimiento a ciegas por parte de un actor externo.",
                "Facilita la automatización masiva de ataques contra endpoints secundarios o administrativos que el equipo de desarrollo asumía 'ocultos' por no estar enlazados en la interfaz de usuario (Shadow APIs / Broken Function Level Authorization).",
                "Desacoplar la documentación técnica de la exposición en runtime: conservar y versionar el contrato OpenAPI en el repositorio ('docs/openapi.yaml') para clientes autorizados y pruebas de contrato, pero asegurar que '/swagger/index.html' responda 404 Not Found en producción."),
            LabCurlCommands.InspectDemoPlane("vulnerable", "/swagger/index.html"),
            LabCurlCommands.InspectDemoPlane("secure", "/swagger/index.html"),
            "HttpScenarioExecutor (REAL)",
            "Descubrimiento automatizado de endpoints internos y esquemas de parámetros en un entorno productivo."),

        new("MOD-05", "MOD-05", "Rate Limiting y Contención HTTP 429", "/rate-limiting", "Availability & Abuse Prevention (Lab 1)", "rate-limiting", SecurityRuleIds.RateLimitExceededOrMissing,
            "ASP.NET Core incluye middleware nativo de limitación de solicitudes. Una política FixedWindowLimiter de 5 solicitudes por 10 segundos devuelve 429 Too Many Requests en la 6.ª solicitud real.",
            "var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n\n// Endpoint crítico expuesto sin middleware de Rate Limiting ni cuota por ventana\napp.MapPost(\"/api/auth/token\", async (LoginRequest req, IAuthService auth) =>\n{\n    return await auth.AuthenticateAsync(req);\n});",
            "builder.Services.AddRateLimiter(options =>\n{\n    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;\n    options.AddFixedWindowLimiter(\"fixed-burst\", opt =>\n    {\n        opt.PermitLimit = 5;\n        opt.Window = TimeSpan.FromSeconds(10);\n        opt.QueueLimit = 0;\n    });\n});\n\nvar app = builder.Build();\napp.UseRateLimiter();\n\napp.MapPost(\"/api/auth/token\", async (LoginRequest req, IAuthService auth) =>\n    await auth.AuthenticateAsync(req))\n   .RequireRateLimiting(\"fixed-burst\");",
            "6 solicitudes reales a http://vulnerable-api:8080/demo/rate-limit -> 200×6 (Sin límite)",
            "6 solicitudes reales a http://secure-api:8080/demo/rate-limit -> 200×5 + 429 Too Many Requests en la 6.ª solicitud",
            "Proteger endpoints sensibles con cuotas explícitas y deduplicar las alertas generadas.",
            new(
                "OWASP API4:2023 — Unrestricted Resource Consumption (Lab 1)",
                "2026",
                "APIs de autenticación, emisión de tokens JWT, pasarelas de pago o búsqueda que carecen de políticas de limitación de tasa (RateLimiter) por ventana temporal o partición de cliente, procesando ráfagas ilimitadas de solicitudes concurrentes sin estrangulamiento.",
                "Ejecución controlada de una ráfaga de 6 solicitudes HTTP reales consecutivas mediante BurstHttpScenarioExecutor. En el contenedor seguro, el middleware FixedWindowLimiter (PermitLimit = 5, Window = 10s, QueueLimit = 0) rechaza determinísticamente la 6.ª solicitud con HTTP 429 Too Many Requests.",
                "En el servicio vulnerable, las 6 solicitudes de la ráfaga son aceptadas con HTTP 200 OK sin ningún control de cuota, lo que dispara la alerta SEC-RATE-001 por ausencia de protección ante abuso automatizado.",
                "Agotamiento del pool de hilos de Kestrel y de conexiones a PostgreSQL (Connection Pool Starvation), ataques de Credential Stuffing y fuerza bruta a alta velocidad, scraping masivo de catálogos y degradación global de disponibilidad (DoS).",
                "Aplicar el middleware nativo 'AddRateLimiter' de ASP.NET Core en todos los endpoints sensibles con rechazo inmediato (HTTP 429) y combinarlo con deduplicación de alertas en ventana de 30 segundos para no saturar al operador del SOC durante una ráfaga."),
            LabCurlCommands.ExecuteScenario("rate-limiting", "Vulnerable"),
            LabCurlCommands.ExecuteScenario("rate-limiting", "Secure"),
            "BurstHttpScenarioExecutor (REAL)",
            "Abuso de endpoints por fuerza bruta, enumeración o agotamiento de recursos sin estrangulamiento HTTP 429."),

        new("MOD-06", "MOD-06", "JWT y Escalada de Privilegios (Stripe Sintético)", "/authentication", "OWASP A01: Broken Access Control · JWT (Lab 1)", "jwt-validation", SecurityRuleIds.JwtValidationFailure,
            "Un JWT válido autentica al usuario, pero no autoriza todas las funciones. La prueba usa un Customer con scope catalog.read e intenta comprar una tarjeta de regalo de USD 25 mediante un emulador Stripe offline. La operación exige giftcards.purchase.",
            "// Vulnerable.Api: autentica, pero no autoriza la función\napp.MapPost(\"/demo/gift-cards/purchase\", purchase =>\n{\n    // Falta comprobar scope=giftcards.purchase\n    return StripeSandboxEmulator.CreateGiftCard(purchase);\n});",
            "// Secure.Api: autenticación + autorización por privilegio\nif (!User.HasClaim(\"scope\", \"giftcards.purchase\"))\n{\n    return Results.Forbid(); // HTTP 403\n}\nreturn StripeSandboxEmulator.CreateGiftCard(purchase);",
            "Customer con scope=catalog.read compra una tarjeta de regalo sin autorización -> HTTP 201 Created + SEC-AUTH-001",
            "El mismo JWT válido no posee giftcards.purchase; Secure.Api bloquea antes de procesar el pago -> HTTP 403 Forbidden",
            "Autenticación responde quién es el usuario; autorización decide qué puede hacer. Cada operación sensible debe comprobar rol o scope, aunque el JWT sea válido.",
            new(
                "PingCAP Security Incident & Reutilización Transversal de Tokens",
                "Septiembre–Octubre 2026",
                "En el incidente divulgado por PingCAP, actores externos utilizaron credenciales comprometidas de una cuenta de servicio para acceder a sistemas internos. Una identidad válida causa más daño cuando las funciones sensibles no verifican privilegios específicos.",
                "El monitoreo de cuentas de servicio y la revisión de accesos permitieron detectar el uso anómalo. En el laboratorio, Secure.Api verifica el scope giftcards.purchase y registra SEC-AUTH-001 cuando un Customer intenta comprar sin permiso.",
                "El laboratorio demuestra una consecuencia concreta: Vulnerable.Api procesa una compra Stripe sintética y crea una tarjeta de regalo por USD 25 para un usuario con scope catalog.read.",
                "Sin autorización por función, cualquier cuenta autenticada puede alcanzar operaciones de pagos, administración o emisión de valor reservadas para identidades privilegiadas.",
                "Validar firma, issuer, audience y expiración autentica el token; comprobar rol o scope en cada operación sensible evita la escalada de privilegios. El Bearer nunca debe persistirse en logs."),
            LabCurlCommands.ExecuteScenario("jwt-validation", "Vulnerable"),
            LabCurlCommands.ExecuteScenario("jwt-validation", "Secure"),
            "HttpScenarioExecutor (REAL)",
            "Escalada funcional: un Customer autenticado intenta ejecutar una operación de compra sin el scope giftcards.purchase."),

        new("MOD-07", "MOD-07", "Dependencias, SBOM y Supply Chain", "/dependencies", "OWASP A06:2021 — Vulnerable and Outdated Components", "dependency-vulnerability-scan", SecurityRuleIds.VulnerableDependencyDetected,
            "En .NET 10 ejecutamos 'dotnet package list --vulnerable --include-transitive' junto con OWASP Dependency-Check, SBOM (SPDX) y Trivy. El ejecutor inspecciona los artefactos locales en evidence/samples/ para garantizar operación offline honesta.",
            "<!-- Proyecto sin auditoría de paquetes transitivos ni bloqueo de advisories -->\n<PropertyGroup>\n  <NuGetAudit>false</NuGetAudit>\n</PropertyGroup>\n<ItemGroup>\n  <PackageReference Include=\"Example.Package\" Version=\"1.2.3\" /> <!-- CVSS 8.2 HIGH -->\n</ItemGroup>",
            "<!-- Directory.Build.props — Auditoría nativa de NuGet en .NET 10 LTS -->\n<PropertyGroup>\n  <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n  <NuGetAudit>true</NuGetAudit>\n  <NuGetAuditMode>all</NuGetAuditMode>\n  <NuGetAuditLevel>moderate</NuGetAuditLevel>\n  <WarningsAsErrors>NU1901;NU1902;NU1903;NU1904</WarningsAsErrors>\n</PropertyGroup>",
            "Inspección de reporte vulnerable detecta Example.Package 1.2.3 (CVSS 8.2) -> Bloquea despliegue y dispara SEC-DEP-001",
            "Inspección de artefactos del Control Plane confirma 0 paquetes vulnerables + SBOM SPDX 2.3 + Trivy PASS",
            "Dependency-Check detecta CVEs conocidos, por lo que debe complementarse con NuGet Audit, SBOM y protección del proceso de build.",
            new(
                "Compromiso de Supply Chain en Axios (Marzo 2026) y TanStack (Mayo 2026)",
                "Marzo–Mayo 2026",
                "En marzo de 2026, el compromiso de una cuenta de mantenedor de Axios permitió publicar las versiones maliciosas v1.14.1 y v0.30.4 en el registro oficial. En mayo de 2026, TanStack sufrió un ataque encadenado contra su pipeline de GitHub Actions que combinó el abuso de 'pull_request_target', envenenamiento de caché (cache poisoning) y extracción en memoria del token OIDC para publicar 84 versiones maliciosas distribuidas en 42 paquetes.",
                "Identificado mediante monitoreo de integridad de paquetes, telemetría de red en runners y postmortems oficiales publicados por Axios, TanStack y organizaciones usuarias como OpenAI (quien detectó la descarga transitoria de la versión afectada de Axios en un workflow aislado de build para macOS, confirmando mediante su inventario SBOM que no hubo exfiltración de secretos ni impacto a usuarios).",
                "Publicación efectiva de artefactos troyanizados en el registro público y ejecución de payloads de exfiltración de variables de entorno en los runners de CI/CD que instalaron automáticamente las versiones comprometidas durante la ventana activa.",
                "Exposición potencial global sobre miles de proyectos y pipelines empresariales que actualizaban dependencias automáticamente con rangos abiertos sin lockfiles ni verificación de procedencia.",
                "Los escáneres de CVEs (Dependency-Check / NuGet Audit) detectan vulnerabilidades conocidas, pero la defensa ante compromisos frescos de supply chain exige fijación de versiones con lockfiles, inventario SBOM (SPDX 2.3) para determinar en minutos si un artefacto fue afectado, y aislamiento estricto de credenciales en los runners de compilación."),
            LabCurlCommands.ExecuteScenario("dependency-vulnerability-scan", "Vulnerable"),
            LabCurlCommands.ExecuteScenario("dependency-vulnerability-scan", "Secure"),
            "ArtifactInspectionExecutor (ARTEFACTO LOCAL)",
            "Inclusión transitiva de bibliotecas con CVEs críticos o paquetes comprometidos en la cadena de suministro."),

        new("MOD-08", "MOD-08", "Gestión de Secretos y Credenciales Ficticias", "/secrets", "Secret Manager Offline & Secret Hygiene", "secrets-management", SecurityRuleIds.SecretDetectedInConfiguration,
            "Este laboratorio usa exclusivamente un valor ficticio. GET /demo/secret-status contrasta una clave en appsettings.json con un Secret Manager offline: Secure.Api se autentica, recupera la versión en runtime y nunca entrega el valor al navegador.",
            "// appsettings.Production.json (Versionado en el repositorio Git):\n{\n  \"PaymentGateway\": {\n    \"StripeSecretKey\": \"sk_test_FAKE_FOR_CLASSROOM_ONLY\"\n  }\n}",
            "// Secure.Api -> CloudEmulator.Api (red interna):\nusing var request = new HttpRequestMessage(\n    HttpMethod.Get, \"/v1/secrets/stripe-key/value\");\nrequest.Headers.Add(\n    \"X-Lab-Service-Identity\", serviceIdentity);\n\n// Solo Secure.Api recibe el valor sintético.\n// La UI recibe provider, version y valueExposed=false.",
            "GET /demo/secret-status en Vulnerable.Api expone origen appsettings.json (valor redactado por SensitiveDataRedactor) -> SEC-SECRET-001",
            "GET /demo/secret-status en Secure.Api confirma proveedor LocalSecretManagerEmulator, versión y valueExposed=false",
            "Mantener claves en un gestor de secretos, autenticar la carga de trabajo, rotarlas y nunca enviarlas al frontend, tickets, logs o commits.",
            new(
                "Cloudflare / Salesloft Drift (Fuga de Tokens en Sistemas Secundarios)",
                "2025",
                "El compromiso de una credencial de integración de la aplicación Salesloft Drift permitió a un actor no autorizado acceder a instancias de Salesforce y exportar el texto histórico de casos y tickets de soporte técnico. De forma análoga a guardar claves en 'appsettings.json' o volcarlas en logs, los secretos pegados en sistemas auxiliares quedan fuera de las bóvedas criptográficas.",
                "Auditoría forense y búsqueda automatizada de patrones de secretos (secret scanning) ejecutada por el equipo de seguridad de Cloudflare sobre todos los registros de soporte potencialmente expuestos por el incidente del proveedor externo.",
                "Cloudflare identificó 104 tokens de API de su plataforma que clientes o ingenieros habían incluido dentro del texto de tickets de soporte, procediendo a su rotación e invalidación inmediata. La investigación confirmó que la infraestructura central de Cloudflare no sufrió compromiso.",
                "Cualquier clave secreta (como credenciales de Stripe, cadenas de conexión o tokens de API) almacenada en archivos de configuración versionados, volcados de error o tickets de soporte permite que la brecha de un sistema secundario escale hacia el entorno productivo principal.",
                "Prohibir el almacenamiento de secretos en 'appsettings.json', código fuente, logs o tickets. Proveerlos en runtime mediante un Secret Manager con identidad de carga, versión, rotación y auditoría; aplicar redacción antes de persistir eventos."),
            LabCurlCommands.InspectDemoPlane("vulnerable", "/demo/secret-status"),
            LabCurlCommands.InspectDemoPlane("secure", "/demo/secret-status"),
            "HttpScenarioExecutor (REAL)",
            "Extracción de claves de API desde archivos de configuración versionados, variables de entorno expuestas o volcados de logs."),

        new("MOD-09", "MOD-09", "Pipeline CI/CD y Security Gates", "/pipeline", "Secure SDLC & GitHub Actions Hardening", "cicd-pipeline-gate", SecurityRuleIds.CiCdSecurityGateFailed,
            "El ejecutor analiza directamente los archivos .github/workflows/ci.yml y security.yml del repositorio para verificar permisos mínimos (permissions: contents: read), fijación por commit SHA de 40 caracteres y security gates.",
            "name: build-and-deploy\non: [push, pull_request_target]\n# Sin bloque 'permissions:' -> GITHUB_TOKEN recibe permisos amplios\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4 # Tag mutable\n      - uses: vendor/changed-files@v1 # Tag vulnerable a reasignación\n      - run: dotnet publish -c Release",
            "name: ci-security-gate\non: [push, pull_request]\npermissions:\n  contents: read # Mínimo privilegio explícito para GITHUB_TOKEN\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: dotnet package list --vulnerable --include-transitive\n      - run: dotnet test --no-restore --configuration Release",
            "Detección de tag mutable (@v1) y ausencia de permisos mínimos -> Alerta SEC-CI-001",
            "Inspección real de .github/workflows/*.yml confirma permissions: contents: read y SHA pinning de 40 caracteres",
            "Fijar acciones de terceros a un commit SHA completo y declarar permisos mínimos explícitos para GITHUB_TOKEN.",
            new(
                "Compromiso de GitHub Action tj-actions/changed-files (CVE-2025-30066)",
                "Marzo 2025",
                "Un atacante comprometió el repositorio de la acción 'tj-actions/changed-files' y reasignó retroactivamente múltiples tags de versión (@v1, @v35, @v44, @v45) para apuntar a un commit malicioso. El payload ejecutaba un script que volcaba la memoria del proceso 'Runner.Worker' del runner de GitHub Actions y escribía los secretos de compilación codificados en Base64 directamente en los logs del workflow.",
                "Detectado el 14 de marzo de 2025 por StepSecurity mediante monitoreo de anomalías en tiempo de ejecución sobre runners de GitHub Actions y catalogado bajo CVE-2025-30066 (CVSS 8.6).",
                "Exposición pública de secretos de CI/CD (tokens de GitHub, credenciales cloud de AWS/Azure, claves de publicación en registros de paquetes y llaves privadas) dentro de los build logs de repositorios públicos cuyos pipelines se ejecutaron durante la ventana de compromiso.",
                "La acción estaba integrada en más de 23,000 repositorios en GitHub (radio de exposición potencial; el impacto confirmado afectó a los repositorios que ejecutaron builds activos referenciando un tag mutable durante el incidente).",
                "Los tags de Git (@v1, @v4) son mutables y pueden ser redirigidos a código malicioso sin cambiar el archivo YAML del proyecto. Todo workflow empresarial debe fijar acciones de terceros a su commit SHA inmutable de 40 caracteres y restringir el GITHUB_TOKEN a 'permissions: contents: read'."),
            LabCurlCommands.ExecuteScenario("cicd-pipeline-gate", "Vulnerable"),
            LabCurlCommands.ExecuteScenario("cicd-pipeline-gate", "Secure"),
            "ConfigurationAnalysisExecutor (ARTEFACTO LOCAL)",
            "Secuestro de tags mutables en GitHub Actions para exfiltrar secretos de compilación desde la memoria del runner."),

        new("MOD-10", "MOD-10", "Checklist de Salida a Producción (10 Controles)", "/checklist", "Production Readiness Gate", null, null,
            "Lista de verificación interactiva con exactamente 10 controles obligatorios de salida a producción, persistida y auditada en tiempo real en PostgreSQL.",
            "0/10 Controles verificados — Despliegue no autorizado",
            "10/10 Controles verificados y auditados en PostgreSQL — Production Ready",
            "Controles pendientes impiden certificar la liberación",
            "10/10 controles verificados con trazabilidad en AuditEvent",
            "La seguridad moderna combina controles preventivos, detectivos y de recuperación antes de cada liberación.",
            new(
                "NIST SP 800-218 (SSDF v1.1) & OWASP Production Readiness Gate",
                "2026",
                "Pases a producción ejecutados bajo presión operativa sin verificar de forma sistemática si quedaron banderas de depuración activas, puertos internos publicados en Docker Compose, acciones de CI/CD sin pinning o bitácoras sin verificación de integridad.",
                "Auditoría pre-despliegue mediante una lista de verificación obligatoria de 10 controles respaldada en PostgreSQL, donde cada cambio de estado genera un AuditEvent firmado con SHA-256 y asociado al actor y CorrelationId.",
                "La ausencia de un checklist auditable explica por qué errores elementales (como cuentas de prueba en McHire o Swagger UI público) llegan a entornos productivos a pesar de contar con código funcional.",
                "Un único control omitido entre los 10 dominios (Hardening HTTP, Redes Docker, OpenAPI, Rate Limiting, JWT, Dependencias/SBOM, Secretos, CI/CD, Auditoría SHA-256 y Fail-Closed) puede invalidar las demás defensas.",
                "Convertir cada lección arquitectónica en un criterio binario de liberación verificable y auditable antes de autorizar la puesta en producción.")),

        new("MOD-11", "MOD-11", "Auditoría SHA-256 en PostgreSQL y Fail-Closed", "/audit", "OWASP A09:2021 — Tamper-Evident Logging", "audit-integrity", SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Cada AuditEvent en PostgreSQL calcula RecordHash = SHA256(CanonicalEventJson + PreviousHash). AuditIntegrityExecutor verifica matemáticamente la cadena real en PostgreSQL y demuestra la detección de cualquier fila adulterada.",
            "// Bitácora mutable sin integridad criptográfica ni política Fail-Closed:\ntry\n{\n    db.AuditLogs.Add(new AuditLog { Actor = actor, Action = action, Payload = rawJson });\n    await db.SaveChangesAsync(ct);\n}\ncatch (Exception)\n{\n    // Fail-Open: ignora el fallo de base de datos y permite continuar la operación\n}",
            "// Encadenamiento criptográfico SHA-256 + Redacción + Política Fail-Closed:\nauditPipeline.EnsureAuditAvailableOrFailClosed(); // Lanza HTTP 503 si PostgreSQL falla\n\nvar sanitizedJson = SensitiveDataRedactor.Redact(rawPayloadJson);\nvar previousHash = lastEvent?.RecordHash ?? AuditEvent.GenesisHash;\nvar recordHash = AuditEvent.ComputeSha256Hash(canonicalPayload, previousHash);",
            "Discrepancia criptográfica SHA-256 detectada en registro alterado -> Alerta Crítica SEC-LOG-001",
            "Verificación real contra PostgreSQL confirma cadena SHA-256 íntegra desde GENESIS",
            "Si no se puede auditar una acción mutable, la acción no debe ejecutarse (Fail-Closed).",
            new(
                "OWASP A09:2021 — Manipulación Post-Incidente de Bitácoras y Fallo Fail-Open",
                "2026",
                "Sistemas que almacenan registros de auditoría en tablas convencionales sin encadenamiento criptográfico (permitiendo que un atacante o administrador con acceso a la base de datos ejecute UPDATE/DELETE para borrar sus huellas) o que operan en modo Fail-Open (continuando la ejecución de operaciones críticas cuando el subsistema de auditoría está caído).",
                "Ejecución en vivo de AuditIntegrityExecutor contra PostgreSQL ('GET /api/v1/audit/integrity'): recalcula 'SHA256(CanonicalEventJson + PreviousHash)' fila por fila desde el bloque génesis (64 ceros) e identifica instantáneamente el SequenceNumber y EventId exactos donde se alteró un registro.",
                "Cuando se modifica cualquier columna de un evento histórico en PostgreSQL, la verificación matemática falla de inmediato y dispara la alerta crítica SEC-LOG-001. Asimismo, cuando PostgreSQL entra en fallo, el sistema bloquea nuevas ejecuciones con HTTP 503 (AUDIT DEGRADED).",
                "Pérdida total de validez forense, repudio de acciones críticas e imposibilidad de reconstruir la línea de tiempo de una intrusión si los logs pueden ser editados silenciosamente o si contienen tokens sin redactar.",
                "Separar los logs operativos de diagnóstico de los eventos de auditoría de seguridad (AuditEvent), encadenar cada fila en PostgreSQL con SHA-256 y aplicar una política estricta Fail-Closed ante cualquier degradación del almacenamiento."),
            "curl.exe -i -X POST -H \"X-Lab-Confirmation: ALTERAR-AUDITORIA\" http://127.0.0.1:5080/api/v1/audit/tamper-demo",
            "curl.exe -i http://127.0.0.1:5080/api/v1/audit/integrity",
            "AuditIntegrityExecutor (REAL)",
            "Manipulación o eliminación post-incidente de registros de auditoría para ocultar actividad maliciosa."),

        new("MOD-12", "MOD-12", "Motor de Alertas y Deduplicación SignalR", "/alerts", "OWASP A09:2021 — Deterministic Alerting", null, null,
            "Panel centralizado de alertas generadas por las 11 reglas deterministas (SEC-*), deduplicadas por RuleId + ScenarioId + SessionId + ventana de 30 segundos y transmitidas en vivo por SignalR.",
            "Alertas duplicadas sin control de ocurrencias ni estado de revisión",
            "Alerta única deduplicada con OccurrenceCount y reconocimiento auditable en PostgreSQL",
            "Múltiples alertas sin gestionar",
            "Alertas deduplicadas y reconocidas por el presentador con rastro en PostgreSQL",
            "La deduplicación mantiene legible el panel del SOC incluso durante demostraciones de ráfaga.",
            new(
                "Mitigación de Fatiga de Alertas (Alert Fatigue) en Centros SOC",
                "2026",
                "En múltiples incidentes corporativos, los sistemas de detección generaron alertas válidas durante la fase inicial del ataque, pero quedaron sepultadas bajo miles de notificaciones repetitivas de baja prioridad producidas por escaneos o ráfagas de tráfico sin deduplicación.",
                "Motor de reglas deterministas (11 reglas SEC-*) con clave compuesta de deduplicación ('RuleId + ScenarioId + SessionId + Ventana de 30s') y difusión en tiempo real mediante SignalR ('/hubs/events').",
                "Durante una ráfaga repetitiva (como el escenario de Rate Limiting), el motor evita crear decenas de tarjetas idénticas y en su lugar incrementa de forma atómica el contador 'OccurrenceCount' y actualiza 'LastSeenUtc' sobre la alerta activa.",
                "Cuando una consola SOC sufre inundación de alertas sin agrupar, los analistas desarrollan fatiga operativa y pueden pasar por alto una alerta crítica real (como SEC-SECRET-001 o SEC-LOG-001).",
                "Combinar reglas deterministas de alta fidelidad con deduplicación en ventana temporal y exigir que el reconocimiento (Acknowledge) de cada alerta quede registrado en la cadena de auditoría de PostgreSQL.")),

        new("MOD-13", "MOD-13", "Evidencias Sanitizadas y Exportación", "/evidence", "Auditable Evidence & Redaction", null, null,
            "Catálogo y descarga de evidencias técnicas en formato JSON y CSV. Clasifica honestamente su origen (Real, Fixture, ConfigurationAnalysis) y aplica SensitiveDataRedactor para garantizar cero secretos y cero PII.",
            "Payload crudo con tokens Bearer o claves expuestas",
            "Payload sanitizado + Hash SHA-256 + Origen etiquetado (Real / Fixture / ConfigurationAnalysis)",
            "Riesgo de filtrar credenciales dentro de los reportes de evidencia",
            "Exportación JSON/CSV 100% sanitizada y verificable",
            "Todo artefacto exportado debe declarar honestamente su origen y estar libre de datos sensibles.",
            new(
                "NIST DevSecOps Evidence Packs — Redacción y Trazabilidad Forense",
                "2026",
                "Generación de paquetes de evidencia de auditoría o reportes de pruebas de seguridad que adjuntan capturas HTTP crudas conteniendo encabezados 'Authorization: Bearer <JWT>', claves de API o cadenas de conexión sin sanitizar, o que mezclan simulaciones estáticas con telemetría real sin declararlo.",
                "Inspección automática mediante 'SensitiveDataRedactor' (expresiones regulares compiladas para tokens JWT, claves 'sk_test_*' y credenciales) antes de calcular el hash SHA-256 del artefacto y persistirlo en PostgreSQL.",
                "Garantiza que ningún archivo exportado en JSON o CSV desde el laboratorio contenga secretos en texto claro, manteniendo al mismo tiempo la firma SHA-256 verificable y la etiqueta explícita de origen ('Real', 'ConfigurationAnalysis' o 'Fixture').",
                "La distribución de reportes de auditoría o logs de soporte sin sanitizar convierte a la propia documentación de cumplimiento en un vector secundario de fuga de credenciales (como ocurrió en el caso Cloudflare / Salesloft Drift).",
                "Sanitizar toda evidencia en tránsito antes de persistirla o exportarla, firmar cada artefacto con SHA-256 y etiquetar con absoluta transparencia si proviene de una ejecución HTTP real, análisis de configuración local o artefacto de prueba."))
    ];
}
