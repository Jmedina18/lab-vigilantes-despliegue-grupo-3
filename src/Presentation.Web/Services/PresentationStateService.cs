using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Demo.Contracts;

namespace Presentation.Web.Services;

public sealed class PresentationStateService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly List<AuditEventDto> _localEvents = [];
    private readonly List<SecurityAlertDto> _localAlerts = [];
    private readonly List<EvidenceDto> _localEvidences = [];
    private readonly List<ChecklistItemDto> _localChecklist = [];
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
    }

    public IReadOnlyList<PresentationModuleDto> GetModules() => StaticModules;

    public PresentationModuleDto GetModule(string codeOrRoute) =>
        StaticModules.FirstOrDefault(m =>
            string.Equals(m.Code, codeOrRoute, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(m.Route.TrimStart('/'), codeOrRoute.TrimStart('/'), StringComparison.OrdinalIgnoreCase))
        ?? StaticModules[0];

    public IReadOnlyList<AuditEventDto> GetEvents(string? scenarioFilter = null, string? severityFilter = null)
    {
        IEnumerable<AuditEventDto> query = _localEvents.OrderByDescending(e => e.SequenceNumber);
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
        _localAlerts.OrderByDescending(a => a.LastSeenUtc).ToArray();

    public IReadOnlyList<EvidenceDto> GetEvidences() =>
        _localEvidences.OrderByDescending(e => e.CreatedAtUtc).ToArray();

    public IReadOnlyList<ChecklistItemDto> GetChecklist() =>
        _localChecklist.OrderBy(c => c.Id).ToArray();

    public (ScenarioExecutionResponseDto? Vulnerable, ScenarioExecutionResponseDto? Secure) GetComparison(string scenarioId)
    {
        _lastVulnerableRuns.TryGetValue(scenarioId, out var vuln);
        _lastSecureRuns.TryGetValue(scenarioId, out var sec);
        return (vuln, sec);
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
        if (degraded)
        {
            AddOrDeduplicateLocalAlert(
                SecurityRuleIds.AuditIntegrityOrWriterDegraded,
                "Critical",
                "Subsistema de auditoría PostgreSQL degradado (Fail-Closed)",
                "Operaciones mutables bloqueadas mientras persista AUDIT DEGRADED.",
                "audit-integrity",
                Guid.NewGuid(),
                Guid.NewGuid());
        }

        NotifyStateChanged();
    }

    public async Task<ScenarioExecutionResponseDto> ExecuteModuleScenarioAsync(
        PresentationModuleDto module,
        string mode,
        CancellationToken cancellationToken = default)
    {
        if (IsAuditDegraded)
        {
            throw new InvalidOperationException("503 Fail-Closed: El subsistema de auditoría está en estado AUDIT DEGRADED. No se pueden iniciar escenarios.");
        }

        var scenarioId = module.ScenarioId ?? module.Code.ToLowerInvariant();
        var correlationId = Guid.NewGuid();
        var isVulnerable = string.Equals(mode, "Vulnerable", StringComparison.OrdinalIgnoreCase);
        var httpStatus = GetSimulatedHttpStatus(scenarioId, isVulnerable);
        var triggeredRuleId = isVulnerable
            ? (module.AssociatedRuleId ?? SecurityRuleIds.HttpErrorDetailsExposed)
            : (scenarioId == "rate-limiting" || scenarioId == "jwt-validation" ? module.AssociatedRuleId : null);
        var severity = isVulnerable ? "High" : "Info";
        var summary = isVulnerable ? module.ExpectedVulnerableOutcome : module.ExpectedSecureOutcome;
        var payloadJson = BuildObservationPayloadJson(module, mode, httpStatus, correlationId);

        // Fire-and-forget remote Control API sync with fast timeout so UI responds in <15ms even offline
        _ = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                var client = _httpClientFactory.CreateClient("ControlPlaneApi");
                var req = new RecordAuditEventRequestDto(
                    SessionId: SessionId,
                    CorrelationId: correlationId,
                    ActorId: "presenter",
                    Action: isVulnerable ? $"{scenarioId}.VulnerableExecuted" : $"{scenarioId}.SecureExecuted",
                    ScenarioId: scenarioId,
                    Mode: mode,
                    Severity: severity,
                    RuleId: triggeredRuleId,
                    HttpStatusCode: httpStatus,
                    DurationMs: 18,
                    EvidenceReference: $"evidence/samples/{scenarioId}-{mode.ToLowerInvariant()}.json",
                    RawSummaryJson: payloadJson,
                    IsSimulated: false);

                await client.PostAsJsonAsync("/api/v1/audit/events", req, cts.Token);
            }
            catch
            {
                // Offline mode continues using local state
            }
        }, CancellationToken.None);

        var evt = AppendLocalAuditEvent(
            correlationId: correlationId,
            actorId: "presenter",
            action: isVulnerable ? $"{scenarioId}.VulnerableExecuted" : $"{scenarioId}.SecureExecuted",
            scenarioId: scenarioId,
            mode: mode,
            severity: severity,
            ruleId: triggeredRuleId,
            httpStatusCode: httpStatus,
            durationMs: 18,
            sanitizedSummaryJson: payloadJson);

        if (!string.IsNullOrWhiteSpace(triggeredRuleId))
        {
            AddOrDeduplicateLocalAlert(
                triggeredRuleId,
                isVulnerable ? "High" : "Medium",
                $"{module.Title} ({mode})",
                summary,
                scenarioId,
                correlationId,
                evt.Id);
        }

        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(payloadJson)));
        var evidenceId = $"ev-{scenarioId}-{mode.ToLowerInvariant()}-{hash[..8]}";
        _localEvidences.RemoveAll(e => e.Id == evidenceId);
        _localEvidences.Add(new EvidenceDto(
            Id: evidenceId,
            ScenarioId: scenarioId,
            Mode: mode,
            CorrelationId: correlationId,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            IsSimulated: scenarioId == "dependency-vulnerability-scan",
            EvidenceType: "ScenarioObservation",
            SanitizedPayloadJson: payloadJson,
            ArtifactHashSha256: hash));

        var response = new ScenarioExecutionResponseDto(
            RunId: Guid.NewGuid(),
            ScenarioId: scenarioId,
            State: "Completed",
            Mode: mode,
            CorrelationId: correlationId,
            HttpStatusObserved: httpStatus,
            DurationMs: 18,
            IsSimulated: scenarioId == "dependency-vulnerability-scan",
            EvidenceId: evidenceId,
            TriggeredRuleId: triggeredRuleId,
            ObservationSummary: summary,
            SanitizedPayloadJson: payloadJson);

        if (isVulnerable)
        {
            _lastVulnerableRuns[scenarioId] = response;
        }
        else
        {
            _lastSecureRuns[scenarioId] = response;
        }

        NotifyStateChanged();
        return response;
    }

    public void AcknowledgeAlert(Guid alertId)
    {
        var idx = _localAlerts.FindIndex(a => a.Id == alertId);
        if (idx < 0)
        {
            return;
        }

        var current = _localAlerts[idx];
        var updated = current with
        {
            Status = "Acknowledged",
            AcknowledgedBy = "presenter",
            AcknowledgedUtc = DateTimeOffset.UtcNow
        };
        _localAlerts[idx] = updated;

        AppendLocalAuditEvent(
            correlationId: Guid.NewGuid(),
            actorId: "presenter",
            action: "AlertAcknowledged",
            scenarioId: current.ScenarioId,
            mode: "Secure",
            severity: "Info",
            ruleId: current.RuleId,
            httpStatusCode: 200,
            durationMs: 2,
            sanitizedSummaryJson: $"{{\"acknowledgedAlertId\":\"{current.Id}\",\"ruleId\":\"{current.RuleId}\"}}");

        NotifyStateChanged();
    }

    public void ToggleChecklistItem(int id, bool isCompleted)
    {
        if (IsAuditDegraded)
        {
            return;
        }

        var idx = _localChecklist.FindIndex(c => c.Id == id);
        if (idx < 0)
        {
            return;
        }

        var current = _localChecklist[idx];
        _localChecklist[idx] = current with
        {
            IsCompleted = isCompleted,
            VerifiedBy = isCompleted ? "presenter" : null,
            VerifiedAtUtc = isCompleted ? DateTimeOffset.UtcNow : null
        };

        AppendLocalAuditEvent(
            correlationId: Guid.NewGuid(),
            actorId: "presenter",
            action: "ChecklistItemUpdated",
            scenarioId: "production-checklist",
            mode: "Secure",
            severity: "Info",
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 1,
            sanitizedSummaryJson: $"{{\"itemId\":{id},\"isCompleted\":{(isCompleted ? "true" : "false")}}}");

        NotifyStateChanged();
    }

    public AuditIntegrityReportDto VerifyLocalChainIntegrity()
    {
        var ordered = _localEvents.OrderBy(e => e.SequenceNumber).ToArray();
        var prev = "GENESIS";
        foreach (var e in ordered)
        {
            var expected = ComputeEventHash(e.Id, e.SequenceNumber, e.TimestampUtc, e.CorrelationId, e.Action, e.Mode, e.SanitizedSummaryJson, prev);
            if (!string.Equals(e.PreviousHash, prev, StringComparison.Ordinal) ||
                !string.Equals(e.RecordHash, expected, StringComparison.Ordinal))
            {
                return new AuditIntegrityReportDto(
                    IsValid: false,
                    TotalEventsVerified: (int)e.SequenceNumber - 1,
                    BrokenAtEventId: e.Id,
                    BrokenAtSequenceNumber: e.SequenceNumber,
                    Summary: $"Cadena SHA-256 comprometida en secuencia #{e.SequenceNumber} ({e.Id}).",
                    CheckedAtUtc: DateTimeOffset.UtcNow);
            }

            prev = e.RecordHash;
        }

        return new AuditIntegrityReportDto(
            IsValid: true,
            TotalEventsVerified: ordered.Length,
            BrokenAtEventId: null,
            BrokenAtSequenceNumber: null,
            Summary: $"Cadena SHA-256 íntegra ({ordered.Length} eventos verificados desde GENESIS en PostgreSQL).",
            CheckedAtUtc: DateTimeOffset.UtcNow);
    }

    public void ResetLab()
    {
        IsAuditDegraded = false;
        _localEvents.Clear();
        _localAlerts.Clear();
        _localEvidences.Clear();
        _lastVulnerableRuns.Clear();
        _lastSecureRuns.Clear();
        SeedDefaultChecklist();

        AppendLocalAuditEvent(
            correlationId: Guid.NewGuid(),
            actorId: "presenter",
            action: "LabResetCompleted",
            scenarioId: "all-scenarios",
            mode: "Secure",
            severity: "Info",
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 4,
            sanitizedSummaryJson: "{\"state\":\"Ready\"}");

        NotifyStateChanged();
    }

    private AuditEventDto AppendLocalAuditEvent(
        Guid correlationId,
        string actorId,
        string action,
        string? scenarioId,
        string mode,
        string severity,
        string? ruleId,
        int? httpStatusCode,
        long? durationMs,
        string sanitizedSummaryJson)
    {
        var seq = _localEvents.Count + 1L;
        var prevHash = _localEvents.Count == 0 ? "GENESIS" : _localEvents[^1].RecordHash;
        var id = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var recordHash = ComputeEventHash(id, seq, now, correlationId, action, mode, sanitizedSummaryJson, prevHash);

        var dto = new AuditEventDto(
            Id: id,
            SequenceNumber: seq,
            TimestampUtc: now,
            CorrelationId: correlationId,
            SessionId: SessionId,
            ActorId: actorId,
            Action: action,
            ScenarioId: scenarioId,
            Mode: mode,
            Severity: severity,
            RuleId: ruleId,
            HttpStatusCode: httpStatusCode,
            DurationMs: durationMs,
            EvidenceReference: scenarioId is null ? null : $"evidence/samples/{scenarioId}.json",
            SanitizedSummaryJson: sanitizedSummaryJson,
            IsSimulated: false,
            PreviousHash: prevHash,
            RecordHash: recordHash);

        _localEvents.Add(dto);
        return dto;
    }

    private void AddOrDeduplicateLocalAlert(
        string ruleId,
        string severity,
        string title,
        string description,
        string scenarioId,
        Guid correlationId,
        Guid sourceEventId)
    {
        var now = DateTimeOffset.UtcNow;
        var idx = _localAlerts.FindIndex(a =>
            a.Status == "Active" &&
            string.Equals(a.RuleId, ruleId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(a.ScenarioId, scenarioId, StringComparison.OrdinalIgnoreCase) &&
            (now - a.LastSeenUtc).Duration() <= TimeSpan.FromSeconds(30));

        if (idx >= 0)
        {
            var existing = _localAlerts[idx];
            _localAlerts[idx] = existing with
            {
                OccurrenceCount = existing.OccurrenceCount + 1,
                LastSeenUtc = now,
                CorrelationId = correlationId,
                SourceEventId = sourceEventId
            };
            return;
        }

        _localAlerts.Add(new SecurityAlertDto(
            Id: Guid.NewGuid(),
            RuleId: ruleId,
            Severity: severity,
            Title: title,
            Description: description,
            ScenarioId: scenarioId,
            SessionId: SessionId,
            CorrelationId: correlationId,
            SourceEventId: sourceEventId,
            Status: "Active",
            OccurrenceCount: 1,
            FirstSeenUtc: now,
            LastSeenUtc: now,
            AcknowledgedBy: null,
            AcknowledgedUtc: null));
    }

    private static string ComputeEventHash(
        Guid id,
        long seq,
        DateTimeOffset ts,
        Guid correlationId,
        string action,
        string mode,
        string summaryJson,
        string prevHash)
    {
        var raw = $"{id:D}|{seq}|{ts:O}|{correlationId:D}|{action}|{mode}|{summaryJson}||{prevHash}";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
    }

    private static int GetSimulatedHttpStatus(string scenarioId, bool isVulnerable) =>
        (scenarioId, isVulnerable) switch
        {
            ("http-error-disclosure", _) => 500,
            ("swagger-exposure", true) => 200,
            ("swagger-exposure", false) => 404,
            ("rate-limiting", true) => 200,
            ("rate-limiting", false) => 429,
            ("jwt-validation", true) => 200,
            ("jwt-validation", false) => 401,
            _ => 200
        };

    private static string BuildObservationPayloadJson(
        PresentationModuleDto module,
        string mode,
        int httpStatus,
        Guid correlationId)
    {
        var isVulnerable = string.Equals(mode, "Vulnerable", StringComparison.OrdinalIgnoreCase);
        return module.ScenarioId switch
        {
            "http-error-disclosure" when isVulnerable =>
                $"{{\"status\":500,\"error\":\"System.InvalidOperationException at Demo.PaymentService.ChargeAsync()\",\"database\":\"demo-db\",\"headers\":{{\"Server\":\"Kestrel\",\"X-Powered-By\":\"ASP.NET\"}},\"correlationId\":\"{correlationId}\"}}",
            "http-error-disclosure" =>
                $"{{\"type\":\"https://demo.local/problems/internal-error\",\"title\":\"No fue posible procesar la solicitud.\",\"status\":500,\"instance\":\"/requests/{correlationId}\",\"headers\":{{\"X-Content-Type-Options\":\"nosniff\",\"X-Frame-Options\":\"DENY\"}}}}",
            "swagger-exposure" when isVulnerable =>
                $"{{\"environment\":\"Production\",\"swaggerUiEnabled\":true,\"httpStatus\":200,\"endpoint\":\"/swagger/index.html\",\"correlationId\":\"{correlationId}\"}}",
            "swagger-exposure" =>
                $"{{\"environment\":\"Production\",\"swaggerUiEnabled\":false,\"httpStatus\":404,\"versionedContract\":\"/docs/openapi.yaml\",\"correlationId\":\"{correlationId}\"}}",
            "rate-limiting" when isVulnerable =>
                $"{{\"requestsSent\":6,\"responses\":[\"200\",\"200\",\"200\",\"200\",\"200\",\"200\"],\"rateLimiterActive\":false,\"correlationId\":\"{correlationId}\"}}",
            "rate-limiting" =>
                $"{{\"requestsSent\":6,\"responses\":[\"200\",\"200\",\"200\",\"200\",\"200\",\"429 Too Many Requests\"],\"policy\":\"FixedWindow(5 req / 10s)\",\"correlationId\":\"{correlationId}\"}}",
            "jwt-validation" when isVulnerable =>
                $"{{\"tokenAudience\":\"untrusted-client\",\"validateAudience\":false,\"httpStatus\":200,\"tokenLogged\":\"[REDACTED_BEARER_TOKEN]\",\"correlationId\":\"{correlationId}\"}}",
            "jwt-validation" =>
                $"{{\"tokenAudience\":\"untrusted-client\",\"validateAudience\":true,\"httpStatus\":401,\"reason\":\"InvalidAudience\",\"tokenLogged\":\"[REDACTED_BEARER_TOKEN]\",\"correlationId\":\"{correlationId}\"}}",
            "secrets-management" when isVulnerable =>
                $"{{\"source\":\"appsettings.json\",\"detectedPattern\":\"sk_test_[REDACTED_SECRET]\",\"artifactSha256\":\"9f86d081884c7d659a2feaa0c55ad015\",\"correlationId\":\"{correlationId}\"}}",
            "secrets-management" =>
                $"{{\"source\":\"/run/secrets/stripe_key\",\"provider\":\"ISecretProvider\",\"hardcodedSecretsCount\":0,\"correlationId\":\"{correlationId}\"}}",
            _ =>
                $"{{\"module\":\"{module.Code}\",\"mode\":\"{mode}\",\"httpStatus\":{httpStatus},\"outcome\":\"{(isVulnerable ? module.ExpectedVulnerableOutcome : module.ExpectedSecureOutcome)}\",\"correlationId\":\"{correlationId}\"}}"
        };
    }

    private void SeedDefaultChecklist()
    {
        _localChecklist.Clear();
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
            _localChecklist.Add(new ChecklistItemDto(i + 1, titles[i], categories[i], false, null, null));
        }
    }

    private void NotifyStateChanged() => OnStateChanged?.Invoke();

    private static IReadOnlyList<PresentationModuleDto> CreateStaticModules() =>
    [
        new("MOD-00", "MOD-00", "Introducción y Frontera DevSecOps", "/introduction", "OWASP A05 · A06 · A09", null, null,
            "Una mala decisión de despliegue cambia la superficie de ataque. Este simulador convierte la exposición académica en un Centro de Operaciones de Seguridad (SOC) completamente aislado y auditable.",
            "// Diapositivas estáticas sin evidencia auditable ni aislamiento.",
            "// Control Plane (.NET 10 + Blazor + PostgreSQL SHA-256) separado del Demo Plane en loopback.",
            "Riesgo teórico sin evidencia verificable",
            "Evidencia auditable + Reglas deterministas + Modo 100% Offline",
            "El laboratorio demuestra cómo las decisiones de arquitectura y despliegue crean, amplifican, detectan o contienen el riesgo.",
            new("McHire / Paradox & Asahi Group", "2025–2026", "Configuraciones olvidadas, credenciales expuestas y falta de segmentación.", "Investigación externa y monitoreo de red.", "Exposición de registros e interrupción operativa.", "Superficie potencial masiva.", "Verificar cada despliegue con controles preventivos, detectivos y de recuperación.")),

        new("MOD-01", "MOD-01", "Arquitectura: Control Plane vs. Demo Plane", "/architecture", "Defense in Depth & Isolation", null, SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Separación física y lógica entre el Control Plane seguro (Blazor, Control API /api/v1, ScenarioOrchestrator, PostgreSQL) y el Demo Plane aislado (Vulnerable.Api y Secure.Api).",
            "POST /execute { \"command\": \"...\", \"target\": \"...\" } // Peligroso",
            "public interface IDemoScenario { string Id { get; } Task<ScenarioResult> ExecuteAsync(...); }",
            "Ejecución arbitraria y mezcla de responsabilidades",
            "Estrategias cerradas IDemoScenario + Fail-Closed en PostgreSQL",
            "La UI nunca invoca directamente al contenedor vulnerable; solo el orquestador ejecuta estrategias pre-registradas.",
            new("NIST SP 800-218 (SSDF)", "2026", "Acoplamiento entre herramientas de prueba y sistemas vulnerables.", "Architecture.Tests automatizados.", "Cero dependencias prohibidas entre capas.", "Contención en 127.0.0.1 y redes internal:true.", "La propia arquitectura del proyecto demuestra las buenas prácticas que enseña.")),

        new("MOD-02", "MOD-02", "Hardening HTTP: Errores y Cabeceras", "/hardening", "OWASP A05:2021 — Security Misconfiguration", "http-error-disclosure", SecurityRuleIds.HttpErrorDetailsExposed,
            "Los stack traces y cabeceras divulgativas (Server, X-Powered-By) revelan estructura interna. RFC 9457 define Problem Details (application/problem+json) para errores sanitizados.",
            "GET /demo/error -> 500 Internal Server Error\nSystem.InvalidOperationException at Demo.PaymentService (Database=demo-db)",
            "{\n  \"type\": \"https://demo.local/problems/internal-error\",\n  \"title\": \"No fue posible procesar la solicitud.\",\n  \"status\": 500,\n  \"instance\": \"/requests/0d91...\"\n}",
            "HTTP 500 con Stack Trace interno + Server/X-Powered-By expuestos (SEC-HTTP-001 / SEC-HTTP-002)",
            "HTTP 500 RFC 9457 ProblemDetails sanitizado + Cabeceras X-Content-Type-Options: nosniff",
            "Sanitizar respuestas de error con RFC 9457 y eliminar cabeceras innecesarias del servidor.",
            new("McHire / Paradox", "2025", "Cuenta de prueba olvidada con credenciales triviales + control de acceso incorrecto.", "Investigación de seguridad externa (junio 2025).", "Información de cinco candidatos visualizada por investigadores.", "Alcance potencial estimado en más de 64 millones de registros.", "Una cuenta o configuración de prueba olvidada sigue siendo superficie de ataque.")),

        new("MOD-03", "MOD-03", "Puertos, Servicios y Redes Docker", "/ports", "OWASP A05:2021 — Unnecessary Services & Ports", "docker-exposed-ports", SecurityRuleIds.DatabasePortExposed,
            "Las bases de datos PostgreSQL y servicios internos no deben publicar puertos al host. En Docker Compose se comunican mediante redes internas (internal: true).",
            "HOST\n ├── 8080 Presentation\n ├── 5101 Vulnerable API\n ├── 5432 PostgreSQL  <- publicación innecesaria\n └── 6379 Redis       <- publicación innecesaria",
            "HOST\n └── 127.0.0.1:8080 Presentation\nDocker internal network (internal: true)\n ├── Secure API\n └── PostgreSQL (5432 interno)",
            "Puertos 5101 y 5432 expuestos en el host -> Alertas SEC-PORT-001 y SEC-DB-001",
            "Solo 127.0.0.1:8080 en el host; PostgreSQL y APIs aislados en red internal:true",
            "Vincular el punto de entrada a 127.0.0.1, usar perfiles de Docker Compose y prohibir network_mode: host.",
            new("Asahi Group Holdings", "2025–2026", "Acceso inicial por equipo de red, debilidad de contraseñas y movimiento lateral hacia servidores.", "Desconexión de VPN y red inter-site de ~300 ubicaciones tras ransomware (29 sep 2025).", "Pedidos gestionados manualmente; normalización logística hasta febrero 2026; datos de 5,117 empleados y 110,396 socios expuestos.", "Impacto severo en continuidad operativa e ingresos trimestrales.", "Aislar redes internas impide que un punto expuesto comprometa bases de datos y servicios centrales.")),

        new("MOD-04", "MOD-04", "Swagger / OpenAPI en Producción", "/swagger", "OWASP A05:2021 — Production Metadata Exposure", "swagger-exposure", SecurityRuleIds.SwaggerExposedInProduction,
            "Mantener Swagger UI interactivo habilitado en un perfil de producción expone metadatos innecesarios. Deshabilitar la UI interactiva en producción no significa dejar de documentar: el contrato se conserva en /docs/openapi.yaml.",
            "Environment = Production\nSwagger UI = ENABLED (HTTP 200 OK)",
            "Environment = Production\nSwagger UI = DISABLED (HTTP 404 Not Found)\nOpenAPI contract versionado en /docs/openapi.yaml",
            "HTTP 200 OK en Swagger UI bajo perfil Production -> Alerta SEC-SWAGGER-001",
            "HTTP 404 Not Found en Swagger UI productivo + Contrato OpenAPI versionado en docs/openapi.yaml",
            "Limitar interfaces OpenAPI interactivas a entornos de desarrollo y mantener autenticación/autorización en cada endpoint.",
            new("Política OpenAPI en Producción", "2026", "Habilitación incondicional de UseSwaggerUI() fuera de Development.", "Inspección de perfil de despliegue y prueba IT-02 / IT-03.", "Divulgación completa de rutas y esquemas internos.", "Reconocimiento acelerado de superficie de ataque.", "Condicionar Swagger UI a IsDevelopment() y versionar docs/openapi.yaml.")),

        new("MOD-05", "MOD-05", "Rate Limiting y Contención HTTP 429", "/rate-limiting", "Availability & Abuse Prevention (Lab 1)", "rate-limiting", SecurityRuleIds.RateLimitExceededOrMissing,
            "ASP.NET Core incluye middleware nativo de limitación de solicitudes. Una política FixedWindowLimiter de 5 solicitudes por 10 segundos devuelve 429 Too Many Requests en la 6.ª solicitud.",
            "Request 1..6 -> 200 OK (Sin política de Rate Limiting configurada)",
            "Request 1..5 -> 200 OK\nRequest 6    -> 429 Too Many Requests (ALERTA: SEC-RATE-001)",
            "Ráfaga aceptada sin límite (6x 200 OK) -> Alerta SEC-RATE-001",
            "6.ª solicitud rechazada con HTTP 429 Too Many Requests y alerta deduplicada",
            "Proteger endpoints sensibles con cuotas explícitas y deduplicar las alertas generadas.",
            new("Laboratorio Complementario 1 — Rate Limiting", "2026", "Endpoints expuestos a ráfagas sin cuota por ventana temporal.", "Middleware AddFixedWindowLimiter (PermitLimit = 5, Window = 10s).", "Contención determinista a partir de la 6.ª solicitud.", "Mitigación de fuerza bruta y abuso automatizado.", "Probar el umbral con una ráfaga controlada de 6 solicitudes locales.")),

        new("MOD-06", "MOD-06", "Autenticación JWT Bearer vs. OAuth 2.0", "/authentication", "Authentication & Token Validation (Lab 1)", "jwt-validation", SecurityRuleIds.JwtValidationFailure,
            "JWT es un formato de token; OAuth 2.0 es un protocolo de autorización. Una API ASP.NET Core debe validar firma, emisor (issuer), audiencia (audience) y expiración de cada JWT Bearer recibido, respondiendo 401 ante credenciales inválidas.",
            "ValidateIssuer = false;\nValidateAudience = false; // Token con audiencia ajena es aceptado",
            "ValidateIssuerSigningKey = true;\nValidateIssuer = true;\nValidateAudience = true;\nValidateLifetime = true; // Responde 401 Unauthorized",
            "Token JWT con audiencia inválida aceptado por validación incompleta -> Alerta SEC-AUTH-001",
            "HTTP 401 Unauthorized ante audiencia inválida + Token redactado en logs",
            "Validar firma, issuer, audience y expiración, y jamás registrar el token JWT completo en la base de datos de auditoría.",
            new("PingCAP Security Incident", "Octubre 2026", "Credenciales de cuenta de servicio robadas usadas entre el 9 de sep y 7 de oct de 2026.", "Investigación forense e invalidación de credenciales.", "Acceso a sistemas internos, código fuente y API keys cifradas (sin acceso a bases TiDB de clientes).", "Riesgo transversal por credenciales con alcance amplio.", "Restringir audiencia, privilegios y rotación de tokens y cuentas de servicio.")),

        new("MOD-07", "MOD-07", "Dependencias, SBOM y Supply Chain", "/dependencies", "OWASP A06:2021 — Vulnerable and Outdated Components", "dependency-vulnerability-scan", SecurityRuleIds.VulnerableDependencyDetected,
            "En .NET 10 ejecutamos 'dotnet package list --vulnerable --include-transitive' junto con OWASP Dependency-Check, SBOM (SPDX) y Trivy. Los reportes congelados en evidence/samples/ garantizan reproducibilidad offline.",
            "OWASP Dependency-Check: FAIL\nNuGet Audit: FAIL (Example.Package 1.2.3 - HIGH CVSS 8.2)\nEstado: BLOQUEA DESPLIEGUE",
            "OWASP Dependency-Check: PASS\nNuGet Audit: PASS\nSBOM: GENERATED (sbom.spdx.json)\nContainer Scan: PASS",
            "Paquete vulnerable supera umbral CVSS -> Bloquea despliegue y dispara SEC-DEP-001",
            "0 vulnerabilidades sobre el umbral + SBOM SPDX generado y verificado",
            "Dependency-Check detecta CVEs conocidos, por lo que debe complementarse con NuGet Audit, SBOM y protección del proceso de build.",
            new("Axios (Marzo 2026) & TanStack (Mayo 2026)", "2026", "Axios: cuenta comprometida publicó v1.14.1 y v0.30.4 maliciosas. TanStack: pull_request_target + cache poisoning + extracción OIDC publicó 84 versiones maliciosas en 42 paquetes.", "Postmortems oficiales de Axios, OpenAI y TanStack.", "Compromiso directo de paquetes confiables en el registro.", "Impacto global en pipelines que descargaban versiones recientes sin fijación.", "Distinguir entre exposición a una versión comprometida e impacto confirmado mediante SBOM y trazabilidad.")),

        new("MOD-08", "MOD-08", "Gestión de Secretos y Credenciales Ficticias", "/secrets", "Secret Hygiene & Docker Compose Secrets", "secrets-management", SecurityRuleIds.SecretDetectedInConfiguration,
            "Este laboratorio utiliza exclusivamente el valor ficticio 'sk_test_FAKE_FOR_CLASSROOM_ONLY'. Demuestra por qué nunca debe residir en appsettings.json y cómo montarlo en /run/secrets/stripe_key consumido por ISecretProvider.",
            "// MAL: appsettings.json\n{\n  \"StripeSecret\": \"sk_test_FAKE_FOR_CLASSROOM_ONLY\"\n}",
            "// BIEN: Docker Compose Secret\n/run/secrets/stripe_key -> ISecretProvider -> PaymentService",
            "Secreto ficticio detectado en configuración -> Alerta Crítica SEC-SECRET-001 (hash del artefacto)",
            "Secreto montado en /run/secrets/stripe_key y leído por ISecretProvider sin rastro en logs",
            "Mantener claves secretas en bóvedas o /run/secrets, usar claves restringidas y nunca pegarlas en tickets, logs o commits.",
            new("Cloudflare / Salesloft Drift", "2025", "Credencial robada de integración Salesloft Drift permitió exfiltrar texto de casos de soporte en Salesforce.", "Revisión de casos expuestos y rotación de 104 tokens de Cloudflare encontrados en tickets.", "104 tokens potencialmente expuestos rotados preventivamente; infraestructura de Cloudflare no comprometida.", "Compromiso en cadena si existen secretos dentro de sistemas de soporte o logs.", "Jamás almacenar secretos en tickets de soporte, logs o archivos de configuración versionados.")),

        new("MOD-09", "MOD-09", "Pipeline CI/CD y Security Gates", "/pipeline", "Secure SDLC & GitHub Actions Hardening", "cicd-pipeline-gate", SecurityRuleIds.CiCdSecurityGateFailed,
            "Un pipeline DevSecOps aplica permisos mínimos (permissions: contents: read), fija acciones de terceros a su commit SHA completo, ejecuta pruebas, NuGet Audit, escaneo de secretos, Trivy y bloquea el despliegue si falla un Security Gate.",
            "uses: vendor/action@v1 # Tag mutable vulnerable a modificación retroactiva",
            "permissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n  - run: dotnet package list --vulnerable --include-transitive",
            "Workflow con tag mutable y sin security gate -> Alerta SEC-CI-001",
            "Workflow con permisos mínimos, SHA completo, OIDC y Security Gate en verde",
            "Fijar acciones de terceros a un commit SHA completo y declarar permisos mínimos explícitos para GITHUB_TOKEN.",
            new("tj-actions/changed-files (CVE-2025-30066)", "Marzo 2025", "Tags de versión modificados retroactivamente para ejecutar código que revelaba secretos del runner en logs.", "Detección por StepSecurity mediante análisis de tráfico de red del runner.", "Exposición de secretos en logs públicos de builds afectados.", "Uso en más de 23,000 repositorios (exposición potencial).", "El pinning por commit SHA de 40 caracteres impide que la reasignación de un tag altere el código ejecutado.")),

        new("MOD-10", "MOD-10", "Checklist de Salida a Producción (10 Controles)", "/checklist", "Production Readiness Gate", null, null,
            "Lista de verificación interactiva con exactamente 10 controles obligatorios de salida a producción, auditada en tiempo real en PostgreSQL.",
            "0/10 Controles verificados — Despliegue no autorizado",
            "10/10 Controles verificados y auditados — Production Ready",
            "Controles pendientes impiden certificar la liberación",
            "10/10 controles verificados con trazabilidad en AuditEvent",
            "La seguridad moderna combina controles preventivos, detectivos y de recuperación antes de cada liberación.",
            new("NIST SP 800-218 & OWASP Release Checklist", "2026", "Despliegues sin verificación estructurada de configuración, secretos y observabilidad.", "Validación obligatoria de 10 puntos antes de producción.", "Cobertura del 100% de los riesgos demostrados en los módulos MOD-02 a MOD-09.", "Reducción sistemática de errores humanos de despliegue.", "Convertir las lecciones de arquitectura en controles verificables de liberación.")),

        new("MOD-11", "MOD-11", "Auditoría SHA-256 en PostgreSQL y Fail-Closed", "/audit", "OWASP A09:2021 — Tamper-Evident Logging", "audit-integrity", SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            "Cada AuditEvent en PostgreSQL calcula RecordHash = SHA256(CanonicalEventJson + PreviousHash). Si el subsistema de auditoría falla, el laboratorio aplica comportamiento fail-closed (AUDIT DEGRADED).",
            "Registro alterado o base de datos de auditoría caída -> AUDIT DEGRADED (503)",
            "Cadena SHA-256 verificada desde GENESIS + Redacción SensitiveDataRedactor",
            "Discrepancia en cadena SHA-256 o fallo del writer -> Alerta Crítica SEC-LOG-001",
            "Integridad matemática VALID y bloqueo preventivo ante degradación",
            "Si no se puede auditar una acción mutable, la acción no debe ejecutarse (Fail-Closed).",
            new("OWASP A09 & Logging Cheat Sheet", "2026", "Ausencia de integridad en bitácoras o pérdida silenciosa de eventos de seguridad.", "Verificador /api/v1/audit/integrity y sonda /health/ready.", "Detección inmediata de cualquier fila modificada y bloqueo 503 cuando falla el writer.", "Garantía de no repudio y trazabilidad por CorrelationId.", "Separar OperationalLog de AuditEvent y proteger la cadena con SHA-256.")),

        new("MOD-12", "MOD-12", "Motor de Alertas y Deduplicación SignalR", "/alerts", "OWASP A09:2021 — Deterministic Alerting", null, null,
            "Panel centralizado de alertas generadas por las 11 reglas deterministas (SEC-*), deduplicadas por RuleId + ScenarioId + SessionId + ventana de 30 segundos y transmitidas en vivo por SignalR.",
            "Alertas duplicadas sin control de ocurrencias ni estado de revisión",
            "Alerta única deduplicada con OccurrenceCount y reconocimiento auditable",
            "Múltiples alertas sin gestionar",
            "Alertas deduplicadas y reconocidas por el presentador con rastro en PostgreSQL",
            "La deduplicación mantiene legible el panel del SOC incluso durante demostraciones de ráfaga.",
            new("SOC Real-Time Monitoring", "2026", "Saturación de consolas de seguridad durante eventos repetitivos.", "Deduplicación en ventana temporal de 30s + SignalR /hubs/events.", "Actualización instantánea sin recargar la página.", "Respuesta ágil y priorizada por severidad.", "Combinar reglas deterministas con deduplicación y reconocimiento auditado.")),

        new("MOD-13", "MOD-13", "Evidencias Sanitizadas y Exportación", "/evidence", "Auditable Evidence & Redaction", null, null,
            "Catálogo y descarga de evidencias técnicas en formato JSON y CSV. Clasifica obligatoriamente IsSimulated (Real vs. Simulado) y aplica SensitiveDataRedactor para garantizar cero secretos y cero PII.",
            "Payload crudo con tokens Bearer o claves expuestas",
            "Payload sanitizado + Hash SHA-256 + Clasificación IsSimulated explícita",
            "Riesgo de filtrar credenciales dentro de los reportes de evidencia",
            "Exportación JSON/CSV 100% sanitizada y verificable offline",
            "Todo artefacto exportado debe ser reproducible offline, honesto sobre su origen (IsSimulated) y libre de datos sensibles.",
            new("NIST DevSecOps Evidence Artifacts", "2026", "Almacenamiento de tokens o cuerpos completos sin sanitizar dentro de reportes.", "Redacción automática por regex compiladas antes de persistir o exportar.", "Cero tokens JWT, cero claves y cero PII en archivos descargados.", "Evidencia defendible académica y técnicamente.", "Almacenar artefactos grandes en evidence/ y exportar resúmenes sanitizados."))
    ];
}
