using System.Text;
using System.Net.Http.Json;
using System.Text.Json;
using Application.Contracts;
using Application.Services;
using Demo.Contracts;
using Domain.Enums;
using Domain.Exceptions;
using Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Presentation.Api.Hubs;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddSignalR();
builder.Services.AddControlPlaneInfrastructure(builder.Configuration);
builder.Services.AddSingleton<ISecurityEventBroadcaster, SignalRSecurityEventBroadcaster>();
builder.Services.AddHttpClient("CloudEmulator", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["CloudEmulator:BaseUrl"] ?? "http://127.0.0.1:5103");
    client.Timeout = TimeSpan.FromSeconds(5);
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.Use(async (context, next) =>
{
    const string headerName = "X-Correlation-ID";
    if (!context.Request.Headers.TryGetValue(headerName, out var correlationHeader) ||
        !Guid.TryParse(correlationHeader.ToString(), out var correlationId))
    {
        correlationId = Guid.NewGuid();
    }

    context.Items[headerName] = correlationId;
    context.Response.Headers[headerName] = correlationId.ToString("D");
    await next();
});

static Guid GetCorrelationId(HttpContext httpContext) =>
    httpContext.Items.TryGetValue("X-Correlation-ID", out var val) && val is Guid g
        ? g
        : Guid.NewGuid();

static string GetIdempotencyKey(HttpContext httpContext) =>
    httpContext.Request.Headers.TryGetValue("Idempotency-Key", out var val) && !string.IsNullOrWhiteSpace(val)
        ? val.ToString().Trim()
        : Guid.NewGuid().ToString("D");

static bool IsViewerForbiddenForMutation(HttpContext httpContext, out IResult? forbiddenResult)
{
    if (httpContext.Request.Headers.TryGetValue("X-Demo-Role", out var roleHeader) &&
        string.Equals(roleHeader.ToString().Trim(), "Viewer", StringComparison.OrdinalIgnoreCase))
    {
        forbiddenResult = Results.Problem(
            title: "Operación no autorizada para el rol Viewer.",
            detail: "El rol Viewer solo tiene permisos de lectura sobre teoría, logs y evidencias. Se requiere rol Presenter o Admin.",
            statusCode: StatusCodes.Status403Forbidden,
            type: "https://demo.local/problems/forbidden-role",
            instance: httpContext.Request.Path,
            extensions: new Dictionary<string, object?>
            {
                ["correlationId"] = GetCorrelationId(httpContext).ToString("D")
            });
        return true;
    }

    forbiddenResult = null;
    return false;
}

static IResult CreateFailClosedProblem(HttpContext httpContext, AuditSubsystemDegradedException ex) =>
    Results.Problem(
        title: "Subsistema de auditoría no disponible (Fail-Closed).",
        detail: ex.Message,
        statusCode: StatusCodes.Status503ServiceUnavailable,
        type: "https://demo.local/problems/audit-subsystem-degraded",
        instance: httpContext.Request.Path,
        extensions: new Dictionary<string, object?>
        {
            ["correlationId"] = GetCorrelationId(httpContext).ToString("D"),
            ["ruleId"] = ex.RuleId,
            ["auditState"] = "AUDIT DEGRADED"
        });

static IResult CreateStateConflictProblem(HttpContext httpContext, InvalidScenarioStateTransitionException ex) =>
    Results.Problem(
        title: "El escenario ya está en ejecución.",
        detail: "Espere a que finalice o reinicie el escenario antes de iniciar una nueva ejecución.",
        statusCode: StatusCodes.Status409Conflict,
        type: "https://demo.local/problems/scenario-already-running",
        instance: httpContext.Request.Path,
        extensions: new Dictionary<string, object?>
        {
            ["correlationId"] = GetCorrelationId(httpContext).ToString("D"),
            ["scenarioId"] = ex.ScenarioId,
            ["currentState"] = ex.CurrentStatus.ToString()
        });

app.MapGet("/health/live", () => Results.Ok(new { status = "Healthy", timestampUtc = DateTimeOffset.UtcNow }));

app.MapGet("/health/ready", (AuditPipelineService auditPipeline) =>
{
    if (auditPipeline.IsAuditDegraded)
    {
        return Results.Json(
            new { status = "AUDIT DEGRADED", auditStore = "Degraded", ruleId = SecurityRuleIds.AuditIntegrityOrWriterDegraded },
            statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    return Results.Ok(new { status = "LAB READY", auditStore = "Healthy", databaseEngine = "PostgreSQL" });
});

// Offline cloud-services emulator: Secret Manager metadata and logical backups.
// Only synthetic values are used; the Stripe secret value is never proxied to the browser.
app.MapGet("/api/v1/cloud/secrets/stripe/metadata", async (
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("CloudEmulator");
    using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/secrets/stripe-key/metadata");
    request.Headers.TryAddWithoutValidation(
        "X-Lab-Service-Identity",
        configuration["CloudEmulator:ServiceIdentity"] ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY");
    using var response = await client.SendAsync(request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    return Results.Content(body, response.Content.Headers.ContentType?.ToString() ?? "application/json", statusCode: (int)response.StatusCode);
});

app.MapPost("/api/v1/cloud/secrets/stripe/rotate", async (
    HttpContext httpContext,
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    var client = httpClientFactory.CreateClient("CloudEmulator");
    using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/secrets/stripe-key/rotate");
    request.Headers.TryAddWithoutValidation(
        "X-Lab-Service-Identity",
        configuration["CloudEmulator:ServiceIdentity"] ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY");
    using var response = await client.SendAsync(request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    return Results.Content(body, response.Content.Headers.ContentType?.ToString() ?? "application/json", statusCode: (int)response.StatusCode);
});

app.MapPost("/api/v1/cloud/backups", async (
    HttpContext httpContext,
    AuditPipelineService auditPipeline,
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    auditPipeline.EnsureAuditAvailableOrFailClosed();
    var snapshot = new
    {
        schemaVersion = "1.0",
        createdAtUtc = DateTimeOffset.UtcNow,
        classification = "SANITIZED_LOGICAL_CONTROL_PLANE_BACKUP",
        auditEvents = await auditPipeline.QueryEventsAsync(cancellationToken: ct),
        alerts = await auditPipeline.GetAlertsAsync(cancellationToken: ct),
        evidences = await auditPipeline.GetEvidencesAsync(ct),
        checklist = await auditPipeline.GetChecklistAsync(ct),
        integrity = await auditPipeline.VerifyIntegrityAndAlertOnTamperingAsync(cancellationToken: ct)
    };

    var client = httpClientFactory.CreateClient("CloudEmulator");
    using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/backups")
    {
        Content = JsonContent.Create(snapshot)
    };
    request.Headers.TryAddWithoutValidation(
        "X-Lab-Service-Identity",
        configuration["CloudEmulator:ServiceIdentity"] ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY");
    using var response = await client.SendAsync(request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);

    if (response.IsSuccessStatusCode)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var fileName = doc.RootElement.TryGetProperty("fileName", out var fn) && !string.IsNullOrWhiteSpace(fn.GetString())
                ? fn.GetString()!
                : $"control-plane-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.json";
            var artifactsRoot = configuration["Artifacts:RootPath"] ?? Path.Combine(Directory.GetCurrentDirectory(), "artifacts");
            var backupsDir = Path.Combine(artifactsRoot, "backups");
            Directory.CreateDirectory(backupsDir);
            var prettySnapshot = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
            await File.WriteAllTextAsync(Path.Combine(backupsDir, fileName), prettySnapshot, Encoding.UTF8, ct);
            await File.WriteAllTextAsync(Path.Combine(backupsDir, Path.ChangeExtension(fileName, ".metadata.json")), body, Encoding.UTF8, ct);
        }
        catch
        {
            // Non-fatal mirror write to host artifacts/backups
        }
    }

    return Results.Content(body, response.Content.Headers.ContentType?.ToString() ?? "application/json", statusCode: (int)response.StatusCode);
});

app.MapGet("/api/v1/cloud/backups", async (
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("CloudEmulator");
    using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/backups");
    request.Headers.TryAddWithoutValidation(
        "X-Lab-Service-Identity",
        configuration["CloudEmulator:ServiceIdentity"] ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY");
    using var response = await client.SendAsync(request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    return Results.Content(body, response.Content.Headers.ContentType?.ToString() ?? "application/json", statusCode: (int)response.StatusCode);
});

app.MapPost("/api/v1/cloud/backups/{id}/verify", async (
    string id,
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("CloudEmulator");
    using var request = new HttpRequestMessage(HttpMethod.Post, $"/v1/backups/{Uri.EscapeDataString(id)}/verify");
    request.Headers.TryAddWithoutValidation(
        "X-Lab-Service-Identity",
        configuration["CloudEmulator:ServiceIdentity"] ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY");
    using var response = await client.SendAsync(request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    return Results.Content(body, response.Content.Headers.ContentType?.ToString() ?? "application/json", statusCode: (int)response.StatusCode);
});

// Presentation Modules (MOD-00 to MOD-13)
app.MapGet("/api/v1/modules", () => Results.Ok(PresentationCurriculumCatalog.GetAllModules()));
app.MapGet("/api/v1/presentation/modules", () => Results.Ok(PresentationCurriculumCatalog.GetAllModules()));

// Scenarios Catalog
app.MapGet("/api/v1/scenarios", (ScenarioOrchestrator orchestrator) =>
    Results.Ok(orchestrator.GetScenarios()));

app.MapGet("/api/v1/scenarios/{id}", (string id, HttpContext httpContext, ScenarioOrchestrator orchestrator) =>
{
    var scenario = orchestrator.GetScenarioById(id);
    if (scenario is null)
    {
        return Results.Problem(
            title: "Escenario no encontrado.",
            detail: $"El escenario '{id}' no forma parte de las estrategias IDemoScenario registradas.",
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/scenario-not-found",
            instance: httpContext.Request.Path);
    }

    return Results.Ok(scenario);
});

// Execute Scenario (canonical POST /api/v1/executions + Blueprint alias POST /api/v1/scenarios/{id}/runs)
async Task<IResult> HandleStartExecution(
    string scenarioId,
    string modeString,
    Guid sessionId,
    HttpContext httpContext,
    ScenarioOrchestrator orchestrator,
    CancellationToken ct)
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    var mode = Enum.TryParse<SecurityMode>(modeString, true, out var parsedMode)
        ? parsedMode
        : SecurityMode.Vulnerable;

    try
    {
        var result = await orchestrator.ExecuteScenarioAsync(
            scenarioId: scenarioId,
            mode: mode,
            sessionId: sessionId,
            correlationId: GetCorrelationId(httpContext),
            idempotencyKey: GetIdempotencyKey(httpContext),
            actorId: "presenter",
            cancellationToken: ct);

        return Results.Ok(result);
    }
    catch (AuditSubsystemDegradedException ex)
    {
        return CreateFailClosedProblem(httpContext, ex);
    }
    catch (InvalidScenarioStateTransitionException ex)
    {
        return CreateStateConflictProblem(httpContext, ex);
    }
    catch (KeyNotFoundException ex)
    {
        return Results.Problem(
            title: "Escenario no registrado.",
            detail: ex.Message,
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/scenario-not-found",
            instance: httpContext.Request.Path);
    }
}

app.MapPost("/api/v1/executions", (
    HttpContext httpContext,
    [FromBody] StartExecutionRequestDto request,
    ScenarioOrchestrator orchestrator,
    CancellationToken ct) =>
    HandleStartExecution(request.ScenarioId, request.Mode, request.PresentationSessionId, httpContext, orchestrator, ct));

app.MapPost("/api/v1/scenarios/{id}/runs", (
    string id,
    HttpContext httpContext,
    [FromBody] StartExecutionRequestDto request,
    ScenarioOrchestrator orchestrator,
    CancellationToken ct) =>
    HandleStartExecution(id, request.Mode, request.PresentationSessionId, httpContext, orchestrator, ct));

// Query Execution by RunId
IResult HandleGetExecution(Guid id, HttpContext httpContext, ScenarioOrchestrator orchestrator)
{
    var execution = orchestrator.GetExecutionById(id);
    if (execution is null)
    {
        return Results.Problem(
            title: "Ejecución no encontrada.",
            detail: $"No existe un RunId '{id}'.",
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/execution-not-found",
            instance: httpContext.Request.Path);
    }

    return Results.Ok(execution);
}

app.MapGet("/api/v1/executions/{id:guid}", HandleGetExecution);
app.MapGet("/api/v1/runs/{id:guid}", HandleGetExecution);

// Production Checklist (10 items)
app.MapGet("/api/v1/checklist", async (AuditPipelineService auditPipeline, CancellationToken ct) =>
{
    var items = await auditPipeline.GetChecklistAsync(ct);
    return Results.Ok(items);
});

static string ResolveChecklistVerificationReportPath(
    IConfiguration configuration,
    IHostEnvironment hostEnvironment)
{
    var configuredPath = configuration["ChecklistVerification:ReportPath"]
        ?? "artifacts/checklist/latest.json";

    if (Path.IsPathRooted(configuredPath))
    {
        return Path.GetFullPath(configuredPath);
    }

    var searchRoots = new List<string>
    {
        hostEnvironment.ContentRootPath,
        Directory.GetCurrentDirectory(),
        AppContext.BaseDirectory
    };

    var parent = Directory.GetParent(hostEnvironment.ContentRootPath);
    while (parent is not null)
    {
        searchRoots.Add(parent.FullName);
        parent = parent.Parent;
    }

    foreach (var root in searchRoots.Distinct(StringComparer.OrdinalIgnoreCase))
    {
        var candidate = Path.GetFullPath(configuredPath, root);
        if (File.Exists(candidate))
        {
            return candidate;
        }
    }

    return Path.GetFullPath(configuredPath, hostEnvironment.ContentRootPath);
}

static async Task<ChecklistVerificationReportDto?> ReadChecklistVerificationReportAsync(
    IConfiguration configuration,
    IHostEnvironment hostEnvironment,
    CancellationToken ct)
{
    var reportPath = ResolveChecklistVerificationReportPath(configuration, hostEnvironment);
    if (!File.Exists(reportPath))
    {
        return null;
    }

    await using var stream = new FileStream(
        reportPath,
        FileMode.Open,
        FileAccess.Read,
        FileShare.ReadWrite | FileShare.Delete);
    return await JsonSerializer.DeserializeAsync<ChecklistVerificationReportDto>(
        stream,
        new JsonSerializerOptions(JsonSerializerDefaults.Web),
        ct);
}

static bool IsValidChecklistVerificationReport(ChecklistVerificationReportDto report) =>
    report.SchemaVersion == "1.0" &&
    report.Controls.Count == 10 &&
    report.Controls.Select(control => control.Id).Order().SequenceEqual(Enumerable.Range(1, 10)) &&
    report.Controls.Select(control => control.Id).Distinct().Count() == 10 &&
    report.AllPassed == report.Controls.All(control => control.Passed);

app.MapGet("/api/v1/checklist/verification-report", async (
    IConfiguration configuration,
    IHostEnvironment hostEnvironment,
    CancellationToken ct) =>
{
    var reportPath = ResolveChecklistVerificationReportPath(configuration, hostEnvironment);
    var report = await ReadChecklistVerificationReportAsync(configuration, hostEnvironment, ct);
    return report is null
        ? Results.Problem(
            title: "No existe un reporte de verificación.",
            detail: $"Ejecute scripts/verify-production-checklist.ps1 y vuelva a consultar. Ruta buscada: {reportPath}",
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/checklist-report-not-found")
        : IsValidChecklistVerificationReport(report)
            ? Results.Ok(report)
            : Results.Problem(
                title: "El reporte de verificación no es válido.",
                detail: "Se requieren exactamente los controles 1..10, sin duplicados y con resultado consistente.",
                statusCode: StatusCodes.Status422UnprocessableEntity,
                type: "https://demo.local/problems/checklist-report-invalid");
});

app.MapPost("/api/v1/checklist/apply-verification", async (
    HttpContext httpContext,
    IConfiguration configuration,
    IHostEnvironment hostEnvironment,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    var reportPath = ResolveChecklistVerificationReportPath(configuration, hostEnvironment);
    var report = await ReadChecklistVerificationReportAsync(configuration, hostEnvironment, ct);
    if (report is null)
    {
        foreach (var controlId in Enumerable.Range(1, 10))
        {
            await auditPipeline.UpdateChecklistItemAsync(
                controlId,
                false,
                "verificador-sin-reporte",
                Guid.Empty,
                GetCorrelationId(httpContext),
                ct);
        }

        return Results.Problem(
            title: "No existe un reporte de verificación.",
            detail: $"Ejecute scripts/verify-production-checklist.ps1 antes de aplicar el checklist. Ruta buscada: {reportPath}",
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/checklist-report-not-found");
    }

    if (!IsValidChecklistVerificationReport(report))
    {
        return Results.Problem(
            title: "El reporte de verificación no es válido.",
            detail: "Se requieren exactamente los controles 1..10, sin duplicados y con resultado consistente.",
            statusCode: StatusCodes.Status422UnprocessableEntity,
            type: "https://demo.local/problems/checklist-report-invalid");
    }

    try
    {
        foreach (var control in report.Controls.OrderBy(control => control.Id))
        {
            await auditPipeline.UpdateChecklistItemAsync(
                control.Id,
                control.Passed,
                $"verificador-{report.Mode.ToLowerInvariant()}",
                Guid.Empty,
                GetCorrelationId(httpContext),
                ct);
        }

        var checklist = await auditPipeline.GetChecklistAsync(ct);
        return Results.Ok(new ChecklistVerificationApplyResponseDto(
            report.Mode,
            report.Controls.Count(control => control.Passed),
            report.Controls.Count,
            report.AllPassed,
            DateTimeOffset.UtcNow,
            checklist));
    }
    catch (AuditSubsystemDegradedException ex)
    {
        return CreateFailClosedProblem(httpContext, ex);
    }
});

app.MapPut("/api/v1/checklist/{id:int}", async (
    int id,
    HttpContext httpContext,
    [FromBody] UpdateChecklistItemRequestDto request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    try
    {
        var updated = await auditPipeline.UpdateChecklistItemAsync(
            id,
            request.IsCompleted,
            string.IsNullOrWhiteSpace(request.ActorId) ? "presenter" : request.ActorId,
            Guid.Empty,
            GetCorrelationId(httpContext),
            ct);

        if (updated is null)
        {
            return Results.Problem(
                title: "Elemento de checklist no encontrado.",
                detail: $"El control #{id} no existe (debe estar entre 1 y 10).",
                statusCode: StatusCodes.Status404NotFound,
                type: "https://demo.local/problems/checklist-item-not-found",
                instance: httpContext.Request.Path);
        }

        return Results.Ok(updated);
    }
    catch (AuditSubsystemDegradedException ex)
    {
        return CreateFailClosedProblem(httpContext, ex);
    }
});

// Query Audit Events (canonical + Blueprint alias)
async Task<IResult> HandleGetAuditEvents(
    string? scenarioId,
    string? severity,
    string? mode,
    Guid? correlationId,
    AuditPipelineService auditPipeline,
    CancellationToken ct)
{
    SecuritySeverity? parsedSeverity = Enum.TryParse<SecuritySeverity>(severity, true, out var s) ? s : null;
    SecurityMode? parsedMode = Enum.TryParse<SecurityMode>(mode, true, out var m) ? m : null;

    var events = await auditPipeline.QueryEventsAsync(
        new AuditEventFilter(scenarioId, parsedSeverity, parsedMode, correlationId),
        ct);

    return Results.Ok(events);
}

app.MapGet("/api/v1/audit/events", HandleGetAuditEvents);
app.MapGet("/api/v1/audit-events", HandleGetAuditEvents);

// ExportaciÃ³n completa de la bitÃ¡cora sanitizada para revisiÃ³n fuera del frontend.
app.MapGet("/api/v1/audit/events/download", async (
    string? format,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    var events = await auditPipeline.QueryEventsAsync(cancellationToken: ct);
    var timestamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");

    if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
    {
        var csv = new StringBuilder();
        csv.AppendLine("SequenceNumber,TimestampUtc,ActorId,Action,ScenarioId,Mode,Severity,RuleId,HttpStatusCode,DurationMs,CorrelationId,PreviousHash,RecordHash,SanitizedSummaryJson");
        foreach (var auditEvent in events.OrderBy(e => e.SequenceNumber))
        {
            static string Csv(string? value) => $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";
            csv.AppendLine(string.Join(",",
                auditEvent.SequenceNumber,
                Csv(auditEvent.TimestampUtc.ToString("O")),
                Csv(auditEvent.ActorId),
                Csv(auditEvent.Action),
                Csv(auditEvent.ScenarioId),
                Csv(auditEvent.Mode),
                Csv(auditEvent.Severity),
                Csv(auditEvent.RuleId),
                auditEvent.HttpStatusCode?.ToString() ?? string.Empty,
                auditEvent.DurationMs?.ToString() ?? string.Empty,
                Csv(auditEvent.CorrelationId.ToString("D")),
                Csv(auditEvent.PreviousHash),
                Csv(auditEvent.RecordHash),
                Csv(auditEvent.SanitizedSummaryJson)));
        }

        return Results.File(
            Encoding.UTF8.GetBytes(csv.ToString()),
            "text/csv; charset=utf-8",
            $"audit-events-{timestamp}.csv");
    }

    var json = JsonSerializer.Serialize(events.OrderBy(e => e.SequenceNumber), new JsonSerializerOptions
    {
        WriteIndented = true
    });
    return Results.File(
        Encoding.UTF8.GetBytes(json),
        "application/json; charset=utf-8",
        $"audit-events-{timestamp}.json");
});

// Record Audit Event & Evaluate Alert Rules
app.MapPost("/api/v1/audit/events", async (
    HttpContext httpContext,
    [FromBody] RecordAuditEventRequestDto request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    try
    {
        var mode = Enum.TryParse<SecurityMode>(request.Mode, true, out var m) ? m : SecurityMode.Vulnerable;
        var severity = Enum.TryParse<SecuritySeverity>(request.Severity, true, out var s) ? s : SecuritySeverity.Info;
        var correlationId = request.CorrelationId == Guid.Empty ? GetCorrelationId(httpContext) : request.CorrelationId;

        var (auditEvent, alert) = await auditPipeline.RecordEventAndEvaluateRulesAsync(
            sessionId: request.SessionId == Guid.Empty ? Guid.NewGuid() : request.SessionId,
            correlationId: correlationId,
            actorId: string.IsNullOrWhiteSpace(request.ActorId) ? "presenter" : request.ActorId,
            action: request.Action,
            scenarioId: request.ScenarioId,
            mode: mode,
            severity: severity,
            ruleId: request.RuleId,
            httpStatusCode: request.HttpStatusCode,
            durationMs: request.DurationMs,
            evidenceReference: request.EvidenceReference,
            rawSummaryJson: request.RawSummaryJson,
            isSimulated: request.IsSimulated,
            cancellationToken: ct);

        return Results.Ok(new { auditEvent, triggeredAlert = alert });
    }
    catch (AuditSubsystemDegradedException ex)
    {
        return CreateFailClosedProblem(httpContext, ex);
    }
});

// Verify SHA-256 Hash Chain Integrity
app.MapGet("/api/v1/audit/integrity", async (
    HttpContext httpContext,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    var report = await auditPipeline.VerifyIntegrityAndAlertOnTamperingAsync(
        sessionId: null,
        correlationId: GetCorrelationId(httpContext),
        cancellationToken: ct);

    return Results.Ok(report);
});

// Controlled classroom-only tampering: changes the latest stored action without recalculating RecordHash.
app.MapPost("/api/v1/audit/tamper-demo", async (
    HttpContext httpContext,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    const string requiredConfirmation = "ALTERAR-AUDITORIA";
    if (!httpContext.Request.Headers.TryGetValue("X-Lab-Confirmation", out var confirmation) ||
        !string.Equals(confirmation.ToString(), requiredConfirmation, StringComparison.Ordinal))
    {
        return Results.Problem(
            title: "Confirmación de laboratorio requerida.",
            detail: $"Envíe X-Lab-Confirmation: {requiredConfirmation}. Esta operación altera intencionalmente el último registro.",
            statusCode: StatusCodes.Status400BadRequest,
            type: "https://demo.local/problems/audit-tamper-confirmation-required");
    }

    const string modifiedAction = "TamperedActionByClassroomDemo";
    var target = await auditPipeline.TamperLatestEventForDemonstrationAsync(modifiedAction, ct);
    if (target is null)
    {
        return Results.Problem(
            title: "No existen registros para alterar.",
            detail: "Ejecute primero cualquier escenario para crear al menos un AuditEvent.",
            statusCode: StatusCodes.Status409Conflict,
            type: "https://demo.local/problems/audit-event-required");
    }

    return Results.Ok(new
    {
        altered = true,
        target.Id,
        target.SequenceNumber,
        originalAction = target.Action,
        modifiedAction,
        recordHashRecalculated = false,
        nextStep = "GET /api/v1/audit/integrity debe devolver isValid=false y SEC-LOG-001. Para restaurar el laboratorio use POST /api/v1/lab/reset."
    });
});

// Toggle Simulated PostgreSQL Audit Store Failure (Fail-Closed Demonstration)
app.MapPost("/api/v1/audit/simulate-failure", (
    AuditPipelineService auditPipeline,
    [FromBody] Presentation.Api.SimulateAuditFailureRequestDto request) =>
{
    auditPipeline.SetSimulatedFailure(request.SimulateFailure);
    return Results.Ok(new
    {
        isAuditDegraded = auditPipeline.IsAuditDegraded,
        status = auditPipeline.IsAuditDegraded ? "AUDIT DEGRADED" : "LAB READY"
    });
});

// Query Security Alerts
app.MapGet("/api/v1/alerts", async (
    string? status,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    AlertStatus? parsedStatus = Enum.TryParse<AlertStatus>(status, true, out var s) ? s : null;
    var alerts = await auditPipeline.GetAlertsAsync(parsedStatus, ct);
    return Results.Ok(alerts);
});

// Acknowledge Security Alert
app.MapPost("/api/v1/alerts/{id:guid}/acknowledge", async (
    Guid id,
    HttpContext httpContext,
    [FromBody] AcknowledgeAlertRequestDto? request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    try
    {
        var actorId = string.IsNullOrWhiteSpace(request?.ActorId) ? "presenter" : request.ActorId;
        var sessionId = request?.SessionId ?? Guid.Empty;
        var updated = await auditPipeline.AcknowledgeAlertAsync(
            id,
            actorId,
            sessionId,
            GetCorrelationId(httpContext),
            ct);

        if (updated is null)
        {
            return Results.Problem(
                title: "Alerta no encontrada.",
                detail: $"No existe una alerta con el identificador '{id}'.",
                statusCode: StatusCodes.Status404NotFound,
                type: "https://demo.local/problems/alert-not-found",
                instance: httpContext.Request.Path);
        }

        return Results.Ok(updated);
    }
    catch (AuditSubsystemDegradedException ex)
    {
        return CreateFailClosedProblem(httpContext, ex);
    }
});

// Evidence Catalog & Sanitized Export
app.MapGet("/api/v1/evidence", async (AuditPipelineService auditPipeline, CancellationToken ct) =>
{
    var list = await auditPipeline.GetEvidencesAsync(ct);
    return Results.Ok(list);
});

app.MapGet("/api/v1/evidence/{id}/download", async (
    string id,
    string? format,
    HttpContext httpContext,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    var evidence = await auditPipeline.GetEvidenceByIdAsync(id, ct);
    if (evidence is null)
    {
        return Results.Problem(
            title: "Evidencia no encontrada.",
            detail: $"No existe el artefacto '{id}'.",
            statusCode: StatusCodes.Status404NotFound,
            type: "https://demo.local/problems/evidence-not-found",
            instance: httpContext.Request.Path);
    }

    if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
    {
        var csv = new StringBuilder();
        csv.AppendLine("Id,ScenarioId,Mode,CorrelationId,CreatedAtUtc,IsSimulated,ArtifactHashSha256,SanitizedPayload");
        var escapedPayload = evidence.SanitizedPayloadJson.Replace("\"", "\"\"");
        csv.AppendLine($"\"{evidence.Id}\",\"{evidence.ScenarioId}\",\"{evidence.Mode}\",\"{evidence.CorrelationId}\",\"{evidence.CreatedAtUtc:O}\",\"{evidence.IsSimulated}\",\"{evidence.ArtifactHashSha256}\",\"{escapedPayload}\"");
        return Results.File(Encoding.UTF8.GetBytes(csv.ToString()), "text/csv; charset=utf-8", $"{evidence.Id}.csv");
    }

    var jsonBytes = Encoding.UTF8.GetBytes(evidence.SanitizedPayloadJson);
    return Results.File(jsonBytes, "application/json; charset=utf-8", $"{evidence.Id}.json");
});

// Reset Lab (canonical + Blueprint per-scenario alias)
async Task<IResult> HandleResetLab(
    string? scenarioId,
    string? actorId,
    HttpContext httpContext,
    ScenarioOrchestrator orchestrator,
    AuditPipelineService auditPipeline,
    CancellationToken ct)
{
    if (IsViewerForbiddenForMutation(httpContext, out var forbidden))
    {
        return forbidden!;
    }

    await orchestrator.ResetScenariosAsync(scenarioId, ct);
    var result = await auditPipeline.ResetLabAndAuditAsync(
        scenarioId,
        actorId ?? "presenter",
        GetCorrelationId(httpContext),
        ct);

    return Results.Ok(result);
}

app.MapPost("/api/v1/lab/reset", (
    HttpContext httpContext,
    [FromBody] ResetLabRequestDto? request,
    ScenarioOrchestrator orchestrator,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
    HandleResetLab(request?.ScenarioId, request?.ActorId, httpContext, orchestrator, auditPipeline, ct));

app.MapPost("/api/v1/scenarios/{id}/reset", (
    string id,
    HttpContext httpContext,
    ScenarioOrchestrator orchestrator,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
    HandleResetLab(id, "presenter", httpContext, orchestrator, auditPipeline, ct));

app.MapHub<SecurityEventsHub>("/hubs/events");

// Controlled read-only proxy for live browser & curl inspection of allowlisted Demo Plane endpoints
HashSet<string> allowedDemoPlanePaths = new(StringComparer.OrdinalIgnoreCase)
{
    "/demo/error",
    "/swagger/index.html",
    "/openapi/v1.json",
    "/demo/rate-limit",
    "/demo/protected",
    "/demo/secret-status",
    "/health/live"
};

app.MapGet("/api/v1/demo-plane/{target}/{**subpath}", async (
    string target,
    string? subpath,
    HttpContext httpContext,
    IHttpClientFactory httpClientFactory,
    CancellationToken ct) =>
{
    var normalizedSubpath = "/" + (subpath ?? string.Empty).TrimStart('/');
    if (!allowedDemoPlanePaths.Contains(normalizedSubpath))
    {
        return Results.Problem(
            title: "Ruta no permitida en el inspector del Demo Plane.",
            detail: $"Solo se permite inspeccionar las rutas controladas: {string.Join(", ", allowedDemoPlanePaths)}.",
            statusCode: StatusCodes.Status400BadRequest);
    }

    var clientName = string.Equals(target, "vulnerable", StringComparison.OrdinalIgnoreCase)
        ? "VulnerableApi"
        : string.Equals(target, "secure", StringComparison.OrdinalIgnoreCase)
            ? "SecureApi"
            : null;

    if (clientName is null)
    {
        return Results.NotFound();
    }

    var client = httpClientFactory.CreateClient(clientName);
    using var forwardReq = new HttpRequestMessage(HttpMethod.Get, normalizedSubpath);
    if (httpContext.Request.Headers.TryGetValue("X-Lab-Audit-Origin", out var auditOrigin))
    {
        forwardReq.Headers.TryAddWithoutValidation("X-Lab-Audit-Origin", auditOrigin.ToArray());
    }
    if (httpContext.Request.Headers.TryGetValue("Authorization", out var authHeader) &&
        !string.IsNullOrWhiteSpace(authHeader))
    {
        forwardReq.Headers.TryAddWithoutValidation("Authorization", authHeader.ToArray());
    }
    else if (string.Equals(normalizedSubpath, "/demo/protected", StringComparison.OrdinalIgnoreCase))
    {
        // Default to the synthetic untrusted-audience JWT probe if curl is called without an explicit Authorization header
        forwardReq.Headers.TryAddWithoutValidation(
            "Authorization",
            $"Bearer {Infrastructure.Scenarios.Executors.SyntheticJwtProbeTokenBuilder.CreateUntrustedAudienceJwt()}");
    }

    using var resp = await client.SendAsync(forwardReq, ct);
    httpContext.Response.StatusCode = (int)resp.StatusCode;

    foreach (var headerName in new[] { "Server", "X-Powered-By", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy" })
    {
        if (resp.Headers.TryGetValues(headerName, out var hVals))
        {
            httpContext.Response.Headers[$"X-DemoPlane-{headerName}"] = string.Join(", ", hVals);
            if (!string.Equals(headerName, "Server", StringComparison.OrdinalIgnoreCase))
            {
                httpContext.Response.Headers[headerName] = string.Join(", ", hVals);
            }
        }
    }

    if (!resp.IsSuccessStatusCode &&
        string.Equals(normalizedSubpath, "/swagger/index.html", StringComparison.OrdinalIgnoreCase) &&
        httpContext.Request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase))
    {
        return Results.Content(
            $$"""
            <!DOCTYPE html>
            <html lang="es">
            <head>
              <meta charset="utf-8" />
              <title>HTTP {{(int)resp.StatusCode}} {{resp.ReasonPhrase}} — Secure.Api (Hardened Production)</title>
              <style>
                body { margin: 0; font-family: system-ui, sans-serif; background: #090d16; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
                .card { max-width: 680px; background: #111827; border: 2px solid #10b981; border-radius: 10px; padding: 28px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
                .badge { display: inline-block; background: rgba(16, 185, 129, 0.2); border: 1px solid #10b981; color: #a7f3d0; padding: 4px 10px; border-radius: 4px; font-weight: 700; font-size: 0.8rem; margin-bottom: 12px; }
                h1 { margin: 0 0 12px 0; color: #34d399; font-size: 1.5rem; }
                p { color: #cbd5e1; line-height: 1.55; }
                code { background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
              </style>
            </head>
            <body>
              <div class="card">
                <span class="badge">✓ HARDENING VERIFICADO EN CONTENEDOR SECURE-API</span>
                <h1>HTTP {{(int)resp.StatusCode}} ({{resp.ReasonPhrase}})</h1>
                <p>El contenedor <code>secure-api:8080</code> rechazó el acceso a <code>{{normalizedSubpath}}</code> porque se ejecuta bajo el perfil <code>ASPNETCORE_ENVIRONMENT=Production</code>.</p>
                <p>En <code>Secure.Api</code>, <code>app.MapOpenApi()</code> y Swagger UI están restringidos estrictamente por <code>if (app.Environment.IsDevelopment())</code>, evitando la exposición pública de metadatos y rutas en producción.</p>
              </div>
            </body>
            </html>
            """,
            "text/html; charset=utf-8",
            statusCode: (int)resp.StatusCode);
    }

    var contentType = resp.Content.Headers.ContentType?.ToString() ?? "text/plain; charset=utf-8";
    var body = await resp.Content.ReadAsStringAsync(ct);
    return Results.Content(body, contentType, statusCode: (int)resp.StatusCode);
});

app.Run();

namespace Presentation.Api
{
    public sealed class ControlPlaneApiMarker;
    public sealed record SimulateAuditFailureRequestDto(bool SimulateFailure);
}
