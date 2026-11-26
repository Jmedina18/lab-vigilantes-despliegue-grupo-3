using System.Text;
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

// Presentation Modules (MOD-00 to MOD-13)
app.MapGet("/api/v1/modules", () => Results.Ok(PresentationCurriculumCatalog.GetAllModules()));
app.MapGet("/api/v1/presentation/modules", () => Results.Ok(PresentationCurriculumCatalog.GetAllModules()));

// Production Checklist (10 items)
app.MapGet("/api/v1/checklist", async (AuditPipelineService auditPipeline, CancellationToken ct) =>
{
    var items = await auditPipeline.GetChecklistAsync(ct);
    return Results.Ok(items);
});

app.MapPut("/api/v1/checklist/{id:int}", async (
    int id,
    HttpContext httpContext,
    [FromBody] UpdateChecklistItemRequestDto request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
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

// Record Audit Event & Evaluate Alert Rules
app.MapPost("/api/v1/audit/events", async (
    HttpContext httpContext,
    [FromBody] RecordAuditEventRequestDto request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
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
        return Results.File(Encoding.UTF8.GetBytes(csv.ToString()), "text/csv", $"{evidence.Id}.csv");
    }

    return Results.Json(evidence);
});

// Reset Lab
app.MapPost("/api/v1/lab/reset", async (
    HttpContext httpContext,
    [FromBody] ResetLabRequestDto? request,
    AuditPipelineService auditPipeline,
    CancellationToken ct) =>
{
    var result = await auditPipeline.ResetLabAndAuditAsync(
        request?.ScenarioId,
        request?.ActorId ?? "presenter",
        GetCorrelationId(httpContext),
        ct);

    return Results.Ok(result);
});

app.MapHub<SecurityEventsHub>("/hubs/events");

app.Run();

public partial class Program;
