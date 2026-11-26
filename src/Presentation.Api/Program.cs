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

// Correlation ID middleware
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

app.MapHub<SecurityEventsHub>("/hubs/events");

app.Run();

public partial class Program;
