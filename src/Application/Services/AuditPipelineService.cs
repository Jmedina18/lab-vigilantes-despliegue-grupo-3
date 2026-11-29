using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Application.Contracts;
using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;
using Domain.Exceptions;

namespace Application.Services;

public sealed class AuditPipelineService
{
    private readonly IAuditStore _auditStore;
    private readonly ISecurityEventBroadcaster _broadcaster;

    public AuditPipelineService(IAuditStore auditStore, ISecurityEventBroadcaster broadcaster)
    {
        _auditStore = auditStore;
        _broadcaster = broadcaster;
    }

    public bool IsAuditDegraded => _auditStore.IsDegraded;

    public void EnsureAuditAvailableOrFailClosed()
    {
        if (_auditStore.IsDegraded)
        {
            throw new AuditSubsystemDegradedException(
                "El subsistema de auditoría PostgreSQL se encuentra en estado AUDIT DEGRADED (Fail-Closed). No se permiten ejecuciones mutables.");
        }
    }

    public void SetSimulatedFailure(bool simulateFailure) =>
        _auditStore.SetSimulatedFailure(simulateFailure);

    public async Task<(AuditEventDto Event, SecurityAlertDto? TriggeredAlert)> RecordEventAndEvaluateRulesAsync(
        Guid sessionId,
        Guid correlationId,
        string actorId,
        string action,
        string? scenarioId,
        SecurityMode mode,
        SecuritySeverity severity,
        string? ruleId,
        int? httpStatusCode,
        long? durationMs,
        string? evidenceReference,
        string? rawSummaryJson,
        bool isSimulated,
        DateTimeOffset? timestampUtc = null,
        CancellationToken cancellationToken = default)
    {
        EnsureAuditAvailableOrFailClosed();

        var sanitizedSummary = SensitiveDataRedactor.Redact(
            string.IsNullOrWhiteSpace(rawSummaryJson) ? "{}" : rawSummaryJson);
        var sanitizedEvidenceRef = string.IsNullOrWhiteSpace(evidenceReference)
            ? null
            : SensitiveDataRedactor.Redact(evidenceReference);

        var auditEvent = await _auditStore.AppendEventAsync(
            sessionId: sessionId,
            correlationId: correlationId,
            actorId: actorId,
            action: action,
            scenarioId: scenarioId,
            mode: mode,
            severity: severity,
            ruleId: ruleId,
            httpStatusCode: httpStatusCode,
            durationMs: durationMs,
            evidenceReference: sanitizedEvidenceRef,
            sanitizedSummaryJson: sanitizedSummary,
            isSimulated: isSimulated,
            timestampUtc: timestampUtc,
            cancellationToken: cancellationToken);

        var eventDto = MapToDto(auditEvent);
        await TryMirrorAuditLogToArtifactsAsync(eventDto, cancellationToken);
        await _broadcaster.BroadcastAuditEventAsync(eventDto, cancellationToken);

        SecurityAlertDto? alertDto = null;
        var matchedRule = AlertRuleEngine.ResolveRule(auditEvent);
        if (matchedRule is not null)
        {
            var activeAlerts = await _auditStore.GetAlertsAsync(AlertStatus.Active, cancellationToken);
            var (alert, isNew) = AlertRuleEngine.EvaluateAndDeduplicate(auditEvent, matchedRule, activeAlerts);
            await _auditStore.SaveOrUpdateAlertAsync(alert, cancellationToken);
            alertDto = MapToDto(alert);
            await _broadcaster.BroadcastAlertAsync(
                alertDto,
                isNew ? "AlertCreated" : "AlertUpdated",
                cancellationToken);
        }

        return (eventDto, alertDto);
    }

    public async Task<IReadOnlyList<AuditEventDto>> QueryEventsAsync(
        AuditEventFilter? filter = null,
        CancellationToken cancellationToken = default)
    {
        var events = await _auditStore.QueryEventsAsync(filter, cancellationToken);
        return events.Select(MapToDto).ToArray();
    }

    public async Task<AuditIntegrityReportDto> VerifyIntegrityAndAlertOnTamperingAsync(
        Guid? sessionId = null,
        Guid? correlationId = null,
        CancellationToken cancellationToken = default)
    {
        var allEvents = await _auditStore.QueryEventsAsync(null, cancellationToken);
        var ordered = allEvents.OrderBy(e => e.SequenceNumber).ToArray();
        var report = AuditIntegrityVerifier.VerifyChain(ordered);

        if (!report.IsValid && !_auditStore.IsDegraded)
        {
            var activeAlerts = await _auditStore.GetAlertsAsync(AlertStatus.Active, cancellationToken);
            var rule = AlertRuleEngine.GetAllRules()
                .First(r => r.RuleId == SecurityRuleIds.AuditIntegrityOrWriterDegraded);

            var syntheticEvent = new AuditEvent(
                id: report.BrokenAtEventId ?? Guid.NewGuid(),
                sequenceNumber: report.BrokenAtSequenceNumber ?? 0,
                timestampUtc: report.CheckedAtUtc,
                correlationId: correlationId ?? Guid.NewGuid(),
                sessionId: sessionId ?? Guid.Empty,
                actorId: "system",
                action: "AuditIntegrityCompromised",
                scenarioId: "audit-integrity",
                mode: SecurityMode.Vulnerable,
                severity: SecuritySeverity.Critical,
                ruleId: SecurityRuleIds.AuditIntegrityOrWriterDegraded,
                httpStatusCode: null,
                durationMs: null,
                evidenceReference: null,
                sanitizedSummaryJson: $"{{\"brokenSequence\":{report.BrokenAtSequenceNumber ?? 0}}}",
                isSimulated: false,
                previousHash: AuditEvent.GenesisHash);

            var (alert, isNew) = AlertRuleEngine.EvaluateAndDeduplicate(syntheticEvent, rule, activeAlerts);
            await _auditStore.SaveOrUpdateAlertAsync(alert, cancellationToken);
            await _broadcaster.BroadcastAlertAsync(
                MapToDto(alert),
                isNew ? "AlertCreated" : "AlertUpdated",
                cancellationToken);
        }

        return report;
    }

    public async Task<AuditEventDto?> TamperLatestEventForDemonstrationAsync(
        string modifiedAction,
        CancellationToken cancellationToken = default)
    {
        EnsureAuditAvailableOrFailClosed();

        var events = await _auditStore.QueryEventsAsync(null, cancellationToken);
        var target = events.OrderByDescending(e => e.SequenceNumber).FirstOrDefault();
        if (target is null)
        {
            return null;
        }

        await _auditStore.TamperEventForDemonstrationAsync(target.Id, modifiedAction, cancellationToken);
        return MapToDto(target);
    }

    public async Task<IReadOnlyList<SecurityAlertDto>> GetAlertsAsync(
        AlertStatus? status = null,
        CancellationToken cancellationToken = default)
    {
        var alerts = await _auditStore.GetAlertsAsync(status, cancellationToken);
        return alerts.Select(MapToDto).ToArray();
    }

    public async Task<SecurityAlertDto?> AcknowledgeAlertAsync(
        Guid alertId,
        string actorId,
        Guid sessionId,
        Guid correlationId,
        CancellationToken cancellationToken = default)
    {
        EnsureAuditAvailableOrFailClosed();

        var alert = await _auditStore.GetAlertByIdAsync(alertId, cancellationToken);
        if (alert is null)
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        alert.Acknowledge(actorId, now);
        await _auditStore.SaveOrUpdateAlertAsync(alert, cancellationToken);

        await RecordEventAndEvaluateRulesAsync(
            sessionId: sessionId == Guid.Empty ? alert.SessionId : sessionId,
            correlationId: correlationId,
            actorId: actorId,
            action: "AlertAcknowledged",
            scenarioId: alert.ScenarioId,
            mode: SecurityMode.Secure,
            severity: SecuritySeverity.Info,
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 1,
            evidenceReference: null,
            rawSummaryJson: $"{{\"acknowledgedAlertId\":\"{alert.Id}\",\"ruleId\":\"{alert.RuleId}\"}}",
            isSimulated: false,
            timestampUtc: now,
            cancellationToken: cancellationToken);

        var dto = MapToDto(alert);
        await _broadcaster.BroadcastAlertAsync(dto, "AlertAcknowledged", cancellationToken);
        return dto;
    }

    public async Task<IReadOnlyList<ChecklistItemDto>> GetChecklistAsync(
        CancellationToken cancellationToken = default)
    {
        var items = await _auditStore.GetChecklistItemsAsync(cancellationToken);
        return items.Select(MapToDto).ToArray();
    }

    public async Task<ChecklistItemDto?> UpdateChecklistItemAsync(
        int id,
        bool isCompleted,
        string actorId,
        Guid sessionId,
        Guid correlationId,
        CancellationToken cancellationToken = default)
    {
        EnsureAuditAvailableOrFailClosed();

        var now = DateTimeOffset.UtcNow;
        var updated = await _auditStore.UpdateChecklistItemAsync(id, isCompleted, actorId, now, cancellationToken);
        if (updated is null)
        {
            return null;
        }

        await RecordEventAndEvaluateRulesAsync(
            sessionId: sessionId == Guid.Empty ? Guid.NewGuid() : sessionId,
            correlationId: correlationId,
            actorId: actorId,
            action: "ChecklistItemUpdated",
            scenarioId: "production-checklist",
            mode: SecurityMode.Secure,
            severity: SecuritySeverity.Info,
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 1,
            evidenceReference: null,
            rawSummaryJson: $"{{\"checklistItemId\":{id},\"isCompleted\":{(isCompleted ? "true" : "false")}}}",
            isSimulated: false,
            timestampUtc: now,
            cancellationToken: cancellationToken);

        return MapToDto(updated);
    }

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static string FormatPrettyJson(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(doc.RootElement, PrettyJsonOptions);
        }
        catch
        {
            return json;
        }
    }

    public async Task<EvidenceDto> SaveSanitizedEvidenceAsync(
        string scenarioId,
        SecurityMode mode,
        Guid correlationId,
        bool isSimulated,
        string evidenceType,
        string rawPayloadJson,
        CancellationToken cancellationToken = default)
    {
        EnsureAuditAvailableOrFailClosed();

        var sanitizedPayload = FormatPrettyJson(SensitiveDataRedactor.Redact(rawPayloadJson));
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(sanitizedPayload));
        var sha256 = Convert.ToHexStringLower(hashBytes);
        var id = $"ev-{scenarioId}-{mode.ToString().ToLowerInvariant()}-{sha256[..8]}";

        var evidence = new Evidence(
            id: id,
            scenarioId: scenarioId,
            mode: mode,
            correlationId: correlationId,
            createdAtUtc: DateTimeOffset.UtcNow,
            isSimulated: isSimulated,
            evidenceType: evidenceType,
            sanitizedPayloadJson: sanitizedPayload,
            artifactHashSha256: sha256);

        await _auditStore.SaveEvidenceAsync(evidence, cancellationToken);
        var dto = MapToDto(evidence);
        await TryMirrorEvidenceToArtifactsAsync(dto, cancellationToken);
        return dto;
    }

    private static string ResolveArtifactsRoot()
    {
        var envRoot = Environment.GetEnvironmentVariable("Artifacts__RootPath");
        if (!string.IsNullOrWhiteSpace(envRoot))
        {
            return envRoot;
        }

        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null &&
               !File.Exists(Path.Combine(current.FullName, "VigilantesDelDespliegue.slnx")) &&
               !Directory.Exists(Path.Combine(current.FullName, "evidence")))
        {
            current = current.Parent;
        }

        return Path.Combine(current?.FullName ?? AppContext.BaseDirectory, "artifacts");
    }

    private static async Task TryMirrorEvidenceToArtifactsAsync(EvidenceDto evidence, CancellationToken ct)
    {
        try
        {
            var exportsDir = Path.Combine(ResolveArtifactsRoot(), "exports");
            Directory.CreateDirectory(exportsDir);
            var filePath = Path.Combine(exportsDir, $"{evidence.Id}.json");
            await File.WriteAllBytesAsync(filePath, Encoding.UTF8.GetBytes(evidence.SanitizedPayloadJson), ct);
        }
        catch
        {
            // Non-fatal mirror write
        }
    }

    private async Task TryMirrorAuditLogToArtifactsAsync(AuditEventDto latestEvent, CancellationToken ct)
    {
        try
        {
            var logsDir = Path.Combine(ResolveArtifactsRoot(), "logs");
            Directory.CreateDirectory(logsDir);
            var jsonlLine = JsonSerializer.Serialize(latestEvent) + Environment.NewLine;
            await File.AppendAllTextAsync(Path.Combine(logsDir, "audit-events.jsonl"), jsonlLine, Encoding.UTF8, ct);

            var allEvents = await QueryEventsAsync(null, ct);
            var fullJson = JsonSerializer.Serialize(allEvents.OrderBy(e => e.SequenceNumber), PrettyJsonOptions);
            await File.WriteAllTextAsync(Path.Combine(logsDir, "audit-events.json"), fullJson, Encoding.UTF8, ct);
        }
        catch
        {
            // Non-fatal mirror write
        }
    }

    public async Task<IReadOnlyList<EvidenceDto>> GetEvidencesAsync(
        CancellationToken cancellationToken = default)
    {
        var list = await _auditStore.GetEvidencesAsync(cancellationToken);
        return list.Select(MapToDto).ToArray();
    }

    public async Task<EvidenceDto?> GetEvidenceByIdAsync(
        string id,
        CancellationToken cancellationToken = default)
    {
        var ev = await _auditStore.GetEvidenceByIdAsync(id, cancellationToken);
        return ev is null ? null : MapToDto(ev);
    }

    public async Task<ResetLabResponseDto> ResetLabAndAuditAsync(
        string? scenarioId,
        string actorId,
        Guid correlationId,
        CancellationToken cancellationToken = default)
    {
        await _auditStore.ResetAsync(cancellationToken);
        var now = DateTimeOffset.UtcNow;

        await RecordEventAndEvaluateRulesAsync(
            sessionId: Guid.NewGuid(),
            correlationId: correlationId,
            actorId: string.IsNullOrWhiteSpace(actorId) ? "presenter" : actorId,
            action: "LabResetCompleted",
            scenarioId: string.IsNullOrWhiteSpace(scenarioId) ? "all-scenarios" : scenarioId,
            mode: SecurityMode.Secure,
            severity: SecuritySeverity.Info,
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 5,
            evidenceReference: null,
            rawSummaryJson: "{\"resetStatus\":\"Ready\"}",
            isSimulated: false,
            timestampUtc: now,
            cancellationToken: cancellationToken);

        return new ResetLabResponseDto("Ready", now, correlationId);
    }

    public static AuditEventDto MapToDto(AuditEvent e) =>
        new(
            e.Id,
            e.SequenceNumber,
            e.TimestampUtc,
            e.CorrelationId,
            e.SessionId,
            e.ActorId,
            e.Action,
            e.ScenarioId,
            e.Mode.ToString(),
            e.Severity.ToString(),
            e.RuleId,
            e.HttpStatusCode,
            e.DurationMs,
            e.EvidenceReference,
            e.SanitizedSummaryJson,
            e.IsSimulated,
            e.PreviousHash,
            e.RecordHash);

    public static SecurityAlertDto MapToDto(SecurityAlert a) =>
        new(
            a.Id,
            a.RuleId,
            a.Severity.ToString(),
            a.Title,
            a.Description,
            a.ScenarioId,
            a.SessionId,
            a.CorrelationId,
            a.SourceEventId,
            a.Status.ToString(),
            a.OccurrenceCount,
            a.FirstSeenUtc,
            a.LastSeenUtc,
            a.AcknowledgedBy,
            a.AcknowledgedUtc);

    public static ChecklistItemDto MapToDto(ChecklistItem c) =>
        new(c.Id, c.Title, c.Category, c.IsCompleted, c.VerifiedBy, c.VerifiedAtUtc);

    public static EvidenceDto MapToDto(Evidence e) =>
        new(
            e.Id,
            e.ScenarioId,
            e.Mode.ToString(),
            e.CorrelationId,
            e.CreatedAtUtc,
            e.IsSimulated,
            e.EvidenceType,
            e.SanitizedPayloadJson,
            e.ArtifactHashSha256);
}
