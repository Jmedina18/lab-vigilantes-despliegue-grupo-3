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
}
