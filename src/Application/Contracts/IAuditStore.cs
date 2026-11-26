using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;

namespace Application.Contracts;

public sealed record AuditEventFilter(
    string? ScenarioId = null,
    SecuritySeverity? Severity = null,
    SecurityMode? Mode = null,
    Guid? CorrelationId = null);

public interface IAuditStore
{
    bool IsDegraded { get; }
    void SetSimulatedFailure(bool simulateFailure);

    Task<AuditEvent> AppendEventAsync(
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
        string sanitizedSummaryJson,
        bool isSimulated,
        DateTimeOffset? timestampUtc = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<AuditEvent>> QueryEventsAsync(
        AuditEventFilter? filter = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<SecurityAlert>> GetAlertsAsync(
        AlertStatus? status = null,
        CancellationToken cancellationToken = default);

    Task<SecurityAlert?> GetAlertByIdAsync(
        Guid alertId,
        CancellationToken cancellationToken = default);

    Task SaveOrUpdateAlertAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ChecklistItem>> GetChecklistItemsAsync(
        CancellationToken cancellationToken = default);

    Task<ChecklistItem?> UpdateChecklistItemAsync(
        int id,
        bool isCompleted,
        string actorId,
        DateTimeOffset timestampUtc,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<Evidence>> GetEvidencesAsync(
        CancellationToken cancellationToken = default);

    Task<Evidence?> GetEvidenceByIdAsync(
        string id,
        CancellationToken cancellationToken = default);

    Task SaveEvidenceAsync(
        Evidence evidence,
        CancellationToken cancellationToken = default);

    Task TamperEventForDemonstrationAsync(
        Guid eventId,
        string modifiedAction,
        CancellationToken cancellationToken = default);

    Task ResetAsync(CancellationToken cancellationToken = default);
}

public interface ISecurityEventBroadcaster
{
    Task BroadcastAuditEventAsync(AuditEventDto auditEvent, CancellationToken cancellationToken = default);
    Task BroadcastAlertAsync(SecurityAlertDto alert, string notificationType, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<LiveSecurityEventNotificationDto>> GetRecentNotificationsAsync(int maxCount = 50, CancellationToken cancellationToken = default);
}
