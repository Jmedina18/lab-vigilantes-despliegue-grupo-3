using Domain.Enums;

namespace Domain.Entities;

public sealed class SecurityAlert
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string RuleId { get; init; }
    public SecuritySeverity Severity { get; init; }
    public string Title { get; init; }
    public string Description { get; init; }
    public string ScenarioId { get; init; }
    public Guid SessionId { get; init; }
    public Guid CorrelationId { get; private set; }
    public Guid SourceEventId { get; private set; }
    public AlertStatus Status { get; private set; } = AlertStatus.Active;
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; private set; }
    public int OccurrenceCount { get; private set; } = 1;
    public string? AcknowledgedBy { get; private set; }
    public DateTimeOffset? AcknowledgedUtc { get; private set; }

    private SecurityAlert()
    {
        RuleId = string.Empty;
        Title = string.Empty;
        Description = string.Empty;
        ScenarioId = string.Empty;
    }

    public SecurityAlert(
        string ruleId,
        SecuritySeverity severity,
        string title,
        string description,
        string scenarioId,
        Guid sessionId,
        Guid correlationId,
        Guid sourceEventId,
        DateTimeOffset timestampUtc)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            throw new ArgumentException("RuleId is required.", nameof(ruleId));
        }

        if (string.IsNullOrWhiteSpace(title))
        {
            throw new ArgumentException("Title is required.", nameof(title));
        }

        if (string.IsNullOrWhiteSpace(scenarioId))
        {
            throw new ArgumentException("ScenarioId is required.", nameof(scenarioId));
        }

        RuleId = ruleId.Trim();
        Severity = severity;
        Title = title.Trim();
        Description = description?.Trim() ?? string.Empty;
        ScenarioId = scenarioId.Trim();
        SessionId = sessionId;
        CorrelationId = correlationId;
        SourceEventId = sourceEventId;
        FirstSeenUtc = timestampUtc.ToUniversalTime();
        LastSeenUtc = FirstSeenUtc;
    }

    public bool MatchesDeduplicationWindow(
        string ruleId,
        string scenarioId,
        Guid sessionId,
        DateTimeOffset eventTimestampUtc,
        TimeSpan window)
    {
        if (Status != AlertStatus.Active)
        {
            return false;
        }

        if (!string.Equals(RuleId, ruleId, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(ScenarioId, scenarioId, StringComparison.OrdinalIgnoreCase) ||
            SessionId != sessionId)
        {
            return false;
        }

        var delta = (eventTimestampUtc.ToUniversalTime() - LastSeenUtc).Duration();
        return delta <= window;
    }

    public void RegisterOccurrence(Guid correlationId, Guid sourceEventId, DateTimeOffset timestampUtc)
    {
        OccurrenceCount++;
        CorrelationId = correlationId;
        SourceEventId = sourceEventId;
        LastSeenUtc = timestampUtc.ToUniversalTime();
    }

    public void Acknowledge(string acknowledgedBy, DateTimeOffset acknowledgedAtUtc)
    {
        if (string.IsNullOrWhiteSpace(acknowledgedBy))
        {
            throw new ArgumentException("AcknowledgedBy is required.", nameof(acknowledgedBy));
        }

        Status = AlertStatus.Acknowledged;
        AcknowledgedBy = acknowledgedBy.Trim();
        AcknowledgedUtc = acknowledgedAtUtc.ToUniversalTime();
    }
}
