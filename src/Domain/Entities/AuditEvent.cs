using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Domain.Enums;

namespace Domain.Entities;

public sealed class AuditEvent
{
    public const string GenesisHash = "GENESIS";

    public Guid Id { get; init; }
    public long SequenceNumber { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
    public Guid CorrelationId { get; init; }
    public Guid SessionId { get; init; }
    public string ActorId { get; init; }
    public string Action { get; init; }
    public string? ScenarioId { get; init; }
    public SecurityMode Mode { get; init; }
    public SecuritySeverity Severity { get; init; }
    public string? RuleId { get; init; }
    public int? HttpStatusCode { get; init; }
    public long? DurationMs { get; init; }
    public string? EvidenceReference { get; init; }
    public string SanitizedSummaryJson { get; init; }
    public bool IsSimulated { get; init; }
    public string PreviousHash { get; init; } = string.Empty;
    public string RecordHash { get; init; } = string.Empty;

    private AuditEvent()
    {
        ActorId = string.Empty;
        Action = string.Empty;
        SanitizedSummaryJson = "{}";
    }

    public AuditEvent(
        Guid id,
        long sequenceNumber,
        DateTimeOffset timestampUtc,
        Guid correlationId,
        Guid sessionId,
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
        string previousHash,
        string? explicitRecordHash = null)
    {
        if (string.IsNullOrWhiteSpace(actorId))
        {
            throw new ArgumentException("ActorId is required.", nameof(actorId));
        }

        if (string.IsNullOrWhiteSpace(action))
        {
            throw new ArgumentException("Action is required.", nameof(action));
        }

        if (string.IsNullOrWhiteSpace(previousHash))
        {
            throw new ArgumentException("PreviousHash is required.", nameof(previousHash));
        }

        Id = id == Guid.Empty ? Guid.NewGuid() : id;
        SequenceNumber = sequenceNumber;
        // PostgreSQL timestamptz stores microseconds while DateTimeOffset uses 100 ns ticks.
        // Normalize before hashing so the canonical payload is identical after persistence.
        var utcTimestamp = timestampUtc.ToUniversalTime();
        TimestampUtc = new DateTimeOffset(
            utcTimestamp.Ticks - (utcTimestamp.Ticks % TimeSpan.TicksPerMicrosecond),
            TimeSpan.Zero);
        CorrelationId = correlationId;
        SessionId = sessionId;
        ActorId = actorId.Trim();
        Action = action.Trim();
        ScenarioId = string.IsNullOrWhiteSpace(scenarioId) ? null : scenarioId.Trim();
        Mode = mode;
        Severity = severity;
        RuleId = string.IsNullOrWhiteSpace(ruleId) ? null : ruleId.Trim();
        HttpStatusCode = httpStatusCode;
        DurationMs = durationMs;
        EvidenceReference = string.IsNullOrWhiteSpace(evidenceReference) ? null : evidenceReference.Trim();
        SanitizedSummaryJson = string.IsNullOrWhiteSpace(sanitizedSummaryJson) ? "{}" : sanitizedSummaryJson.Trim();
        IsSimulated = isSimulated;
        PreviousHash = previousHash.Trim();
        RecordHash = string.IsNullOrWhiteSpace(explicitRecordHash)
            ? ComputeRecordHash()
            : explicitRecordHash.Trim();
    }

    public string ToCanonicalPayload()
    {
        var ts = TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        return string.Join(
            "|",
            Id.ToString("D"),
            SequenceNumber.ToString(CultureInfo.InvariantCulture),
            ts,
            CorrelationId.ToString("D"),
            SessionId.ToString("D"),
            ActorId,
            Action,
            ScenarioId ?? string.Empty,
            Mode.ToString(),
            Severity.ToString(),
            RuleId ?? string.Empty,
            HttpStatusCode?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            DurationMs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            EvidenceReference ?? string.Empty,
            SanitizedSummaryJson,
            IsSimulated ? "true" : "false");
    }

    public string ComputeRecordHash()
    {
        var input = $"{ToCanonicalPayload()}||{PreviousHash}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexStringLower(bytes);
    }

    public bool VerifyIntegrity(string expectedPreviousHash) =>
        string.Equals(PreviousHash, expectedPreviousHash, StringComparison.Ordinal) &&
        string.Equals(RecordHash, ComputeRecordHash(), StringComparison.Ordinal);
}
