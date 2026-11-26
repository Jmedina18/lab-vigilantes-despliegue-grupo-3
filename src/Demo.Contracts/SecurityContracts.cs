namespace Demo.Contracts;

public static class SecurityRuleIds
{
    public const string HttpErrorDetailsExposed = "SEC-HTTP-001";
    public const string HttpServerHeadersExposed = "SEC-HTTP-002";
    public const string InternalPortExposed = "SEC-PORT-001";
    public const string DatabasePortExposed = "SEC-DB-001";
    public const string SwaggerExposedInProduction = "SEC-SWAGGER-001";
    public const string RateLimitExceededOrMissing = "SEC-RATE-001";
    public const string JwtValidationFailure = "SEC-AUTH-001";
    public const string VulnerableDependencyDetected = "SEC-DEP-001";
    public const string SecretDetectedInConfiguration = "SEC-SECRET-001";
    public const string CiCdSecurityGateFailed = "SEC-CI-001";
    public const string AuditIntegrityOrWriterDegraded = "SEC-LOG-001";
}

public sealed record StartExecutionRequestDto(
    string ScenarioId,
    string Mode,
    Guid PresentationSessionId);

public sealed record ScenarioExecutionResponseDto(
    Guid RunId,
    string ScenarioId,
    string State,
    string Mode,
    Guid CorrelationId,
    int? HttpStatusObserved,
    long? DurationMs,
    bool IsSimulated,
    string? EvidenceId,
    string? TriggeredRuleId);

public sealed record AuditEventDto(
    Guid Id,
    long SequenceNumber,
    DateTimeOffset TimestampUtc,
    Guid CorrelationId,
    Guid SessionId,
    string ActorId,
    string Action,
    string? ScenarioId,
    string Mode,
    string Severity,
    string? RuleId,
    int? HttpStatusCode,
    long? DurationMs,
    string? EvidenceReference,
    string SanitizedSummaryJson,
    bool IsSimulated,
    string PreviousHash,
    string RecordHash);

public sealed record RecordAuditEventRequestDto(
    Guid SessionId,
    Guid CorrelationId,
    string ActorId,
    string Action,
    string? ScenarioId,
    string Mode,
    string Severity,
    string? RuleId,
    int? HttpStatusCode,
    long? DurationMs,
    string? EvidenceReference,
    string RawSummaryJson,
    bool IsSimulated);

public sealed record AuditIntegrityReportDto(
    bool IsValid,
    int TotalEventsVerified,
    Guid? BrokenAtEventId,
    long? BrokenAtSequenceNumber,
    string Summary,
    DateTimeOffset CheckedAtUtc);

public sealed record SecurityAlertDto(
    Guid Id,
    string RuleId,
    string Severity,
    string Title,
    string Description,
    string ScenarioId,
    Guid SessionId,
    Guid CorrelationId,
    Guid SourceEventId,
    string Status,
    int OccurrenceCount,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    string? AcknowledgedBy,
    DateTimeOffset? AcknowledgedUtc);

public sealed record AcknowledgeAlertRequestDto(
    string ActorId,
    Guid? SessionId);

public sealed record LiveSecurityEventNotificationDto(
    string Type,
    DateTimeOffset TimestampUtc,
    Guid CorrelationId,
    string ScenarioId,
    string? RuleId,
    string Severity,
    string Summary);
