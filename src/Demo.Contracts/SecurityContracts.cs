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

public sealed record LiveSecurityEventNotificationDto(
    string Type,
    DateTimeOffset TimestampUtc,
    Guid CorrelationId,
    string ScenarioId,
    string? RuleId,
    string Severity,
    string Summary);
