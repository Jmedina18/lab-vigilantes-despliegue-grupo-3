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

public static class LabCurlCommands
{
    private const string GatewayBaseUrl = "http://127.0.0.1:5080";
    private const string PresentationSessionId = "11111111-1111-1111-1111-111111111111";

    public static string ExecuteScenario(string scenarioId, string mode) =>
        $"curl.exe --% -i -H \"Content-Type: application/json\" --data-raw \"{{\\\"scenarioId\\\":\\\"{scenarioId}\\\",\\\"mode\\\":\\\"{mode}\\\",\\\"presentationSessionId\\\":\\\"{PresentationSessionId}\\\"}}\" {GatewayBaseUrl}/api/v1/executions";

    public static string InspectDemoPlane(string target, string relativePath) =>
        $"curl.exe -i {GatewayBaseUrl}/demo-plane/{target}/{relativePath.TrimStart('/')}";
}

public enum EvidenceOriginType
{
    Real = 0,
    Fixture = 1,
    ConfigurationAnalysis = 2
}

public sealed record ScenarioCommand(
    string DisplayCommand,
    string ScenarioId,
    string Mode,
    string ExecutorType,
    bool IsEditable = false);

public sealed record CommandExecutionResult(
    string Command,
    int ExitCode,
    int HttpStatus,
    string StandardOutput,
    string StandardError,
    long DurationMs,
    Guid CorrelationId,
    string EvidenceType);

public sealed record RealWorldCaseStudyDto(
    string IncidentTitle,
    string Year,
    string TechnicalFailure,
    string DetectionMethod,
    string ConfirmedImpact,
    string PotentialBlastRadius,
    string ArchitecturalLesson);

public sealed record PresentationModuleDto(
    string Id,
    string Code,
    string Title,
    string Route,
    string OwaspCategory,
    string? ScenarioId,
    string? AssociatedRuleId,
    string TheorySummary,
    string VulnerableConfigurationSnippet,
    string SecureConfigurationSnippet,
    string ExpectedVulnerableOutcome,
    string ExpectedSecureOutcome,
    string KeyTakeaway,
    RealWorldCaseStudyDto CaseStudy,
    string VulnerableDisplayCommand = "",
    string SecureDisplayCommand = "",
    string ExecutorType = "HttpScenarioExecutor",
    string AllowedTechniqueSummary = "");

public sealed record ScenarioSummaryDto(
    string Id,
    string Name,
    string ModuleId,
    string Status,
    string AssociatedRuleId);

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
    string? TriggeredRuleId,
    string? ObservationSummary = null,
    string? SanitizedPayloadJson = null,
    CommandExecutionResult? TerminalResult = null,
    string? EvidenceOrigin = null);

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

public sealed record EvidenceDto(
    string Id,
    string ScenarioId,
    string Mode,
    Guid CorrelationId,
    DateTimeOffset CreatedAtUtc,
    bool IsSimulated,
    string EvidenceType,
    string SanitizedPayloadJson,
    string ArtifactHashSha256);

public sealed record ChecklistItemDto(
    int Id,
    string Title,
    string Category,
    bool IsCompleted,
    string? VerifiedBy,
    DateTimeOffset? VerifiedAtUtc);

public sealed record UpdateChecklistItemRequestDto(
    bool IsCompleted,
    string? ActorId = "presenter");

public sealed record ChecklistVerificationControlDto(
    int Id,
    string Title,
    bool Passed,
    string Evidence,
    string Command);

public sealed record ChecklistVerificationReportDto(
    string SchemaVersion,
    string Mode,
    DateTimeOffset GeneratedAtUtc,
    bool AllPassed,
    IReadOnlyList<ChecklistVerificationControlDto> Controls);

public sealed record ChecklistVerificationApplyResponseDto(
    string Mode,
    int PassedControls,
    int TotalControls,
    bool ProductionReady,
    DateTimeOffset AppliedAtUtc,
    IReadOnlyList<ChecklistItemDto> Checklist);

public sealed record ResetLabRequestDto(
    string? ScenarioId = null,
    string? ActorId = "presenter");

public sealed record ResetLabResponseDto(
    string Status,
    DateTimeOffset ResetTimestampUtc,
    Guid CorrelationId);

public sealed record LiveSecurityEventNotificationDto(
    string Type,
    DateTimeOffset TimestampUtc,
    Guid CorrelationId,
    string ScenarioId,
    string? RuleId,
    string Severity,
    string Summary);
