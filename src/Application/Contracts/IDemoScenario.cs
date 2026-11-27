using Demo.Contracts;
using Domain.Enums;

namespace Application.Contracts;

public sealed record ScenarioContext(
    string ScenarioId,
    SecurityMode Mode,
    Guid SessionId,
    Guid CorrelationId,
    string ActorId);

public sealed record ScenarioResult(
    string ScenarioId,
    SecurityMode Mode,
    bool Succeeded,
    int HttpStatusObserved,
    long DurationMs,
    bool IsSimulated,
    string? TriggeredRuleId,
    SecuritySeverity Severity,
    string Summary,
    string RawObservationJson,
    CommandExecutionResult? TerminalResult = null,
    EvidenceOriginType OriginType = EvidenceOriginType.Real);

public interface IDemoScenario
{
    string Id { get; }
    string Name { get; }
    string ModuleId { get; }
    ScenarioCommand GetCommand(SecurityMode mode);

    Task<ScenarioResult> ExecuteAsync(
        ScenarioContext context,
        CancellationToken cancellationToken);

    Task ResetAsync(CancellationToken cancellationToken);
}
