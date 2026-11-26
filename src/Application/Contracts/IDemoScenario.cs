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
    string RawObservationJson);

public interface IDemoScenario
{
    string Id { get; }
    string Name { get; }
    string ModuleId { get; }

    Task<ScenarioResult> ExecuteAsync(
        ScenarioContext context,
        CancellationToken cancellationToken);

    Task ResetAsync(CancellationToken cancellationToken);
}
