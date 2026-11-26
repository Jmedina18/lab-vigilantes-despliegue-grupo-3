using Domain.Enums;

namespace Domain.Exceptions;

public sealed class InvalidScenarioStateTransitionException : InvalidOperationException
{
    public string ScenarioId { get; }
    public ScenarioStatus CurrentStatus { get; }
    public ScenarioStatus TargetStatus { get; }

    public InvalidScenarioStateTransitionException(
        string scenarioId,
        ScenarioStatus currentStatus,
        ScenarioStatus targetStatus)
        : base($"Invalid state transition for scenario '{scenarioId}' from '{currentStatus}' to '{targetStatus}'.")
    {
        ScenarioId = scenarioId;
        CurrentStatus = currentStatus;
        TargetStatus = targetStatus;
    }
}

public sealed class AuditSubsystemDegradedException : InvalidOperationException
{
    public string RuleId => "SEC-LOG-001";

    public AuditSubsystemDegradedException(string message)
        : base(message)
    {
    }
}
