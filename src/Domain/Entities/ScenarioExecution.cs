using Domain.Enums;
using Domain.Exceptions;

namespace Domain.Entities;

public sealed class ScenarioExecution
{
    public Guid RunId { get; init; } = Guid.NewGuid();
    public string ScenarioId { get; init; }
    public Guid SessionId { get; init; }
    public Guid CorrelationId { get; init; }
    public string IdempotencyKey { get; init; }
    public SecurityMode Mode { get; init; }
    public ScenarioStatus Status { get; private set; } = ScenarioStatus.Ready;
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? StartedAtUtc { get; private set; }
    public DateTimeOffset? CompletedAtUtc { get; private set; }
    public int? HttpStatusObserved { get; private set; }
    public long? DurationMs { get; private set; }
    public bool IsSimulated { get; private set; }
    public string? EvidenceId { get; private set; }
    public string? TriggeredRuleId { get; private set; }
    public string? FailureReason { get; private set; }

    private ScenarioExecution()
    {
        ScenarioId = string.Empty;
        IdempotencyKey = string.Empty;
    }

    public ScenarioExecution(
        string scenarioId,
        Guid sessionId,
        Guid correlationId,
        string idempotencyKey,
        SecurityMode mode)
    {
        if (string.IsNullOrWhiteSpace(scenarioId))
        {
            throw new ArgumentException("ScenarioId is required.", nameof(scenarioId));
        }

        if (string.IsNullOrWhiteSpace(idempotencyKey))
        {
            throw new ArgumentException("IdempotencyKey is required.", nameof(idempotencyKey));
        }

        ScenarioId = scenarioId.Trim();
        SessionId = sessionId;
        CorrelationId = correlationId;
        IdempotencyKey = idempotencyKey.Trim();
        Mode = mode;
    }

    public void Start(DateTimeOffset timestampUtc)
    {
        EnsureCanTransitionTo(ScenarioStatus.Starting);
        Status = ScenarioStatus.Starting;
        StartedAtUtc = timestampUtc;
    }

    public void MarkRunning()
    {
        EnsureCanTransitionTo(ScenarioStatus.Running);
        Status = ScenarioStatus.Running;
    }

    public void Complete(
        int httpStatusObserved,
        long durationMs,
        bool isSimulated,
        string? evidenceId,
        string? triggeredRuleId,
        DateTimeOffset completedAtUtc)
    {
        EnsureCanTransitionTo(ScenarioStatus.Completed);
        HttpStatusObserved = httpStatusObserved;
        DurationMs = durationMs;
        IsSimulated = isSimulated;
        EvidenceId = evidenceId;
        TriggeredRuleId = triggeredRuleId;
        CompletedAtUtc = completedAtUtc;
        Status = ScenarioStatus.Completed;
    }

    public void Fail(string reason, DateTimeOffset failedAtUtc)
    {
        EnsureCanTransitionTo(ScenarioStatus.Failed);
        FailureReason = string.IsNullOrWhiteSpace(reason) ? "Unspecified execution failure." : reason.Trim();
        CompletedAtUtc = failedAtUtc;
        Status = ScenarioStatus.Failed;
    }

    public void BeginCancel()
    {
        EnsureCanTransitionTo(ScenarioStatus.Cancelling);
        Status = ScenarioStatus.Cancelling;
    }

    public void CompleteCancel(DateTimeOffset cancelledAtUtc)
    {
        EnsureCanTransitionTo(ScenarioStatus.Cancelled);
        CompletedAtUtc = cancelledAtUtc;
        Status = ScenarioStatus.Cancelled;
    }

    public void BeginReset()
    {
        EnsureCanTransitionTo(ScenarioStatus.Resetting);
        Status = ScenarioStatus.Resetting;
    }

    public void CompleteReset()
    {
        EnsureCanTransitionTo(ScenarioStatus.Ready);
        FailureReason = null;
        Status = ScenarioStatus.Ready;
    }

    public static bool IsValidTransition(ScenarioStatus current, ScenarioStatus target) =>
        (current, target) switch
        {
            (ScenarioStatus.Ready, ScenarioStatus.Starting) => true,
            (ScenarioStatus.Starting, ScenarioStatus.Running) => true,
            (ScenarioStatus.Starting, ScenarioStatus.Failed) => true,
            (ScenarioStatus.Running, ScenarioStatus.Completed) => true,
            (ScenarioStatus.Running, ScenarioStatus.Failed) => true,
            (ScenarioStatus.Running, ScenarioStatus.Cancelling) => true,
            (ScenarioStatus.Cancelling, ScenarioStatus.Cancelled) => true,
            (ScenarioStatus.Completed, ScenarioStatus.Resetting) => true,
            (ScenarioStatus.Failed, ScenarioStatus.Resetting) => true,
            (ScenarioStatus.Cancelled, ScenarioStatus.Resetting) => true,
            (ScenarioStatus.Ready, ScenarioStatus.Resetting) => true,
            (ScenarioStatus.Resetting, ScenarioStatus.Ready) => true,
            _ => false
        };

    private void EnsureCanTransitionTo(ScenarioStatus target)
    {
        if (!IsValidTransition(Status, target))
        {
            throw new InvalidScenarioStateTransitionException(ScenarioId, Status, target);
        }
    }
}
