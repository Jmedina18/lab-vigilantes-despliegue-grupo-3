using Domain.Entities;
using Domain.Enums;
using Domain.Exceptions;

namespace Domain.Tests;

public sealed class DomainFoundationTests
{
    [Fact]
    public void ScenarioExecution_FollowsValidLifecycle_AndReturnsToReadyOnReset()
    {
        var execution = new ScenarioExecution(
            scenarioId: "swagger-exposure",
            sessionId: Guid.NewGuid(),
            correlationId: Guid.NewGuid(),
            idempotencyKey: "idem-001",
            mode: SecurityMode.Vulnerable);

        Assert.Equal(ScenarioStatus.Ready, execution.Status);

        var now = DateTimeOffset.UtcNow;
        execution.Start(now);
        Assert.Equal(ScenarioStatus.Starting, execution.Status);

        execution.MarkRunning();
        Assert.Equal(ScenarioStatus.Running, execution.Status);

        execution.Complete(
            httpStatusObserved: 200,
            durationMs: 18,
            isSimulated: false,
            evidenceId: "ev-06",
            triggeredRuleId: "SEC-SWAGGER-001",
            completedAtUtc: now.AddMilliseconds(18));

        Assert.Equal(ScenarioStatus.Completed, execution.Status);
        Assert.Equal(200, execution.HttpStatusObserved);

        execution.BeginReset();
        Assert.Equal(ScenarioStatus.Resetting, execution.Status);

        execution.CompleteReset();
        Assert.Equal(ScenarioStatus.Ready, execution.Status);
    }

    [Fact]
    public void ScenarioExecution_RejectsInvalidTransition_WhenAlreadyRunning()
    {
        var execution = new ScenarioExecution(
            scenarioId: "swagger-exposure",
            sessionId: Guid.NewGuid(),
            correlationId: Guid.NewGuid(),
            idempotencyKey: "idem-002",
            mode: SecurityMode.Vulnerable);

        execution.Start(DateTimeOffset.UtcNow);
        execution.MarkRunning();

        var ex = Assert.Throws<InvalidScenarioStateTransitionException>(
            () => execution.Start(DateTimeOffset.UtcNow));

        Assert.Equal(ScenarioStatus.Running, ex.CurrentStatus);
        Assert.Equal(ScenarioStatus.Starting, ex.TargetStatus);
    }

    [Fact]
    public void AuditEvent_ComputesAndVerifiesChainedSha256Hashes_AndDetectsTampering()
    {
        var sessionId = Guid.NewGuid();
        var correlationId = Guid.NewGuid();
        var t0 = new DateTimeOffset(2026, 11, 25, 21, 0, 0, TimeSpan.Zero);

        var event1 = new AuditEvent(
            id: Guid.NewGuid(),
            sequenceNumber: 1,
            timestampUtc: t0,
            correlationId: correlationId,
            sessionId: sessionId,
            actorId: "presenter",
            action: "ScenarioStarted",
            scenarioId: "swagger-exposure",
            mode: SecurityMode.Vulnerable,
            severity: SecuritySeverity.Info,
            ruleId: null,
            httpStatusCode: null,
            durationMs: null,
            evidenceReference: null,
            sanitizedSummaryJson: "{\"step\":\"start\"}",
            isSimulated: false,
            previousHash: AuditEvent.GenesisHash);

        var event2 = new AuditEvent(
            id: Guid.NewGuid(),
            sequenceNumber: 2,
            timestampUtc: t0.AddSeconds(1),
            correlationId: correlationId,
            sessionId: sessionId,
            actorId: "presenter",
            action: "SwaggerExposureDetected",
            scenarioId: "swagger-exposure",
            mode: SecurityMode.Vulnerable,
            severity: SecuritySeverity.Medium,
            ruleId: "SEC-SWAGGER-001",
            httpStatusCode: 200,
            durationMs: 24,
            evidenceReference: "evidence/samples/ev-06-swagger-prod-comparison.json",
            sanitizedSummaryJson: "{\"swaggerUiAvailable\":true}",
            isSimulated: false,
            previousHash: event1.RecordHash);

        Assert.True(event1.VerifyIntegrity(AuditEvent.GenesisHash));
        Assert.True(event2.VerifyIntegrity(event1.RecordHash));
        Assert.Equal(0, event1.TimestampUtc.Ticks % TimeSpan.TicksPerMicrosecond);

        // Simulate tampering with stored record while keeping original RecordHash
        var tamperedEvent2 = new AuditEvent(
            id: event2.Id,
            sequenceNumber: event2.SequenceNumber,
            timestampUtc: event2.TimestampUtc,
            correlationId: event2.CorrelationId,
            sessionId: event2.SessionId,
            actorId: "attacker",
            action: event2.Action,
            scenarioId: event2.ScenarioId,
            mode: event2.Mode,
            severity: event2.Severity,
            ruleId: event2.RuleId,
            httpStatusCode: 404,
            durationMs: event2.DurationMs,
            evidenceReference: event2.EvidenceReference,
            sanitizedSummaryJson: event2.SanitizedSummaryJson,
            isSimulated: event2.IsSimulated,
            previousHash: event1.RecordHash,
            explicitRecordHash: event2.RecordHash);

        Assert.False(tamperedEvent2.VerifyIntegrity(event1.RecordHash));
    }

    [Fact]
    public void SecurityAlert_DeduplicatesWithinTimeWindow_AndAcknowledgesCorrectly()
    {
        var sessionId = Guid.NewGuid();
        var t0 = DateTimeOffset.UtcNow;

        var alert = new SecurityAlert(
            ruleId: "SEC-RATE-001",
            severity: SecuritySeverity.Medium,
            title: "Rate limit exceeded",
            description: "More than 5 requests in 10 seconds.",
            scenarioId: "rate-limiting",
            sessionId: sessionId,
            correlationId: Guid.NewGuid(),
            sourceEventId: Guid.NewGuid(),
            timestampUtc: t0);

        Assert.Equal(1, alert.OccurrenceCount);
        Assert.True(alert.MatchesDeduplicationWindow(
            "SEC-RATE-001",
            "rate-limiting",
            sessionId,
            t0.AddSeconds(5),
            TimeSpan.FromSeconds(30)));

        alert.RegisterOccurrence(Guid.NewGuid(), Guid.NewGuid(), t0.AddSeconds(5));
        Assert.Equal(2, alert.OccurrenceCount);

        alert.Acknowledge("presenter", t0.AddSeconds(10));
        Assert.Equal(AlertStatus.Acknowledged, alert.Status);
        Assert.Equal("presenter", alert.AcknowledgedBy);
        Assert.False(alert.MatchesDeduplicationWindow(
            "SEC-RATE-001",
            "rate-limiting",
            sessionId,
            t0.AddSeconds(12),
            TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void ChecklistItem_EnforcesRangeOneToTen()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChecklistItem(0, "Invalid", "Cat"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChecklistItem(11, "Invalid", "Cat"));

        var item = new ChecklistItem(1, "Disable DEBUG and detailed errors", "Hardening");
        item.SetCompletion(true, "presenter", DateTimeOffset.UtcNow);
        Assert.True(item.IsCompleted);
        Assert.Equal("presenter", item.VerifiedBy);
    }
}
