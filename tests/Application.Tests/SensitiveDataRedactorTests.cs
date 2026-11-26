using Application.Services;
using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;

namespace Application.Tests;

public sealed class SensitiveDataRedactorTests
{
    [Fact]
    public void Redact_RemovesBearerTokens_SyntheticStripeKeys_AndPasswords()
    {
        var raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig; " +
                  "Stripe=sk_test_FAKE_FOR_CLASSROOM_ONLY; Password=SuperSecretPgPass123;";

        var redacted = SensitiveDataRedactor.Redact(raw);

        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("sk_test_FAKE_FOR_CLASSROOM_ONLY", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("SuperSecretPgPass123", redacted, StringComparison.Ordinal);
        Assert.Contains("Bearer [REDACTED_BEARER_TOKEN]", redacted, StringComparison.Ordinal);
        Assert.Contains("sk_test_[REDACTED_SECRET]", redacted, StringComparison.Ordinal);
        Assert.Contains("Password=[REDACTED]", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void AlertRuleEngine_ResolvesDeterministicRules_AndDeduplicatesRepeatedEvents()
    {
        var sessionId = Guid.NewGuid();
        var t0 = DateTimeOffset.UtcNow;

        var evt1 = new AuditEvent(
            id: Guid.NewGuid(),
            sequenceNumber: 1,
            timestampUtc: t0,
            correlationId: Guid.NewGuid(),
            sessionId: sessionId,
            actorId: "presenter",
            action: "SwaggerExposureDetected",
            scenarioId: "swagger-exposure",
            mode: SecurityMode.Vulnerable,
            severity: SecuritySeverity.Medium,
            ruleId: null,
            httpStatusCode: 200,
            durationMs: 22,
            evidenceReference: null,
            sanitizedSummaryJson: "{}",
            isSimulated: false,
            previousHash: AuditEvent.GenesisHash);

        var rule = AlertRuleEngine.ResolveRule(evt1);
        Assert.NotNull(rule);
        Assert.Equal(SecurityRuleIds.SwaggerExposedInProduction, rule.RuleId);

        var activeAlerts = new List<SecurityAlert>();
        var (firstAlert, isNew1) = AlertRuleEngine.EvaluateAndDeduplicate(evt1, rule, activeAlerts);
        Assert.True(isNew1);
        Assert.Equal(1, firstAlert.OccurrenceCount);
        activeAlerts.Add(firstAlert);

        var evt2 = new AuditEvent(
            id: Guid.NewGuid(),
            sequenceNumber: 2,
            timestampUtc: t0.AddSeconds(5),
            correlationId: Guid.NewGuid(),
            sessionId: sessionId,
            actorId: "presenter",
            action: "SwaggerExposureDetected",
            scenarioId: "swagger-exposure",
            mode: SecurityMode.Vulnerable,
            severity: SecuritySeverity.Medium,
            ruleId: SecurityRuleIds.SwaggerExposedInProduction,
            httpStatusCode: 200,
            durationMs: 19,
            evidenceReference: null,
            sanitizedSummaryJson: "{}",
            isSimulated: false,
            previousHash: evt1.RecordHash);

        var (secondAlert, isNew2) = AlertRuleEngine.EvaluateAndDeduplicate(evt2, rule, activeAlerts);
        Assert.False(isNew2);
        Assert.Same(firstAlert, secondAlert);
        Assert.Equal(2, secondAlert.OccurrenceCount);
    }

    [Fact]
    public void AuditIntegrityVerifier_DetectsTamperedEventInChain()
    {
        var sessionId = Guid.NewGuid();
        var t0 = DateTimeOffset.UtcNow;

        var e1 = new AuditEvent(
            Guid.NewGuid(), 1, t0, Guid.NewGuid(), sessionId, "presenter",
            "SessionStarted", null, SecurityMode.Secure, SecuritySeverity.Info,
            null, 200, 5, null, "{}", false, AuditEvent.GenesisHash);

        var e2 = new AuditEvent(
            Guid.NewGuid(), 2, t0.AddSeconds(1), Guid.NewGuid(), sessionId, "presenter",
            "SwaggerExposureDetected", "swagger-exposure", SecurityMode.Vulnerable, SecuritySeverity.Medium,
            SecurityRuleIds.SwaggerExposedInProduction, 200, 12, null, "{}", false, e1.RecordHash);

        var validReport = AuditIntegrityVerifier.VerifyChain([e1, e2]);
        Assert.True(validReport.IsValid);
        Assert.Equal(2, validReport.TotalEventsVerified);

        var tamperedE2 = new AuditEvent(
            e2.Id, e2.SequenceNumber, e2.TimestampUtc, e2.CorrelationId, e2.SessionId, "tampered-actor",
            e2.Action, e2.ScenarioId, e2.Mode, e2.Severity, e2.RuleId, e2.HttpStatusCode,
            e2.DurationMs, e2.EvidenceReference, e2.SanitizedSummaryJson, e2.IsSimulated,
            e2.PreviousHash, explicitRecordHash: e2.RecordHash);

        var compromisedReport = AuditIntegrityVerifier.VerifyChain([e1, tamperedE2]);
        Assert.False(compromisedReport.IsValid);
        Assert.Equal(e2.Id, compromisedReport.BrokenAtEventId);
        Assert.Equal(2L, compromisedReport.BrokenAtSequenceNumber);
    }
}
