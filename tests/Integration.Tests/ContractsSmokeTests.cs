using System.Net;
using System.Net.Http.Json;
using Application.Contracts;
using Demo.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Presentation.Api;

namespace Integration.Tests;

[Collection("ControlPlaneApiIntegration")]
public sealed class AuditAndAlertsIntegrationTests : IClassFixture<WebApplicationFactory<ControlPlaneApiMarker>>
{
    private readonly WebApplicationFactory<ControlPlaneApiMarker> _factory;

    public AuditAndAlertsIntegrationTests(WebApplicationFactory<ControlPlaneApiMarker> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task AuditPipeline_PersistsEvents_RedactsSecrets_DeduplicatesAlerts_AndAcknowledgesAlert()
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        var sessionId = Guid.NewGuid();
        var correlationId = Guid.NewGuid();

        var request1 = new RecordAuditEventRequestDto(
            SessionId: sessionId,
            CorrelationId: correlationId,
            ActorId: "presenter",
            Action: "SwaggerExposureDetected",
            ScenarioId: "swagger-exposure",
            Mode: "Vulnerable",
            Severity: "Medium",
            RuleId: SecurityRuleIds.SwaggerExposedInProduction,
            HttpStatusCode: 200,
            DurationMs: 24,
            EvidenceReference: "evidence/samples/ev-06.json",
            RawSummaryJson: "{\"auth\":\"Bearer eyJhbGciOiJIUzI1NiJ9.secret.token\",\"stripe\":\"sk_test_FAKE_FOR_CLASSROOM_ONLY\"}",
            IsSimulated: false);

        var resp1 = await client.PostAsJsonAsync("/api/v1/audit/events", request1);
        Assert.Equal(HttpStatusCode.OK, resp1.StatusCode);

        // Repeat same event within 30s window to verify alert deduplication
        var resp2 = await client.PostAsJsonAsync("/api/v1/audit/events", request1);
        Assert.Equal(HttpStatusCode.OK, resp2.StatusCode);

        // Query audit events and verify redaction + actor identification
        var events = await client.GetFromJsonAsync<List<AuditEventDto>>("/api/v1/audit/events?scenarioId=swagger-exposure");
        Assert.NotNull(events);
        Assert.Equal(2, events.Count);
        Assert.All(events, e =>
        {
            Assert.Equal("presenter", e.ActorId);
            Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", e.SanitizedSummaryJson, StringComparison.Ordinal);
            Assert.DoesNotContain("sk_test_FAKE_FOR_CLASSROOM_ONLY", e.SanitizedSummaryJson, StringComparison.Ordinal);
            Assert.Contains("[REDACTED_BEARER_TOKEN]", e.SanitizedSummaryJson, StringComparison.Ordinal);
            Assert.Contains("sk_test_[REDACTED_SECRET]", e.SanitizedSummaryJson, StringComparison.Ordinal);
        });

        // Verify SHA-256 chain integrity is valid
        var integrityReport = await client.GetFromJsonAsync<AuditIntegrityReportDto>("/api/v1/audit/integrity");
        Assert.NotNull(integrityReport);
        Assert.True(integrityReport.IsValid);
        Assert.Equal(2, integrityReport.TotalEventsVerified);

        // Verify alert was created and deduplicated (OccurrenceCount == 2)
        var alerts = await client.GetFromJsonAsync<List<SecurityAlertDto>>("/api/v1/alerts?status=Active");
        Assert.NotNull(alerts);
        var swaggerAlert = Assert.Single(alerts, a => a.RuleId == SecurityRuleIds.SwaggerExposedInProduction);
        Assert.Equal(2, swaggerAlert.OccurrenceCount);

        // Acknowledge alert and verify status change + audit record
        var ackResp = await client.PostAsJsonAsync(
            $"/api/v1/alerts/{swaggerAlert.Id}/acknowledge",
            new AcknowledgeAlertRequestDto("presenter", sessionId));
        Assert.Equal(HttpStatusCode.OK, ackResp.StatusCode);

        var acknowledgedAlert = await ackResp.Content.ReadFromJsonAsync<SecurityAlertDto>();
        Assert.NotNull(acknowledgedAlert);
        Assert.Equal("Acknowledged", acknowledgedAlert.Status);
        Assert.Equal("presenter", acknowledgedAlert.AcknowledgedBy);

        // Verify recent live broadcaster notifications buffer (SignalR recovery support)
        var broadcaster = _factory.Services.GetRequiredService<ISecurityEventBroadcaster>();
        var recentNotifications = await broadcaster.GetRecentNotificationsAsync(20);
        Assert.NotEmpty(recentNotifications);
        Assert.Contains(recentNotifications, n => n.Type == "AlertAcknowledged");
    }

    [Fact]
    public async Task AuditPipeline_DetectsStoredEventTampering_AndRaisesCriticalSecLog001Alert()
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        var sessionId = Guid.NewGuid();
        var req = new RecordAuditEventRequestDto(
            SessionId: sessionId,
            CorrelationId: Guid.NewGuid(),
            ActorId: "presenter",
            Action: "ScenarioStarted",
            ScenarioId: "hardening-http",
            Mode: "Vulnerable",
            Severity: "Info",
            RuleId: null,
            HttpStatusCode: 200,
            DurationMs: 10,
            EvidenceReference: null,
            RawSummaryJson: "{\"ok\":true}",
            IsSimulated: false);

        await client.PostAsJsonAsync("/api/v1/audit/events", req);
        var events = await client.GetFromJsonAsync<List<AuditEventDto>>("/api/v1/audit/events");
        Assert.NotNull(events);
        var targetEvent = Assert.Single(events);

        // Simulate tampering with stored event in database
        await auditStore.TamperEventForDemonstrationAsync(targetEvent.Id, "TamperedActionByAttacker");

        var integrityReport = await client.GetFromJsonAsync<AuditIntegrityReportDto>("/api/v1/audit/integrity");
        Assert.NotNull(integrityReport);
        Assert.False(integrityReport.IsValid);
        Assert.Equal(targetEvent.Id, integrityReport.BrokenAtEventId);

        // Verify SEC-LOG-001 critical alert was raised
        var alerts = await client.GetFromJsonAsync<List<SecurityAlertDto>>("/api/v1/alerts");
        Assert.NotNull(alerts);
        Assert.Contains(alerts, a => a.RuleId == SecurityRuleIds.AuditIntegrityOrWriterDegraded && a.Severity == "Critical");
    }

    [Fact]
    public async Task AuditTamperDemo_RequiresConfirmation_AndAltersStoredChain()
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        var createResponse = await client.PostAsJsonAsync("/api/v1/audit/events", new RecordAuditEventRequestDto(
            SessionId: Guid.NewGuid(),
            CorrelationId: Guid.NewGuid(),
            ActorId: "presenter",
            Action: "OriginalAction",
            ScenarioId: "audit-integrity",
            Mode: "Secure",
            Severity: "Info",
            RuleId: null,
            HttpStatusCode: 200,
            DurationMs: 1,
            EvidenceReference: null,
            RawSummaryJson: "{\"ok\":true}",
            IsSimulated: false));
        Assert.Equal(HttpStatusCode.OK, createResponse.StatusCode);

        var rejected = await client.PostAsync("/api/v1/audit/tamper-demo", null);
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);

        using var tamperRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/audit/tamper-demo");
        tamperRequest.Headers.Add("X-Lab-Confirmation", "ALTERAR-AUDITORIA");
        var tampered = await client.SendAsync(tamperRequest);
        Assert.Equal(HttpStatusCode.OK, tampered.StatusCode);

        var integrity = await client.GetFromJsonAsync<AuditIntegrityReportDto>("/api/v1/audit/integrity");
        Assert.NotNull(integrity);
        Assert.False(integrity.IsValid);
    }

    [Fact]
    public async Task AuditPipeline_EnforcesFailClosed503_WhenPostgresAuditStoreFails()
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        try
        {
            auditStore.SetSimulatedFailure(true);

            var readyResp = await client.GetAsync("/health/ready");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, readyResp.StatusCode);

            var req = new RecordAuditEventRequestDto(
                SessionId: Guid.NewGuid(),
                CorrelationId: Guid.NewGuid(),
                ActorId: "presenter",
                Action: "AttemptedWhileDegraded",
                ScenarioId: "swagger-exposure",
                Mode: "Vulnerable",
                Severity: "Medium",
                RuleId: SecurityRuleIds.SwaggerExposedInProduction,
                HttpStatusCode: 200,
                DurationMs: 12,
                EvidenceReference: null,
                RawSummaryJson: "{}",
                IsSimulated: false);

            var postResp = await client.PostAsJsonAsync("/api/v1/audit/events", req);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, postResp.StatusCode);

            var body = await postResp.Content.ReadAsStringAsync();
            Assert.Contains("SEC-LOG-001", body, StringComparison.Ordinal);
            Assert.Contains("AUDIT DEGRADED", body, StringComparison.Ordinal);
        }
        finally
        {
            auditStore.SetSimulatedFailure(false);
        }
    }
}
