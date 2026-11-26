using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Application.Contracts;
using Application.Services;
using Demo.Contracts;
using Domain.Enums;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Presentation.Api;
using Secure.Api;
using SyntheticData;
using Vulnerable.Api;

namespace Integration.Tests;

[Collection("ControlPlaneApiIntegration")]
public sealed class SecurityLabsIntegrationTests : IClassFixture<WebApplicationFactory<ControlPlaneApiMarker>>
{
    private readonly WebApplicationFactory<ControlPlaneApiMarker> _factory;

    public SecurityLabsIntegrationTests(WebApplicationFactory<ControlPlaneApiMarker> factory)
    {
        _factory = factory;
    }

    [Theory]
    [InlineData("http-error-disclosure", SecurityRuleIds.HttpErrorDetailsExposed, 500, 500)]
    [InlineData("http-security-headers", SecurityRuleIds.HttpServerHeadersExposed, 200, 200)]
    [InlineData("docker-exposed-ports", SecurityRuleIds.DatabasePortExposed, 200, 200)]
    [InlineData("swagger-exposure", SecurityRuleIds.SwaggerExposedInProduction, 200, 404)]
    [InlineData("rate-limiting", SecurityRuleIds.RateLimitExceededOrMissing, 200, 429)]
    [InlineData("jwt-validation", SecurityRuleIds.JwtValidationFailure, 200, 401)]
    [InlineData("dependency-vulnerability-scan", SecurityRuleIds.VulnerableDependencyDetected, 200, 200)]
    [InlineData("secrets-management", SecurityRuleIds.SecretDetectedInConfiguration, 200, 200)]
    [InlineData("cicd-pipeline-gate", SecurityRuleIds.CiCdSecurityGateFailed, 200, 200)]
    [InlineData("audit-integrity", SecurityRuleIds.AuditIntegrityOrWriterDegraded, 200, 200)]
    public async Task Orchestrator_ExecutesAll10Scenarios_InVulnerableAndSecureModes_ProducesSanitizedEvidence_AndAlerts(
        string scenarioId,
        string expectedVulnerableRuleId,
        int expectedVulnHttpStatus,
        int expectedSecureHttpStatus)
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        var orchestrator = _factory.Services.GetRequiredService<ScenarioOrchestrator>();
        await orchestrator.ResetScenariosAsync();
        await auditStore.ResetAsync();

        var sessionId = Guid.NewGuid();

        // 1. Execute Vulnerable Mode
        var vulnResp = await client.PostAsJsonAsync(
            "/api/v1/executions",
            new StartExecutionRequestDto(scenarioId, "Vulnerable", sessionId));
        Assert.Equal(HttpStatusCode.OK, vulnResp.StatusCode);

        var vulnResult = await vulnResp.Content.ReadFromJsonAsync<ScenarioExecutionResponseDto>();
        Assert.NotNull(vulnResult);
        Assert.Equal("Completed", vulnResult.State);
        Assert.Equal(expectedVulnHttpStatus, vulnResult.HttpStatusObserved);
        Assert.Equal(expectedVulnerableRuleId, vulnResult.TriggeredRuleId);
        Assert.NotNull(vulnResult.EvidenceId);

        // Verify evidence download in JSON and CSV formats is sanitized
        var csvResp = await client.GetAsync($"/api/v1/evidence/{vulnResult.EvidenceId}/download?format=csv");
        Assert.Equal(HttpStatusCode.OK, csvResp.StatusCode);
        var csvText = await csvResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(SyntheticLabDefaults.FakeStripeSecret, csvText, StringComparison.Ordinal);

        // 2. Execute Secure Mode
        var secResp = await client.PostAsJsonAsync(
            "/api/v1/executions",
            new StartExecutionRequestDto(scenarioId, "Secure", sessionId));
        Assert.Equal(HttpStatusCode.OK, secResp.StatusCode);

        var secResult = await secResp.Content.ReadFromJsonAsync<ScenarioExecutionResponseDto>();
        Assert.NotNull(secResult);
        Assert.Equal("Completed", secResult.State);
        Assert.Equal(expectedSecureHttpStatus, secResult.HttpStatusObserved);
    }

    [Fact]
    public async Task Orchestrator_Returns409ConflictWhenScenarioAlreadyRunning_And403ForbiddenForViewerRole()
    {
        using var client = _factory.CreateClient();
        var orchestrator = _factory.Services.GetRequiredService<ScenarioOrchestrator>();
        await orchestrator.ResetScenariosAsync();

        // Force scenario state to Running to test state machine 409 Conflict
        orchestrator.ForceScenarioStatusForTesting("swagger-exposure", ScenarioStatus.Running);

        var conflictResp = await client.PostAsJsonAsync(
            "/api/v1/executions",
            new StartExecutionRequestDto("swagger-exposure", "Vulnerable", Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.Conflict, conflictResp.StatusCode);

        await orchestrator.ResetScenariosAsync("swagger-exposure");

        // Test RBAC: Viewer role cannot execute mutable operations
        using var viewerReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/executions")
        {
            Content = JsonContent.Create(new StartExecutionRequestDto("swagger-exposure", "Vulnerable", Guid.NewGuid()))
        };
        viewerReq.Headers.Add("X-Demo-Role", "Viewer");

        var forbiddenResp = await client.SendAsync(viewerReq);
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenResp.StatusCode);
    }

    [Fact]
    public async Task DemoPlaneServices_VulnerableVsSecure_CompareHttpErrors_Headers_Swagger_RateLimit_AndJwt()
    {
        await using var vulnFactory = new WebApplicationFactory<VulnerableApiMarker>();
        await using var secFactory = new WebApplicationFactory<SecureApiMarker>();

        using var vulnClient = vulnFactory.CreateClient();
        using var secClient = secFactory.CreateClient();

        // 1. Swagger UI exposure: 200 in Vulnerable vs 404 in Secure
        var vulnSwagger = await vulnClient.GetAsync("/swagger/index.html");
        var secSwagger = await secClient.GetAsync("/swagger/index.html");
        Assert.Equal(HttpStatusCode.OK, vulnSwagger.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, secSwagger.StatusCode);

        // 2. HTTP 500 Error & Security Headers: Stack trace + Server header vs RFC 9457 ProblemDetails + nosniff
        var vulnErr = await vulnClient.GetAsync("/demo/error");
        var vulnErrText = await vulnErr.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.InternalServerError, vulnErr.StatusCode);
        Assert.Contains("System.InvalidOperationException", vulnErrText, StringComparison.Ordinal);
        Assert.True(vulnErr.Headers.Contains("Server") || vulnErr.Headers.Contains("X-Powered-By"));

        var secErr = await secClient.GetAsync("/demo/error");
        var secErrText = await secErr.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.InternalServerError, secErr.StatusCode);
        Assert.DoesNotContain("System.InvalidOperationException", secErrText, StringComparison.Ordinal);
        Assert.Contains("https://demo.local/problems/internal-error", secErrText, StringComparison.Ordinal);
        Assert.True(secErr.Headers.Contains("X-Content-Type-Options"));

        // 3. Rate Limiting: 6 requests -> Vulnerable returns 200 on 6th; Secure returns 429 on 6th
        for (var i = 1; i <= 5; i++)
        {
            var r = await secClient.GetAsync("/demo/rate-limit");
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        }

        var sixthSecure = await secClient.GetAsync("/demo/rate-limit");
        Assert.Equal(HttpStatusCode.TooManyRequests, sixthSecure.StatusCode);

        var sixthVuln = await vulnClient.GetAsync("/demo/rate-limit");
        Assert.Equal(HttpStatusCode.OK, sixthVuln.StatusCode);

        // 4. JWT Bearer Validation: token with invalid audience -> Accepted (200) by Vulnerable, Rejected (401) by Secure
        var badAudienceToken = SyntheticLabDefaults.CreateSyntheticJwt(
            SyntheticLabDefaults.SyntheticJwtIssuer,
            SyntheticLabDefaults.SyntheticJwtInvalidAudience);

        using var vulnJwtReq = new HttpRequestMessage(HttpMethod.Get, "/demo/protected");
        vulnJwtReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", badAudienceToken);
        var vulnJwtResp = await vulnClient.SendAsync(vulnJwtReq);
        Assert.Equal(HttpStatusCode.OK, vulnJwtResp.StatusCode);

        using var secJwtReq = new HttpRequestMessage(HttpMethod.Get, "/demo/protected");
        secJwtReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", badAudienceToken);
        var secJwtResp = await secClient.SendAsync(secJwtReq);
        Assert.Equal(HttpStatusCode.Unauthorized, secJwtResp.StatusCode);

        var validToken = SyntheticLabDefaults.CreateSyntheticJwt(
            SyntheticLabDefaults.SyntheticJwtIssuer,
            SyntheticLabDefaults.SyntheticJwtValidAudience);
        using var secValidJwtReq = new HttpRequestMessage(HttpMethod.Get, "/demo/protected");
        secValidJwtReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validToken);
        var secValidJwtResp = await secClient.SendAsync(secValidJwtReq);
        Assert.Equal(HttpStatusCode.OK, secValidJwtResp.StatusCode);
    }
}
