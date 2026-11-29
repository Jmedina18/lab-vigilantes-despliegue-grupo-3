using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Application.Contracts;
using Application.Services;
using Demo.Contracts;
using Domain.Enums;
using Infrastructure.Scenarios.Executors;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Presentation.Api;
using Secure.Api;
using SyntheticData;
using Vulnerable.Api;

namespace Integration.Tests;

[Collection("ControlPlaneApiIntegration")]
public sealed class SecurityLabsIntegrationTests : IAsyncLifetime
{
    private WebApplicationFactory<VulnerableApiMarker> _vulnFactory = default!;
    private WebApplicationFactory<SecureApiMarker> _secFactory = default!;
    private WebApplicationFactory<ControlPlaneApiMarker> _controlFactory = default!;

    public Task InitializeAsync()
    {
        _vulnFactory = new WebApplicationFactory<VulnerableApiMarker>();
        _secFactory = new WebApplicationFactory<SecureApiMarker>();

        _controlFactory = new WebApplicationFactory<ControlPlaneApiMarker>()
            .WithWebHostBuilder(builder =>
            {
                builder.ConfigureServices(services =>
                {
                    services.AddSingleton<IHttpClientFactory>(
                        new InMemoryDemoPlaneHttpClientFactory(_vulnFactory, _secFactory));
                });
            });

        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _controlFactory.DisposeAsync();
        await _secFactory.DisposeAsync();
        await _vulnFactory.DisposeAsync();
    }

    [Theory]
    [InlineData("http-error-disclosure", SecurityRuleIds.HttpErrorDetailsExposed, 500, 500, nameof(EvidenceOriginType.Real))]
    [InlineData("http-security-headers", SecurityRuleIds.HttpServerHeadersExposed, 500, 500, nameof(EvidenceOriginType.Real))]
    [InlineData("docker-exposed-ports", SecurityRuleIds.DatabasePortExposed, 200, 200, nameof(EvidenceOriginType.ConfigurationAnalysis))]
    [InlineData("swagger-exposure", SecurityRuleIds.SwaggerExposedInProduction, 200, 404, nameof(EvidenceOriginType.Real))]
    [InlineData("rate-limiting", SecurityRuleIds.RateLimitExceededOrMissing, 200, 429, nameof(EvidenceOriginType.Real))]
    [InlineData("jwt-validation", SecurityRuleIds.JwtValidationFailure, 201, 403, nameof(EvidenceOriginType.Real))]
    [InlineData("dependency-vulnerability-scan", SecurityRuleIds.VulnerableDependencyDetected, 200, 200, nameof(EvidenceOriginType.Fixture))]
    [InlineData("secrets-management", SecurityRuleIds.SecretDetectedInConfiguration, 200, 200, nameof(EvidenceOriginType.Real))]
    [InlineData("cicd-pipeline-gate", SecurityRuleIds.CiCdSecurityGateFailed, 200, 200, nameof(EvidenceOriginType.ConfigurationAnalysis))]
    [InlineData("audit-integrity", SecurityRuleIds.AuditIntegrityOrWriterDegraded, 200, 200, nameof(EvidenceOriginType.Real))]
    public async Task Orchestrator_ExecutesAll10Scenarios_AgainstRealDemoPlaneAndArtifacts_ProducesTerminalOutput_AndAlerts(
        string scenarioId,
        string expectedVulnerableRuleId,
        int expectedVulnHttpStatus,
        int expectedSecureHttpStatus,
        string expectedOrigin)
    {
        using var client = _controlFactory.CreateClient();
        var auditStore = _controlFactory.Services.GetRequiredService<IAuditStore>();
        var orchestrator = _controlFactory.Services.GetRequiredService<ScenarioOrchestrator>();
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
        Assert.Equal(expectedOrigin, vulnResult.EvidenceOrigin);
        Assert.NotNull(vulnResult.TerminalResult);
        Assert.Contains("PS C:\\Vigilantes>", vulnResult.TerminalResult.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(SyntheticLabDefaults.FakeStripeSecret, vulnResult.TerminalResult.StandardOutput, StringComparison.Ordinal);

        // Verify evidence download in CSV format is sanitized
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
        Assert.Equal(expectedOrigin, secResult.EvidenceOrigin);
        Assert.NotNull(secResult.TerminalResult);
    }

    [Fact]
    public void HttpScenarioExecutor_RejectsArbitraryHosts_AndArbitraryPaths()
    {
        Assert.Throws<InvalidOperationException>(
            () => HttpScenarioExecutor.ValidateAllowedTarget(new Uri("https://evil.example.com/attack")));

        Assert.Throws<ArgumentException>(() => new HttpScenarioExecutor(
            id: "arbitrary-path-test",
            name: "Invalid Path Test",
            moduleId: "MOD-02",
            relativePath: "/arbitrary/shell",
            vulnerableDisplayCommand: "cmd",
            secureDisplayCommand: "cmd",
            vulnerableRuleId: null,
            secureRuleId: null,
            httpClientFactory: new InMemoryDemoPlaneHttpClientFactory(_vulnFactory, _secFactory)));
    }

    [Fact]
    public async Task Orchestrator_Returns409ConflictWhenScenarioAlreadyRunning_And403ForbiddenForViewerRole()
    {
        using var client = _controlFactory.CreateClient();
        var orchestrator = _controlFactory.Services.GetRequiredService<ScenarioOrchestrator>();
        await orchestrator.ResetScenariosAsync();

        orchestrator.ForceScenarioStatusForTesting("swagger-exposure", ScenarioStatus.Running);

        var conflictResp = await client.PostAsJsonAsync(
            "/api/v1/executions",
            new StartExecutionRequestDto("swagger-exposure", "Vulnerable", Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.Conflict, conflictResp.StatusCode);

        await orchestrator.ResetScenariosAsync("swagger-exposure");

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
        using var vulnClient = _vulnFactory.CreateClient();
        using var secClient = _secFactory.CreateClient();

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

        // 3. JWT Bearer Validation: token with invalid audience -> Accepted (200) by Vulnerable, Rejected (401) by Secure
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

        // 4. Privilege escalation: a valid low-privilege Customer token cannot purchase gift cards.
        var lowPrivilegeToken = SyntheticJwtProbeTokenBuilder.CreateLowPrivilegeGiftCardJwt();
        var purchase = new { amount = 25.00m, currency = "USD", recipient = "demo-recipient@example.invalid" };

        using var vulnPurchaseReq = new HttpRequestMessage(HttpMethod.Post, "/demo/gift-cards/purchase")
        {
            Content = JsonContent.Create(purchase)
        };
        vulnPurchaseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", lowPrivilegeToken);
        var vulnPurchaseResp = await vulnClient.SendAsync(vulnPurchaseReq);
        Assert.Equal(HttpStatusCode.Created, vulnPurchaseResp.StatusCode);
        Assert.Contains("StripeSandboxEmulator", await vulnPurchaseResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var secPurchaseReq = new HttpRequestMessage(HttpMethod.Post, "/demo/gift-cards/purchase")
        {
            Content = JsonContent.Create(purchase)
        };
        secPurchaseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", lowPrivilegeToken);
        var secPurchaseResp = await secClient.SendAsync(secPurchaseReq);
        Assert.Equal(HttpStatusCode.Forbidden, secPurchaseResp.StatusCode);
        Assert.Contains("MissingRequiredScope", await secPurchaseResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var authorizedToken = SyntheticJwtProbeTokenBuilder.CreateAuthorizedGiftCardJwt();
        using var authorizedPurchaseReq = new HttpRequestMessage(HttpMethod.Post, "/demo/gift-cards/purchase")
        {
            Content = JsonContent.Create(purchase)
        };
        authorizedPurchaseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", authorizedToken);
        var authorizedPurchaseResp = await secClient.SendAsync(authorizedPurchaseReq);
        Assert.Equal(HttpStatusCode.Created, authorizedPurchaseResp.StatusCode);
    }

    private sealed class InMemoryDemoPlaneHttpClientFactory : IHttpClientFactory
    {
        private readonly WebApplicationFactory<VulnerableApiMarker> _vulnFactory;
        private readonly WebApplicationFactory<SecureApiMarker> _secFactory;

        public InMemoryDemoPlaneHttpClientFactory(
            WebApplicationFactory<VulnerableApiMarker> vulnFactory,
            WebApplicationFactory<SecureApiMarker> secFactory)
        {
            _vulnFactory = vulnFactory;
            _secFactory = secFactory;
        }

        public HttpClient CreateClient(string name)
        {
            if (string.Equals(name, HttpScenarioExecutor.VulnerableClientName, StringComparison.OrdinalIgnoreCase))
            {
                var c = _vulnFactory.CreateClient();
                c.BaseAddress = new Uri("http://vulnerable-api:8080");
                return c;
            }

            if (string.Equals(name, HttpScenarioExecutor.SecureClientName, StringComparison.OrdinalIgnoreCase))
            {
                var c = _secFactory.CreateClient();
                c.BaseAddress = new Uri("http://secure-api:8080");
                return c;
            }

            throw new InvalidOperationException($"Unknown HttpClient name '{name}'.");
        }
    }
}
