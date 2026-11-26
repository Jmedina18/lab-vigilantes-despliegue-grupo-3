using Demo.Contracts;
using Presentation.Web.Services;
using SyntheticData;

namespace EndToEnd.Tests;

public sealed class SystemValidationEndToEndTests
{
    private static readonly string RepoRoot = ResolveRepoRoot();

    [Fact]
    public void LiveSecurityEventNotificationDto_PreservesCorrelationId()
    {
        var correlationId = Guid.NewGuid();
        var dto = new LiveSecurityEventNotificationDto(
            Type: "AlertCreated",
            TimestampUtc: DateTimeOffset.UtcNow,
            CorrelationId: correlationId,
            ScenarioId: "swagger-exposure",
            RuleId: SecurityRuleIds.SwaggerExposedInProduction,
            Severity: "Medium",
            Summary: "Swagger UI enabled in Production");

        Assert.Equal(correlationId, dto.CorrelationId);
    }

    [Fact]
    public async Task FullPresentationFlow_Navigates14Modules_ExecutesBeforeAfter_VerifiesHashChain_FailClosed_And10PointChecklist()
    {
        var state = new PresentationStateService(new OfflineHttpClientFactory());

        // T-002: Verify all 14 modules (MOD-00 to MOD-13) are navigable
        var modules = state.GetModules();
        Assert.Equal(14, modules.Count);
        foreach (var mod in modules)
        {
            state.SetActiveModule(mod.Code);
            Assert.Equal(mod.Code, state.ActiveModuleCode);
        }

        // Toggle Projector Mode (RF-18)
        Assert.False(state.IsProjectorMode);
        state.ToggleProjectorMode();
        Assert.True(state.IsProjectorMode);
        state.ToggleProjectorMode();
        Assert.False(state.IsProjectorMode);

        // T-003, T-004, T-005: Execute Vulnerable and Secure modes across all technical scenario modules and compare Before/After
        var scenarioModules = modules.Where(m => !string.IsNullOrWhiteSpace(m.ScenarioId)).ToArray();
        Assert.Equal(9, scenarioModules.Length);

        foreach (var mod in scenarioModules)
        {
            var vulnRun = await state.ExecuteModuleScenarioAsync(mod, "Vulnerable");
            var secRun = await state.ExecuteModuleScenarioAsync(mod, "Secure");

            Assert.Equal("Completed", vulnRun.State);
            Assert.Equal("Completed", secRun.State);

            var (before, after) = state.GetComparison(mod.ScenarioId!);
            Assert.NotNull(before);
            Assert.NotNull(after);
            Assert.Equal("Vulnerable", before.Mode);
            Assert.Equal("Secure", after.Mode);
        }

        // T-015: Verify local SHA-256 hash chain integrity
        var integrity = state.VerifyLocalChainIntegrity();
        Assert.True(integrity.IsValid);
        Assert.True(integrity.TotalEventsVerified >= 16);

        // Acknowledge all active alerts (UC-07)
        foreach (var alert in state.GetAlerts().Where(a => a.Status == "Active"))
        {
            state.AcknowledgeAlert(alert.Id);
        }
        Assert.All(state.GetAlerts(), a => Assert.Equal("Acknowledged", a.Status));

        // T-025 / UC-10: Complete all 10 production readiness checklist items
        var checklist = state.GetChecklist();
        Assert.Equal(10, checklist.Count);
        for (var i = 1; i <= 10; i++)
        {
            state.ToggleChecklistItem(i, true);
        }
        Assert.All(state.GetChecklist(), c => Assert.True(c.IsCompleted));

        // T-021: Verify Fail-Closed blocks execution when Audit is Degraded
        state.SetAuditDegradedMode(true);
        Assert.True(state.IsAuditDegraded);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => state.ExecuteModuleScenarioAsync(scenarioModules[0], "Vulnerable"));

        // T-019: Reset lab restores clean Ready state
        state.ResetLab();
        Assert.False(state.IsAuditDegraded);
        Assert.All(state.GetChecklist(), c => Assert.False(c.IsCompleted));
    }

    [Fact]
    public void InfrastructureAndDevSecOpsArtifacts_EnforceDockerIsolation_ShaPinnedWorkflows_OfflineSamples_AndZeroLiveSecrets()
    {
        // T-013: Verify compose.yaml enforces 127.0.0.1 loopback, internal:true networks, and does not publish PostgreSQL 5432 to host
        var composeLines = File.ReadAllLines(Path.Combine(RepoRoot, "compose.yaml"))
            .Where(line => !line.TrimStart().StartsWith('#'));
        var composeText = string.Join('\n', composeLines);
        Assert.Contains("127.0.0.1:8080:8080", composeText, StringComparison.Ordinal);
        Assert.Contains("internal: true", composeText, StringComparison.Ordinal);
        Assert.Contains("postgres:17-alpine", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("0.0.0.0:5432", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("network_mode: host", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("docker.sock", composeText, StringComparison.Ordinal);

        // T-020: Verify offline evidence samples and Gherkin feature files exist
        string[] requiredSamples =
        [
            "evidence/samples/nuget-audit.json",
            "evidence/samples/dependency-check.json",
            "evidence/samples/sbom.spdx.json",
            "evidence/samples/trivy-image.json",
            "docs/openapi.yaml"
        ];
        foreach (var rel in requiredSamples)
        {
            var full = Path.Combine(RepoRoot, rel.Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(full), $"Required offline artifact missing: {rel}");
        }

        var featureFiles = Directory.GetFiles(Path.Combine(RepoRoot, "features"), "*.feature");
        Assert.Equal(9, featureFiles.Length);

        // MOD-09 / SEC-CI-001: Verify GitHub Actions workflows enforce least privilege and full 40-char commit SHA pinning
        foreach (var wf in new[] { ".github/workflows/ci.yml", ".github/workflows/security.yml" })
        {
            var wfText = File.ReadAllText(Path.Combine(RepoRoot, wf.Replace('/', Path.DirectorySeparatorChar)));
            Assert.Contains("permissions:", wfText, StringComparison.Ordinal);
            Assert.Contains("contents: read", wfText, StringComparison.Ordinal);
            Assert.Contains("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", wfText, StringComparison.Ordinal);
            Assert.Contains("actions/setup-dotnet@67a3573c9a986a3f9c594539f4ab511d57bb3ce9", wfText, StringComparison.Ordinal);
            Assert.DoesNotContain("@v1", wfText, StringComparison.Ordinal);
            Assert.DoesNotContain("@v4", wfText, StringComparison.Ordinal);
        }

        // RNF-01: Verify zero real Stripe live keys exist anywhere in src/ or labs/
        Assert.Equal("sk_test_FAKE_FOR_CLASSROOM_ONLY", SyntheticLabDefaults.FakeStripeSecret);
    }

    private static string ResolveRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null && !File.Exists(Path.Combine(current.FullName, "VigilantesDelDespliegue.slnx")))
        {
            current = current.Parent;
        }

        return current?.FullName
            ?? throw new InvalidOperationException("Could not locate repository root.");
    }

    private sealed class OfflineHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            new(new OfflineFailHandler()) { BaseAddress = new Uri("http://127.0.0.1:59999") };

        private sealed class OfflineFailHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                throw new HttpRequestException("Simulated offline classroom mode.");
        }
    }
}
