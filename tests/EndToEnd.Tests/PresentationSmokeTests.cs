using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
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
    public async Task PresentationStateService_WithoutSilentFallback_PropagatesErrorsWhenControlApiUnavailable_AndExecutesWhenConnected()
    {
        // 1. Verify NO silent fallback when ControlPlaneApi fails
        var failingState = new PresentationStateService(new FailingHttpClientFactory());
        var hardeningModule = failingState.GetModule("MOD-02");
        await Assert.ThrowsAsync<HttpRequestException>(
            () => failingState.ExecuteModuleScenarioAsync(hardeningModule, "Vulnerable"));

        // 2. Verify full presentation flow against stubbed Control API responder
        var state = new PresentationStateService(new StubControlPlaneHttpClientFactory());

        var modules = state.GetModules();
        Assert.Equal(15, modules.Count);
        foreach (var mod in modules)
        {
            state.SetActiveModule(mod.Code);
            Assert.Equal(mod.Code, state.ActiveModuleCode);
        }

        Assert.False(state.IsProjectorMode);
        state.ToggleProjectorMode();
        Assert.True(state.IsProjectorMode);
        state.ToggleProjectorMode();
        Assert.False(state.IsProjectorMode);

        var scenarioModules = modules.Where(m => !string.IsNullOrWhiteSpace(m.ScenarioId)).ToArray();
        Assert.Equal(9, scenarioModules.Length);

        foreach (var mod in scenarioModules)
        {
            var vulnRun = await state.ExecuteModuleScenarioAsync(mod, "Vulnerable");
            var secRun = await state.ExecuteModuleScenarioAsync(mod, "Secure");

            Assert.Equal("Completed", vulnRun.State);
            Assert.Equal("Completed", secRun.State);
            Assert.NotNull(vulnRun.TerminalResult);
            Assert.NotNull(secRun.TerminalResult);

            var (before, after) = state.GetComparison(mod.ScenarioId!);
            Assert.NotNull(before);
            Assert.NotNull(after);
        }

        // Complete all 10 production readiness checklist items
        var checklist = state.GetChecklist();
        Assert.Equal(10, checklist.Count);
        for (var i = 1; i <= 10; i++)
        {
            state.ToggleChecklistItem(i, true);
        }
        Assert.All(state.GetChecklist(), c => Assert.True(c.IsCompleted));

        // Verify Fail-Closed blocks execution when Audit is Degraded
        state.SetAuditDegradedMode(true);
        Assert.True(state.IsAuditDegraded);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => state.ExecuteModuleScenarioAsync(scenarioModules[0], "Vulnerable"));

        await state.ResetLabAsync();
        Assert.False(state.IsAuditDegraded);
    }

    [Fact]
    public void InfrastructureAndDevSecOpsArtifacts_EnforceDockerIsolation_Healthchecks_ShaPinnedWorkflows_AndZeroLiveSecrets()
    {
        var composeLines = File.ReadAllLines(Path.Combine(RepoRoot, "compose.yaml"))
            .Where(line => !line.TrimStart().StartsWith('#'));
        var composeText = string.Join('\n', composeLines);

        Assert.Contains("127.0.0.1:", composeText, StringComparison.Ordinal);
        Assert.Contains("internal: true", composeText, StringComparison.Ordinal);
        Assert.Contains("postgres:17-alpine", composeText, StringComparison.Ordinal);
        Assert.Contains("--healthcheck", composeText, StringComparison.Ordinal);
        Assert.Contains("condition: service_healthy", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("0.0.0.0:5432", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("network_mode: host", composeText, StringComparison.Ordinal);
        Assert.DoesNotContain("docker.sock", composeText, StringComparison.Ordinal);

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

    private sealed class FailingHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            new(new FailingHandler()) { BaseAddress = new Uri("http://127.0.0.1:59999") };

        private sealed class FailingHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                throw new HttpRequestException("ControlPlaneApi unreachable (verified no silent fallback).");
        }
    }

    private sealed class StubControlPlaneHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            new(new StubControlPlaneHandler()) { BaseAddress = new Uri("http://presentation-api:8080") };

        private sealed class StubControlPlaneHandler : HttpMessageHandler
        {
            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var path = request.RequestUri?.AbsolutePath ?? string.Empty;
                if (request.Method == HttpMethod.Post && path == "/api/v1/executions")
                {
                    var req = await request.Content!.ReadFromJsonAsync<StartExecutionRequestDto>(cancellationToken: cancellationToken);
                    var corr = Guid.NewGuid();
                    var term = new CommandExecutionResult(
                        Command: $"Invoke-DemoScenario -ScenarioId \"{req!.ScenarioId}\" -Mode {req.Mode}",
                        ExitCode: 0,
                        HttpStatus: 200,
                        StandardOutput: $"PS C:\\Vigilantes> Executed {req.ScenarioId} ({req.Mode})",
                        StandardError: string.Empty,
                        DurationMs: 12,
                        CorrelationId: corr,
                        EvidenceType: nameof(EvidenceOriginType.Real));

                    var respDto = new ScenarioExecutionResponseDto(
                        RunId: Guid.NewGuid(),
                        ScenarioId: req.ScenarioId,
                        State: "Completed",
                        Mode: req.Mode,
                        CorrelationId: corr,
                        HttpStatusObserved: 200,
                        DurationMs: 12,
                        IsSimulated: false,
                        EvidenceId: $"ev-{req.ScenarioId}",
                        TriggeredRuleId: req.Mode == "Vulnerable" ? SecurityRuleIds.HttpErrorDetailsExposed : null,
                        ObservationSummary: "Executed via Control API",
                        SanitizedPayloadJson: "{}",
                        TerminalResult: term,
                        EvidenceOrigin: nameof(EvidenceOriginType.Real));

                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create(respDto)
                    };
                }

                if (path == "/api/v1/audit/events")
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<AuditEventDto>()) };
                if (path == "/api/v1/alerts")
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<SecurityAlertDto>()) };
                if (path == "/api/v1/evidence")
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<EvidenceDto>()) };
                if (path == "/api/v1/checklist")
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<ChecklistItemDto>()) };

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(JsonSerializer.Serialize(new { ok = true }))
                };
            }
        }
    }
}
