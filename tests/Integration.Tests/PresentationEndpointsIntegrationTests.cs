using System.Net;
using System.Net.Http.Json;
using Application.Contracts;
using Demo.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Presentation.Api;

namespace Integration.Tests;

[Collection("ControlPlaneApiIntegration")]
public sealed class PresentationEndpointsIntegrationTests : IClassFixture<WebApplicationFactory<ControlPlaneApiMarker>>
{
    private readonly WebApplicationFactory<ControlPlaneApiMarker> _factory;

    public PresentationEndpointsIntegrationTests(WebApplicationFactory<ControlPlaneApiMarker> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task ModulesAndChecklistEndpoints_ReturnAll14Modules_And10ProductionControls()
    {
        using var client = _factory.CreateClient();
        var auditStore = _factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        var modules = await client.GetFromJsonAsync<List<PresentationModuleDto>>("/api/v1/modules");
        Assert.NotNull(modules);
        Assert.Equal(14, modules.Count);
        Assert.Equal("MOD-00", modules[0].Code);
        Assert.Equal("MOD-13", modules[^1].Code);

        var checklist = await client.GetFromJsonAsync<List<ChecklistItemDto>>("/api/v1/checklist");
        Assert.NotNull(checklist);
        Assert.Equal(10, checklist.Count);
        Assert.All(checklist, item => Assert.False(item.IsCompleted));

        var updateResp = await client.PutAsJsonAsync(
            "/api/v1/checklist/1",
            new UpdateChecklistItemRequestDto(true, "presenter"));
        Assert.Equal(HttpStatusCode.OK, updateResp.StatusCode);

        var updatedItem = await updateResp.Content.ReadFromJsonAsync<ChecklistItemDto>();
        Assert.NotNull(updatedItem);
        Assert.True(updatedItem.IsCompleted);
        Assert.Equal("presenter", updatedItem.VerifiedBy);

        var resetResp = await client.PostAsJsonAsync("/api/v1/lab/reset", new ResetLabRequestDto(null, "presenter"));
        Assert.Equal(HttpStatusCode.OK, resetResp.StatusCode);
    }

    [Fact]
    public async Task ApplyChecklist_WhenReportIsMissing_ClearsPreviouslyAppliedControls()
    {
        using var factory = _factory.WithWebHostBuilder(builder =>
            builder.ConfigureAppConfiguration((_, configuration) =>
                configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ChecklistVerification:ReportPath"] = "artifacts/checklist/does-not-exist.json"
                })));
        using var client = factory.CreateClient();
        var auditStore = factory.Services.GetRequiredService<IAuditStore>();
        await auditStore.ResetAsync();

        var update = await client.PutAsJsonAsync(
            "/api/v1/checklist/1",
            new UpdateChecklistItemRequestDto(true, "presenter"));
        Assert.Equal(HttpStatusCode.OK, update.StatusCode);

        var apply = await client.PostAsync("/api/v1/checklist/apply-verification", null);
        Assert.Equal(HttpStatusCode.NotFound, apply.StatusCode);

        var checklist = await client.GetFromJsonAsync<List<ChecklistItemDto>>("/api/v1/checklist");
        Assert.NotNull(checklist);
        Assert.All(checklist, control => Assert.False(control.IsCompleted));
    }
}
