using Presentation.Web.Components;
using Presentation.Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var controlApiBaseUrl = builder.Configuration["ControlPlaneApi:BaseUrl"] ?? "http://127.0.0.1:5100";
builder.Services.AddHttpClient("ControlPlaneApi", client =>
{
    client.BaseAddress = new Uri(controlApiBaseUrl);
    client.Timeout = TimeSpan.FromSeconds(5);
});

builder.Services.AddSingleton<PresentationStateService>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.MapGet("/health/live", () => Results.Ok(new { status = "Healthy", service = "Presentation.Web" }));

app.Run();
