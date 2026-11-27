using SyntheticData;

if (args.Contains("--healthcheck", StringComparer.OrdinalIgnoreCase))
{
    using var hc = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    using var resp = await hc.GetAsync("http://127.0.0.1:8080/health/live");
    Environment.Exit(resp.IsSuccessStatusCode ? 0 : 1);
}

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();

var app = builder.Build();

// Deliberately vulnerable configuration (Demo Plane ONLY):
// 0. Deliberately exposes server and framework headers on all responses (including 500 exceptions)
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        context.Response.Headers["Server"] = "Kestrel/10.0-VulnerableLab";
        context.Response.Headers["X-Powered-By"] = "ASP.NET Core 10.0 (Debug Profile)";
        return Task.CompletedTask;
    });
    await next();
});

// 1. DeveloperExceptionPage enabled unconditionally in Production (leaks stack trace & exception message)
app.UseDeveloperExceptionPage();

// 2. Swagger / OpenAPI enabled unconditionally even when Environment == Production
app.MapOpenApi();
app.MapGet("/swagger/index.html", () =>
    Results.Content("<html><body><h1>Vulnerable.Api Swagger UI (ENABLED IN PRODUCTION)</h1></body></html>", "text/html"));

// 3. Real unhandled exception thrown by endpoint; UseDeveloperExceptionPage leaks stack trace + connection metadata
app.MapGet("/demo/error", string () =>
    throw new InvalidOperationException(
        "Payment gateway timeout in Demo.PaymentService.ChargeAsync() [ConnectionString: Host=demo-postgres;Database=demo-db;Username=demo_admin]"));

// 4. Endpoint without rate limiting
app.MapGet("/demo/rate-limit", () =>
    Results.Ok(new { status = "Accepted without rate limiting", throttled = false }));

// 5. Weak JWT validation endpoint (ValidateAudience = false, ValidateIssuer = false)
app.MapGet("/demo/protected", (HttpContext httpContext) =>
{
    var auth = httpContext.Request.Headers.Authorization.ToString();
    var token = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? auth["Bearer ".Length..].Trim()
        : string.Empty;

    var (isValid, reason) = SyntheticLabDefaults.ValidateSyntheticJwt(
        token,
        validateIssuer: false,
        validateAudience: false,
        validateLifetime: false);

    if (!isValid)
    {
        return Results.Unauthorized();
    }

    return Results.Ok(new
    {
        access = "Granted by Vulnerable.Api (ValidateAudience=false)",
        validationReason = reason
    });
});

// 6. Synthetic secret exposed in configuration response
app.MapGet("/demo/secret-status", () =>
    Results.Ok(new
    {
        source = "appsettings.json",
        stripeSecretPreview = SyntheticLabDefaults.FakeStripeSecret,
        isSecureProvider = false
    }));

app.MapGet("/health/live", () => Results.Ok(new { status = "Healthy", plane = "DemoPlane-Vulnerable" }));

app.Run();

namespace Vulnerable.Api
{
    public sealed class VulnerableApiMarker;
}
