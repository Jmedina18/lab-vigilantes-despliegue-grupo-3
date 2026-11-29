using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using Demo.Contracts;
using SyntheticData;

if (args.Contains("--healthcheck", StringComparer.OrdinalIgnoreCase))
{
    using var hc = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    using var resp = await hc.GetAsync("http://127.0.0.1:8080/health/live");
    Environment.Exit(resp.IsSuccessStatusCode ? 0 : 1);
}

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

builder.Services.AddOpenApi();
builder.Services.AddHttpClient("AuditControlPlane", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["AuditSink:BaseUrl"] ?? "http://127.0.0.1:5100");
    client.Timeout = TimeSpan.FromSeconds(2);
});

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

// Registra llamadas HTTP directas (curl/Postman) sin duplicar las ejecutadas por ScenarioOrchestrator.
app.Use(async (context, next) =>
{
    var correlationId = context.Request.Headers.TryGetValue("X-Correlation-ID", out var rawCorrelationId) &&
        Guid.TryParse(rawCorrelationId, out var parsedCorrelationId)
            ? parsedCorrelationId
            : Guid.NewGuid();
    context.Response.Headers["X-Correlation-ID"] = correlationId.ToString("D");

    var stopwatch = Stopwatch.StartNew();
    await next();
    stopwatch.Stop();

    if (builder.Configuration.GetValue<bool>("AuditSink:Enabled") &&
        !context.Request.Path.StartsWithSegments("/health") &&
        !context.Request.Headers.ContainsKey("X-Lab-Audit-Origin"))
    {
        await TryRecordDirectRequestAsync(
            context,
            correlationId,
            "Vulnerable",
            stopwatch.ElapsedMilliseconds,
            context.RequestServices.GetRequiredService<IHttpClientFactory>(),
            context.RequestServices.GetRequiredService<ILoggerFactory>());
    }
});

// 1. DeveloperExceptionPage enabled unconditionally in Production (leaks stack trace & exception message)
app.UseDeveloperExceptionPage();

// 2. Swagger / OpenAPI enabled unconditionally even when Environment == Production
app.MapOpenApi();
app.MapGet("/swagger/index.html", () =>
    Results.Content("""
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <title>Vulnerable.Api Swagger UI (ENABLED IN PRODUCTION)</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; }
    .topbar { background: #1e293b; border-bottom: 2px solid #ef4444; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }
    .topbar h1 { margin: 0; font-size: 1.15rem; color: #fca5a5; }
    .badge { background: #ef4444; color: #fff; padding: 4px 10px; border-radius: 4px; font-size: 0.78rem; font-weight: 700; }
    .container { max-width: 1080px; margin: 24px auto; padding: 0 20px; }
    .info-card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 18px; margin-bottom: 20px; }
    .info-card h2 { margin-top: 0; color: #38bdf8; }
    .info-card a { color: #38bdf8; font-family: monospace; }
    .op-card { background: #1e293b; border: 1px solid #334155; border-left: 5px solid #38bdf8; border-radius: 6px; padding: 12px 16px; margin-bottom: 10px; display: flex; align-items: center; gap: 14px; }
    .method-get { background: #0284c7; color: #fff; font-weight: 700; padding: 4px 12px; border-radius: 4px; font-family: monospace; font-size: 0.85rem; }
    .op-path { font-family: monospace; font-size: 0.95rem; font-weight: 700; color: #f1f5f9; }
    .op-summary { color: #94a3b8; font-size: 0.88rem; }
    pre { background: #090d16; border: 1px solid #334155; border-radius: 6px; padding: 16px; overflow-x: auto; color: #a7f3d0; font-size: 0.82rem; line-height: 1.45; }
  </style>
</head>
<body>
  <div class="topbar">
    <h1>Vulnerable.Api Swagger UI (ENABLED IN PRODUCTION) — OpenAPI 3.1</h1>
    <span class="badge">ASPNETCORE_ENVIRONMENT = Production (SEC-SWAGGER-001)</span>
  </div>
  <div class="container">
    <div class="info-card">
      <h2>Vulnerable.Api v1.0.0 <small style="font-size:0.8rem;background:#334155;padding:3px 8px;border-radius:4px;">OAS 3.1</small></h2>
      <p>Catálogo interactivo OpenAPI expuesto públicamente en entorno de <strong>Producción</strong> sin restricción <code>IsDevelopment()</code>.</p>
      <p>Documento JSON OpenAPI generado en vivo por ASP.NET Core: <a id="oas-link" href="/demo-plane/vulnerable/openapi/v1.json" target="_blank">/openapi/v1.json</a></p>
    </div>
    <h3>Endpoints Descubiertos en el Esquema OpenAPI</h3>
    <div id="endpoints">
      <div class="op-card"><span class="method-get">GET</span><span class="op-path">/demo/error</span><span class="op-summary">Procesamiento de pagos internos (expone Stack Trace si falla)</span></div>
      <div class="op-card"><span class="method-get">GET</span><span class="op-path">/demo/rate-limit</span><span class="op-summary">Endpoint de consulta de estado sin política RateLimiter</span></div>
      <div class="op-card"><span class="method-get">GET</span><span class="op-path">/demo/protected</span><span class="op-summary">Ruta protegida con validación JWT Bearer (ValidateAudience=false)</span></div>
      <div class="op-card"><span class="method-get">POST</span><span class="op-path">/demo/gift-cards/purchase</span><span class="op-summary">Compra sintética Stripe sin comprobar el scope giftcards.purchase</span></div>
      <div class="op-card"><span class="method-get">GET</span><span class="op-path">/demo/secret-status</span><span class="op-summary">Diagnóstico de configuración y proveedor de secretos (appsettings.json)</span></div>
      <div class="op-card"><span class="method-get">GET</span><span class="op-path">/health/live</span><span class="op-summary">Sonda de salud del contenedor Vulnerable.Api</span></div>
    </div>
    <h3>Especificación OpenAPI 3.1 Generada en Vivo (/openapi/v1.json)</h3>
    <pre id="openapi-json">Cargando /openapi/v1.json desde el contenedor Vulnerable.Api...</pre>
  </div>
  <script>
    const jsonUrl = window.location.pathname.includes('/demo-plane/vulnerable')
      ? '/demo-plane/vulnerable/openapi/v1.json'
      : '/openapi/v1.json';
    document.getElementById('oas-link').href = jsonUrl;
    fetch(jsonUrl)
      .then(r => r.text())
      .then(t => { document.getElementById('openapi-json').textContent = t; })
      .catch(e => { document.getElementById('openapi-json').textContent = 'Error cargando /openapi/v1.json: ' + e; });
  </script>
</body>
</html>
""", "text/html"));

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

// 5b. Broken Function Level Authorization: valida la firma, pero omite el permiso funcional.
app.MapPost("/demo/gift-cards/purchase", (GiftCardPurchaseRequest purchase, HttpContext httpContext) =>
{
    var auth = httpContext.Request.Headers.Authorization.ToString();
    var token = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? auth["Bearer ".Length..].Trim()
        : string.Empty;

    var (isValid, _) = SyntheticLabDefaults.ValidateSyntheticJwt(
        token,
        validateIssuer: false,
        validateAudience: false,
        validateLifetime: false);

    if (!isValid)
    {
        return Results.Unauthorized();
    }

    var stripeResult = SyntheticStripeGateway.PurchaseGiftCard(
        purchase.Amount,
        purchase.Currency,
        purchase.Recipient);

    return Results.Json(new
    {
        stripeResult.Status,
        stripeResult.PaymentProvider,
        stripeResult.PaymentIntentId,
        stripeResult.GiftCardReference,
        stripeResult.Amount,
        stripeResult.Currency,
        stripeResult.Recipient,
        authorizationCheck = "SKIPPED",
        requiredScope = SyntheticLabDefaults.GiftCardPurchaseScope,
        vulnerability = "Broken Function Level Authorization"
    }, statusCode: StatusCodes.Status201Created);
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

static async Task TryRecordDirectRequestAsync(
    HttpContext context,
    Guid correlationId,
    string mode,
    long durationMs,
    IHttpClientFactory httpClientFactory,
    ILoggerFactory loggerFactory)
{
    try
    {
        var path = context.Request.Path.Value ?? "/";
        var actor = context.Request.Headers.UserAgent.ToString().StartsWith("curl/", StringComparison.OrdinalIgnoreCase)
            ? "curl-client"
            : "external-http-client";
        var request = new RecordAuditEventRequestDto(
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            correlationId,
            actor,
            "DirectHttpRequestObserved",
            ResolveScenarioId(path),
            mode,
            mode == "Vulnerable" && context.Response.StatusCode >= 500 ? "High" : "Info",
            null,
            context.Response.StatusCode,
            Math.Max(1L, durationMs),
            null,
            JsonSerializer.Serialize(new
            {
                method = context.Request.Method,
                path,
                statusCode = context.Response.StatusCode,
                source = "direct-http-client"
            }),
            false);

        var client = httpClientFactory.CreateClient("AuditControlPlane");
        using var response = await client.PostAsJsonAsync("/api/v1/audit/events", request);
        response.EnsureSuccessStatusCode();
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
    {
        loggerFactory.CreateLogger("DirectRequestAudit")
            .LogWarning("No se pudo registrar la solicitud directa en Presentation.Api: {Message}", ex.Message);
    }
}

static string ResolveScenarioId(string path) => path.ToLowerInvariant() switch
{
    "/demo/error" => "http-error-disclosure",
    "/demo/rate-limit" => "rate-limiting",
    "/demo/protected" => "jwt-validation",
    "/demo/gift-cards/purchase" => "jwt-validation",
    "/demo/secret-status" => "secrets-management",
    "/openapi/v1.json" or "/swagger/index.html" => "swagger-exposure",
    _ => "direct-http-request"
};

namespace Vulnerable.Api
{
    public sealed class VulnerableApiMarker;
}

internal sealed record GiftCardPurchaseRequest(decimal Amount, string Currency, string Recipient);
