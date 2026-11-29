using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using Demo.Contracts;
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

// Audita accesos directos realizados con curl/Postman al gateway de presentaciÃ³n.
app.Use(async (context, next) =>
{
    var originalPath = context.Request.Path.Value ?? "/";
    var correlationId = context.Request.Headers.TryGetValue("X-Correlation-ID", out var rawCorrelationId) &&
        Guid.TryParse(rawCorrelationId, out var parsedCorrelationId)
            ? parsedCorrelationId
            : Guid.NewGuid();
    context.Response.Headers["X-Correlation-ID"] = correlationId.ToString("D");

    var stopwatch = Stopwatch.StartNew();
    await next();
    stopwatch.Stop();

    var isCurl = context.Request.Headers.UserAgent.ToString().StartsWith("curl/", StringComparison.OrdinalIgnoreCase);
    var isDemoInspection = originalPath.StartsWith("/demo-plane/", StringComparison.OrdinalIgnoreCase);
    var shouldAudit = isDemoInspection ||
        (isCurl && (originalPath.StartsWith("/openapi", StringComparison.OrdinalIgnoreCase) || context.Response.StatusCode >= 400));

    if (builder.Configuration.GetValue<bool>("AuditSink:Enabled") && shouldAudit)
    {
        await TryRecordGatewayRequestAsync(
            context,
            originalPath,
            correlationId,
            stopwatch.ElapsedMilliseconds,
            context.RequestServices.GetRequiredService<IHttpClientFactory>(),
            context.RequestServices.GetRequiredService<ILoggerFactory>());
    }
});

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

// Browser & curl-accessible route for live Demo Plane inspection (Vulnerable vs Secure)
app.MapGet("/demo-plane/{target}/{**subpath}", async (
    string target,
    string? subpath,
    HttpContext httpContext,
    IHttpClientFactory httpClientFactory,
    CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("ControlPlaneApi");
    using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/demo-plane/{target}/{subpath}");
    req.Headers.TryAddWithoutValidation("X-Lab-Audit-Origin", "PresentationWeb");
    foreach (var h in new[] { "Authorization", "Accept" })
    {
        if (httpContext.Request.Headers.TryGetValue(h, out var val))
        {
            req.Headers.TryAddWithoutValidation(h, val.ToArray());
        }
    }

    using var resp = await client.SendAsync(req, ct);
    httpContext.Response.StatusCode = (int)resp.StatusCode;
    foreach (var header in resp.Headers)
    {
        if (header.Key.StartsWith("X-", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(header.Key, "Referrer-Policy", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(header.Key, "Content-Security-Policy", StringComparison.OrdinalIgnoreCase))
        {
            httpContext.Response.Headers[header.Key] = string.Join(", ", header.Value);
        }
    }

    httpContext.Response.ContentType = resp.Content.Headers.ContentType?.ToString() ?? "text/plain; charset=utf-8";
    var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
    await httpContext.Response.Body.WriteAsync(bytes, ct);
});

// Forward /api/v1/* requests from localhost:5080 (Windows host PowerShell) to internal Presentation.Api container
app.Map("/api/v1/{**path}", async (string? path, HttpContext httpContext, IHttpClientFactory httpClientFactory, CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("ControlPlaneApi");
    var queryString = httpContext.Request.QueryString.HasValue ? httpContext.Request.QueryString.Value : string.Empty;
    var targetUri = $"/api/v1/{path}{queryString}";

    using var forwardReq = new HttpRequestMessage(new HttpMethod(httpContext.Request.Method), targetUri);
    if (httpContext.Request.ContentLength is > 0 || httpContext.Request.Headers.ContainsKey("Transfer-Encoding"))
    {
        var ms = new MemoryStream();
        await httpContext.Request.Body.CopyToAsync(ms, ct);
        ms.Position = 0;
        forwardReq.Content = new StreamContent(ms);
        if (!string.IsNullOrWhiteSpace(httpContext.Request.ContentType))
        {
            forwardReq.Content.Headers.TryAddWithoutValidation("Content-Type", httpContext.Request.ContentType);
        }
    }

    foreach (var header in new[] { "X-Correlation-ID", "Idempotency-Key", "X-Demo-Role" })
    {
        if (httpContext.Request.Headers.TryGetValue(header, out var val))
        {
            forwardReq.Headers.TryAddWithoutValidation(header, val.ToArray());
        }
    }

    using var resp = await client.SendAsync(forwardReq, ct);
    httpContext.Response.StatusCode = (int)resp.StatusCode;
    var contentType = resp.Content.Headers.ContentType?.ToString() ?? "application/json; charset=utf-8";
    httpContext.Response.ContentType = contentType;
    if (resp.Content.Headers.ContentDisposition is not null)
    {
        httpContext.Response.Headers.ContentDisposition = resp.Content.Headers.ContentDisposition.ToString();
    }
    else if (resp.Headers.TryGetValues("Content-Disposition", out var cd))
    {
        httpContext.Response.Headers.ContentDisposition = string.Join(", ", cd);
    }
    var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
    await httpContext.Response.Body.WriteAsync(bytes, ct);
});

app.Run();

static async Task TryRecordGatewayRequestAsync(
    HttpContext context,
    string path,
    Guid correlationId,
    long durationMs,
    IHttpClientFactory httpClientFactory,
    ILoggerFactory loggerFactory)
{
    try
    {
        var mode = path.Contains("/vulnerable/", StringComparison.OrdinalIgnoreCase) ? "Vulnerable" : "Secure";
        var scenarioId = path.Contains("/demo/error", StringComparison.OrdinalIgnoreCase)
            ? "http-error-disclosure"
            : path.Contains("/rate-limit", StringComparison.OrdinalIgnoreCase)
                ? "rate-limiting"
                : path.Contains("/protected", StringComparison.OrdinalIgnoreCase)
                    ? "jwt-validation"
                    : path.Contains("/secret-status", StringComparison.OrdinalIgnoreCase)
                        ? "secrets-management"
                        : path.Contains("/swagger", StringComparison.OrdinalIgnoreCase) || path.Contains("/openapi", StringComparison.OrdinalIgnoreCase)
                            ? "swagger-exposure"
                            : "gateway-http-request";

        var request = new RecordAuditEventRequestDto(
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            correlationId,
            context.Request.Headers.UserAgent.ToString().StartsWith("curl/", StringComparison.OrdinalIgnoreCase)
                ? "curl-client"
                : "browser-client",
            "GatewayHttpRequestObserved",
            scenarioId,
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
                source = "presentation-gateway"
            }),
            false);

        var client = httpClientFactory.CreateClient("ControlPlaneApi");
        using var response = await client.PostAsJsonAsync("/api/v1/audit/events", request);
        response.EnsureSuccessStatusCode();
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
    {
        loggerFactory.CreateLogger("GatewayRequestAudit")
            .LogWarning("No se pudo registrar la solicitud del gateway en Presentation.Api: {Message}", ex.Message);
    }
}
