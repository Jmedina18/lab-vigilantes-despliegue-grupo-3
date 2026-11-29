using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.RateLimiting;
using Demo.Contracts;
using Microsoft.AspNetCore.RateLimiting;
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

// Suppress Kestrel 'Server' header at the web host engine level
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddHttpClient("AuditControlPlane", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["AuditSink:BaseUrl"] ?? "http://127.0.0.1:5100");
    client.Timeout = TimeSpan.FromSeconds(2);
});
builder.Services.AddHttpClient("CloudEmulator", client =>
{
    client.BaseAddress = new Uri(builder.Configuration["CloudEmulator:BaseUrl"] ?? "http://127.0.0.1:5103");
    client.Timeout = TimeSpan.FromSeconds(3);
});

// Hardened FixedWindow Rate Limiter: 5 requests per 10 seconds, QueueLimit = 0 -> HTTP 429
builder.Services.AddRateLimiter(options =>
{
    options.AddFixedWindowLimiter("demo", opt =>
    {
        opt.PermitLimit = 5;
        opt.Window = TimeSpan.FromSeconds(10);
        opt.QueueLimit = 0;
        opt.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
    });

    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        await context.HttpContext.Response.WriteAsJsonAsync(new
        {
            type = "https://demo.local/problems/rate-limit-exceeded",
            title = "Se superó el umbral de solicitudes permitido.",
            status = 429,
            ruleId = "SEC-RATE-001"
        }, token);
    };
});

var app = builder.Build();

// 1. Swagger / OpenAPI disabled in Production profile (only enabled if explicitly in Development AND flag enabled)
if (app.Environment.IsDevelopment() &&
    bool.TryParse(app.Configuration["Demo:ExposeSwaggerInDev"], out var expose) && expose)
{
    app.MapOpenApi();
}

// 2. Hardened HTTP Security Headers
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        context.Response.Headers.Server = default;
        context.Response.Headers.XPoweredBy = default;
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["X-Frame-Options"] = "DENY";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Content-Security-Policy"] = "default-src 'self'";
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
            "Secure",
            stopwatch.ElapsedMilliseconds,
            context.RequestServices.GetRequiredService<IHttpClientFactory>(),
            context.RequestServices.GetRequiredService<ILoggerFactory>());
    }
});

// 3. Global ExceptionHandler middleware returning sanitized RFC 9457 ProblemDetails (zero stack trace or DB disclosure)
app.UseExceptionHandler(exceptionApp =>
{
    exceptionApp.Run(async context =>
    {
        await Results.Problem(
            title: "No fue posible procesar la solicitud.",
            statusCode: StatusCodes.Status500InternalServerError,
            type: "https://demo.local/problems/internal-error",
            instance: $"/requests/{Guid.NewGuid():N}").ExecuteAsync(context);
    });
});

app.UseRateLimiter();

// Throws the exact same InvalidOperationException as Vulnerable.Api, caught and sanitized by UseExceptionHandler
app.MapGet("/demo/error", string () =>
    throw new InvalidOperationException(
        "Payment gateway timeout in Demo.PaymentService.ChargeAsync() [ConnectionString: Host=demo-postgres;Database=demo-db;Username=demo_admin]"));

// 4. Rate-limited endpoint (returns 429 on 6th request within 10s)
app.MapGet("/demo/rate-limit", () =>
    Results.Ok(new { status = "Accepted within FixedWindow rate limit (5 req / 10s)", throttled = false }))
    .RequireRateLimiting("demo");

// 5. Strict JWT Bearer validation (Signature + Issuer + Audience + Expiration)
app.MapGet("/demo/protected", (HttpContext httpContext) =>
{
    var auth = httpContext.Request.Headers.Authorization.ToString();
    var token = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? auth["Bearer ".Length..].Trim()
        : string.Empty;

    var (isValid, reason) = SyntheticLabDefaults.ValidateSyntheticJwt(
        token,
        validateIssuer: true,
        validateAudience: true,
        validateLifetime: true);

    if (!isValid)
    {
        return Results.Json(
            new
            {
                type = "https://demo.local/problems/invalid-jwt",
                title = "Token JWT rechazado por validación estricta.",
                status = 401,
                reason,
                ruleId = "SEC-AUTH-001"
            },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    return Results.Ok(new { access = "Granted by Secure.Api (Strict JWT Validation)" });
});

// 5b. La compra requiere autenticación estricta y el permiso giftcards.purchase.
app.MapPost("/demo/gift-cards/purchase", (GiftCardPurchaseRequest purchase, HttpContext httpContext) =>
{
    var auth = httpContext.Request.Headers.Authorization.ToString();
    var token = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? auth["Bearer ".Length..].Trim()
        : string.Empty;

    var (isValid, reason) = SyntheticLabDefaults.ValidateSyntheticJwt(
        token,
        validateIssuer: true,
        validateAudience: true,
        validateLifetime: true);

    if (!isValid)
    {
        return Results.Json(new
        {
            type = "https://demo.local/problems/invalid-jwt",
            title = "Token JWT rechazado por validación estricta.",
            status = 401,
            reason,
            ruleId = "SEC-AUTH-001"
        }, statusCode: StatusCodes.Status401Unauthorized);
    }

    var canPurchase = SyntheticLabDefaults.HasSyntheticClaim(
        token,
        "scope",
        SyntheticLabDefaults.GiftCardPurchaseScope);

    if (!canPurchase)
    {
        return Results.Json(new
        {
            type = "https://demo.local/problems/insufficient-privileges",
            title = "El usuario autenticado no tiene permiso para comprar tarjetas de regalo.",
            status = 403,
            reason = "MissingRequiredScope",
            requiredScope = SyntheticLabDefaults.GiftCardPurchaseScope,
            observedScope = "catalog.read",
            paymentProcessed = false,
            ruleId = "SEC-AUTH-001"
        }, statusCode: StatusCodes.Status403Forbidden);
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
        authorizationCheck = "PASSED"
    }, statusCode: StatusCodes.Status201Created);
});

// 6. Secret resolved from the isolated local Secret Manager emulator.
// The secret value is consumed only by Secure.Api and is never returned to the presentation UI.
app.MapGet("/demo/secret-status", async (
    IHttpClientFactory httpClientFactory,
    IConfiguration configuration,
    CancellationToken ct) =>
{
    var client = httpClientFactory.CreateClient("CloudEmulator");
    var identity = configuration["CloudEmulator:ServiceIdentity"]
        ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY";

    try
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/secrets/stripe-key/value");
        request.Headers.TryAddWithoutValidation("X-Lab-Service-Identity", identity);
        using var response = await client.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        var secretResponse = await response.Content.ReadFromJsonAsync<SecretValueResponse>(cancellationToken: ct);
        var secretRetrieved = !string.IsNullOrWhiteSpace(secretResponse?.Value);

        return Results.Ok(new
        {
            source = "CloudEmulator.Api/v1/secrets/stripe-key",
            provider = "LocalSecretManagerEmulator",
            version = secretResponse?.Version,
            isSecureProvider = secretRetrieved,
            secretRedacted = true,
            secretValueReturnedToClient = false,
            classification = "LOCAL_OFFLINE_EMULATOR"
        });
    }
    catch (HttpRequestException)
    {
        var fallbackPath = "/run/secrets/stripe_key";
        return Results.Ok(new
        {
            source = fallbackPath,
            provider = "DockerSecretFallback",
            version = (int?)null,
            isSecureProvider = File.Exists(fallbackPath),
            secretRedacted = true,
            secretValueReturnedToClient = false,
            classification = "FALLBACK_LOCAL_SECRET_FILE"
        });
    }
});

app.MapGet("/health/live", () => Results.Ok(new { status = "Healthy", plane = "DemoPlane-Secure" }));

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

namespace Secure.Api
{
    public sealed class SecureApiMarker;
}

internal sealed record SecretValueResponse(string Name, int Version, string Value, string Classification);
internal sealed record GiftCardPurchaseRequest(decimal Amount, string Currency, string Recipient);
