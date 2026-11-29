using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

if (args.Contains("--healthcheck", StringComparer.OrdinalIgnoreCase))
{
    using var healthClient = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    using var healthResponse = await healthClient.GetAsync("http://127.0.0.1:8080/health/live");
    return healthResponse.IsSuccessStatusCode ? 0 : 1;
}

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var storagePath = Path.GetFullPath(
    builder.Configuration["Backup:StoragePath"] ??
    Path.Combine(AppContext.BaseDirectory, "artifacts", "backups"));
Directory.CreateDirectory(storagePath);

var serviceIdentity = builder.Configuration["ServiceIdentity:Token"]
    ?? "SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY";
var initialStripeSecret = builder.Configuration["Secrets:StripeKey"]
    ?? "sk_test_FAKE_FOR_CLASSROOM_ONLY";

builder.Services.AddSingleton(new LocalCloudState(storagePath, serviceIdentity, initialStripeSecret));

var app = builder.Build();

static bool IsAuthorized(HttpContext context, LocalCloudState state) =>
    context.Request.Headers.TryGetValue("X-Lab-Service-Identity", out var supplied) &&
    CryptographicOperations.FixedTimeEquals(
        Encoding.UTF8.GetBytes(supplied.ToString()),
        Encoding.UTF8.GetBytes(state.ServiceIdentity));

static IResult UnauthorizedResult() => Results.Problem(
    title: "Identidad de servicio no autorizada.",
    statusCode: StatusCodes.Status401Unauthorized,
    type: "https://demo.local/problems/cloud-emulator-unauthorized");

app.MapGet("/health/live", () => Results.Ok(new
{
    status = "Healthy",
    service = "CloudEmulator.Api",
    classification = "LOCAL_OFFLINE_EMULATOR"
}));

app.MapGet("/v1/secrets/stripe-key/metadata", (HttpContext context, LocalCloudState state) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    state.RecordAccess("metadata", "stripe-key", context.TraceIdentifier);
    return Results.Ok(state.GetSecretMetadata());
});

app.MapGet("/v1/secrets/stripe-key/value", (HttpContext context, LocalCloudState state) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    state.RecordAccess("read", "stripe-key", context.TraceIdentifier);
    var secret = state.GetSecretValue();
    return Results.Ok(new
    {
        name = "stripe-key",
        version = state.SecretVersion,
        value = secret,
        classification = "SYNTHETIC_CLASSROOM_SECRET"
    });
});

app.MapPost("/v1/secrets/stripe-key/rotate", (HttpContext context, LocalCloudState state) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    var metadata = state.RotateSecret();
    state.RecordAccess("rotate", "stripe-key", context.TraceIdentifier);
    return Results.Ok(metadata);
});

app.MapGet("/v1/secrets/audit", (HttpContext context, LocalCloudState state) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    return Results.Ok(state.GetAccessAudit());
});

app.MapPost("/v1/backups", async (HttpContext context, LocalCloudState state, CancellationToken ct) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    using var document = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: ct);
    var payload = JsonSerializer.Serialize(document.RootElement, new JsonSerializerOptions { WriteIndented = true });

    if (payload.Contains("sk_live_", StringComparison.OrdinalIgnoreCase) ||
        payload.Contains(state.GetSecretValue(), StringComparison.Ordinal))
    {
        return Results.Problem(
            title: "El respaldo contiene un secreto y fue rechazado.",
            statusCode: StatusCodes.Status422UnprocessableEntity,
            type: "https://demo.local/problems/backup-contains-secret");
    }

    var metadata = await state.SaveBackupAsync(payload, ct);
    return Results.Created($"/v1/backups/{metadata.Id}", metadata);
});

app.MapGet("/v1/backups", (HttpContext context, LocalCloudState state) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    return Results.Ok(state.ListBackups());
});

app.MapPost("/v1/backups/{id}/verify", async (string id, HttpContext context, LocalCloudState state, CancellationToken ct) =>
{
    if (!IsAuthorized(context, state))
    {
        return UnauthorizedResult();
    }

    var verification = await state.VerifyBackupAsync(id, ct);
    return verification is null ? Results.NotFound() : Results.Ok(verification);
});

app.Run();
return 0;

public sealed class LocalCloudState
{
    private readonly object _secretGate = new();
    private readonly ConcurrentQueue<SecretAccessAudit> _accessAudit = new();
    private readonly ConcurrentDictionary<string, BackupMetadata> _backups = new(StringComparer.OrdinalIgnoreCase);
    private string _secretValue;

    public LocalCloudState(string storagePath, string serviceIdentity, string initialStripeSecret)
    {
        StoragePath = storagePath;
        ServiceIdentity = serviceIdentity;
        _secretValue = initialStripeSecret;
    }

    public string StoragePath { get; }
    public string ServiceIdentity { get; }
    public int SecretVersion { get; private set; } = 1;

    public string GetSecretValue()
    {
        lock (_secretGate)
        {
            return _secretValue;
        }
    }

    public object GetSecretMetadata()
    {
        lock (_secretGate)
        {
            return new
            {
                name = "stripe-key",
                version = SecretVersion,
                status = "Enabled",
                valueExposed = false,
                provider = "LocalSecretManagerEmulator",
                classification = "LOCAL_OFFLINE_EMULATOR"
            };
        }
    }

    public object RotateSecret()
    {
        lock (_secretGate)
        {
            SecretVersion++;
            _secretValue = $"sk_test_FAKE_FOR_CLASSROOM_ONLY_V{SecretVersion}";
            return GetSecretMetadata();
        }
    }

    public void RecordAccess(string action, string secretName, string correlationId)
    {
        _accessAudit.Enqueue(new SecretAccessAudit(
            DateTimeOffset.UtcNow,
            action,
            secretName,
            SecretVersion,
            correlationId,
            SecretValueLogged: false));

        while (_accessAudit.Count > 100 && _accessAudit.TryDequeue(out _))
        {
        }
    }

    public IReadOnlyList<SecretAccessAudit> GetAccessAudit() => _accessAudit.Reverse().ToArray();

    public async Task<BackupMetadata> SaveBackupAsync(string payload, CancellationToken ct)
    {
        var createdAt = DateTimeOffset.UtcNow;
        var id = $"control-plane-{createdAt:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}";
        var fileName = $"{id}.json";
        var path = Path.Combine(StoragePath, fileName);
        var bytes = Encoding.UTF8.GetBytes(payload);
        var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));

        await File.WriteAllBytesAsync(path, bytes, ct);
        var metadata = new BackupMetadata(id, createdAt, fileName, bytes.LongLength, hash, "LOGICAL_CONTROL_PLANE_BACKUP");
        await File.WriteAllTextAsync(
            Path.Combine(StoragePath, $"{id}.metadata.json"),
            JsonSerializer.Serialize(metadata, new JsonSerializerOptions { WriteIndented = true }),
            ct);
        _backups[id] = metadata;
        return metadata;
    }

    public IReadOnlyList<BackupMetadata> ListBackups()
    {
        LoadExistingBackups();
        return _backups.Values.OrderByDescending(x => x.CreatedAtUtc).ToArray();
    }

    public async Task<BackupVerification?> VerifyBackupAsync(string id, CancellationToken ct)
    {
        LoadExistingBackups();
        if (!_backups.TryGetValue(id, out var metadata))
        {
            return null;
        }

        var path = Path.Combine(StoragePath, metadata.FileName);
        if (!File.Exists(path))
        {
            return new BackupVerification(id, false, false, false, false, metadata.Sha256, null, "Archivo no encontrado.");
        }

        var bytes = await File.ReadAllBytesAsync(path, ct);
        var actualHash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        var jsonValid = true;
        var restoreTestPassed = false;
        try
        {
            using var document = JsonDocument.Parse(bytes);
            var root = document.RootElement;
            restoreTestPassed = root.ValueKind == JsonValueKind.Object &&
                                root.TryGetProperty("schemaVersion", out var schemaVersion) &&
                                schemaVersion.GetString() == "1.0" &&
                                root.TryGetProperty("auditEvents", out var auditEvents) &&
                                auditEvents.ValueKind == JsonValueKind.Array &&
                                root.TryGetProperty("checklist", out var checklist) &&
                                checklist.ValueKind == JsonValueKind.Array &&
                                root.TryGetProperty("integrity", out var integrity) &&
                                integrity.ValueKind == JsonValueKind.Object;
        }
        catch (JsonException)
        {
            jsonValid = false;
        }

        var hashValid = string.Equals(metadata.Sha256, actualHash, StringComparison.OrdinalIgnoreCase);
        return new BackupVerification(
            id,
            FileExists: true,
            HashValid: hashValid,
            JsonValid: jsonValid,
            RestoreTestPassed: restoreTestPassed,
            metadata.Sha256,
            actualHash,
            hashValid && jsonValid && restoreTestPassed
                ? "Respaldo íntegro; simulacro de restauración del esquema lógico aprobado."
                : "El respaldo no superó la verificación o el simulacro de restauración.");
    }

    private void LoadExistingBackups()
    {
        foreach (var metadataPath in Directory.EnumerateFiles(StoragePath, "*.metadata.json"))
        {
            try
            {
                var metadata = JsonSerializer.Deserialize<BackupMetadata>(File.ReadAllText(metadataPath));
                if (metadata is not null)
                {
                    _backups.TryAdd(metadata.Id, metadata);
                }
            }
            catch (JsonException)
            {
            }
        }
    }
}

public sealed record SecretAccessAudit(
    DateTimeOffset TimestampUtc,
    string Action,
    string SecretName,
    int Version,
    string CorrelationId,
    bool SecretValueLogged);

public sealed record BackupMetadata(
    string Id,
    DateTimeOffset CreatedAtUtc,
    string FileName,
    long SizeBytes,
    string Sha256,
    string BackupType);

public sealed record BackupVerification(
    string Id,
    bool FileExists,
    bool HashValid,
    bool JsonValid,
    bool RestoreTestPassed,
    string ExpectedSha256,
    string? ActualSha256,
    string Summary);

namespace CloudEmulator.Api
{
    public sealed class CloudEmulatorApiMarker;
}
