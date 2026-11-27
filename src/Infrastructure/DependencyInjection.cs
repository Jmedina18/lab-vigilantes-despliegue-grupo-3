using Application.Contracts;
using Application.Services;
using Infrastructure.Persistence;
using Infrastructure.Scenarios;
using Infrastructure.Scenarios.Executors;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddControlPlaneInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("ControlPlanePostgres");
        var useInMemoryFlag = bool.TryParse(configuration["Persistence:UseInMemoryProvider"], out var flag) && flag;
        var useInMemoryFallback = useInMemoryFlag || string.IsNullOrWhiteSpace(connectionString);

        var dbName = configuration["Persistence:InMemoryDatabaseName"] ?? "VigilantesControlPlaneDb";

        services.AddDbContextFactory<ControlPlaneDbContext>(options =>
        {
            if (useInMemoryFallback)
            {
                options.UseInMemoryDatabase(dbName);
            }
            else
            {
                options.UseNpgsql(connectionString);
            }
        });

        var vulnerableApiBaseUrl = configuration["DemoPlane:VulnerableApiBaseUrl"] ?? "http://vulnerable-api:8080";
        var secureApiBaseUrl = configuration["DemoPlane:SecureApiBaseUrl"] ?? "http://secure-api:8080";

        var vulnUri = new Uri(vulnerableApiBaseUrl);
        var secUri = new Uri(secureApiBaseUrl);
        HttpScenarioExecutor.ValidateAllowedTarget(vulnUri);
        HttpScenarioExecutor.ValidateAllowedTarget(secUri);

        services.AddHttpClient(HttpScenarioExecutor.VulnerableClientName, client =>
        {
            client.BaseAddress = vulnUri;
            client.Timeout = TimeSpan.FromSeconds(10);
        });

        services.AddHttpClient(HttpScenarioExecutor.SecureClientName, client =>
        {
            client.BaseAddress = secUri;
            client.Timeout = TimeSpan.FromSeconds(10);
        });

        services.AddSingleton<IAuditStore, PostgresAuditStore>();
        services.AddSingleton<AuditPipelineService>();

        services.AddSingleton<IEnumerable<IDemoScenario>>(sp =>
        {
            var httpFactory = sp.GetRequiredService<IHttpClientFactory>();
            var auditStore = sp.GetRequiredService<IAuditStore>();
            return BuiltInDemoScenarios.CreateAll(httpFactory, auditStore);
        });

        services.AddSingleton<ScenarioOrchestrator>();
        return services;
    }
}
