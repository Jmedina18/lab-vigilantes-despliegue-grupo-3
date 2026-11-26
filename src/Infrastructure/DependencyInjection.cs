using Application.Contracts;
using Application.Services;
using Infrastructure.Persistence;
using Infrastructure.Scenarios;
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

        services.AddSingleton<IAuditStore, PostgresAuditStore>();
        services.AddSingleton<AuditPipelineService>();

        foreach (var scenario in BuiltInDemoScenarios.CreateAll())
        {
            services.AddSingleton<IDemoScenario>(scenario);
        }

        services.AddSingleton<ScenarioOrchestrator>();
        return services;
    }
}
