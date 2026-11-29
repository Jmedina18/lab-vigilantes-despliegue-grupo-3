using Application.Contracts;
using Demo.Contracts;
using Infrastructure.Scenarios.Executors;

namespace Infrastructure.Scenarios;

public static class BuiltInDemoScenarios
{
    public static IReadOnlyList<IDemoScenario> CreateAll(
        IHttpClientFactory httpClientFactory,
        IAuditStore auditStore,
        string? repoRoot = null) =>
    [
        new HttpScenarioExecutor(
            id: "http-error-disclosure",
            name: "Hardening HTTP: Stack Trace vs. RFC 9457 ProblemDetails",
            moduleId: "MOD-02",
            relativePath: "/demo/error",
            vulnerableDisplayCommand: LabCurlCommands.InspectDemoPlane("vulnerable", "/demo/error"),
            secureDisplayCommand: LabCurlCommands.InspectDemoPlane("secure", "/demo/error"),
            vulnerableRuleId: SecurityRuleIds.HttpErrorDetailsExposed,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new HttpScenarioExecutor(
            id: "http-security-headers",
            name: "Hardening HTTP: Cabeceras Divulgativas vs. Cabeceras Endurecidas (Lab 1)",
            moduleId: "MOD-02",
            relativePath: "/demo/error",
            vulnerableDisplayCommand: LabCurlCommands.InspectDemoPlane("vulnerable", "/demo/error"),
            secureDisplayCommand: LabCurlCommands.InspectDemoPlane("secure", "/demo/error"),
            vulnerableRuleId: SecurityRuleIds.HttpServerHeadersExposed,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new ConfigurationAnalysisExecutor(
            id: "docker-exposed-ports",
            name: "Puertos y Servicios: Exposición en Host vs. Red Interna Docker",
            moduleId: "MOD-03",
            target: ConfigurationAnalysisExecutor.ConfigurationTarget.DockerComposePorts,
            repoRoot: repoRoot),

        new HttpScenarioExecutor(
            id: "swagger-exposure",
            name: "Swagger / OpenAPI: Exposición en Producción vs. Contrato Versionado",
            moduleId: "MOD-04",
            relativePath: "/swagger/index.html",
            vulnerableDisplayCommand: LabCurlCommands.InspectDemoPlane("vulnerable", "/swagger/index.html"),
            secureDisplayCommand: LabCurlCommands.InspectDemoPlane("secure", "/swagger/index.html"),
            vulnerableRuleId: SecurityRuleIds.SwaggerExposedInProduction,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new BurstHttpScenarioExecutor(
            httpClientFactory: httpClientFactory,
            burstCount: 6),

        new HttpScenarioExecutor(
            id: "jwt-validation",
            name: "JWT y privilegios: Compra de tarjeta de regalo con Stripe sintético",
            moduleId: "MOD-06",
            relativePath: "/demo/gift-cards/purchase",
            vulnerableDisplayCommand: LabCurlCommands.ExecuteScenario("jwt-validation", "Vulnerable"),
            secureDisplayCommand: LabCurlCommands.ExecuteScenario("jwt-validation", "Secure"),
            vulnerableRuleId: SecurityRuleIds.JwtValidationFailure,
            secureRuleId: SecurityRuleIds.JwtValidationFailure,
            httpClientFactory: httpClientFactory,
            attachLowPrivilegeGiftCardJwt: true,
            httpMethod: HttpMethod.Post,
            requestJson: "{\"amount\":25.00,\"currency\":\"USD\",\"recipient\":\"demo-recipient@example.invalid\"}"),

        new ArtifactInspectionExecutor(repoRoot: repoRoot),

        new HttpScenarioExecutor(
            id: "secrets-management",
            name: "Secretos: Clave Sintética en Configuración vs. Docker Secret + ISecretProvider",
            moduleId: "MOD-08",
            relativePath: "/demo/secret-status",
            vulnerableDisplayCommand: LabCurlCommands.InspectDemoPlane("vulnerable", "/demo/secret-status"),
            secureDisplayCommand: LabCurlCommands.InspectDemoPlane("secure", "/demo/secret-status"),
            vulnerableRuleId: SecurityRuleIds.SecretDetectedInConfiguration,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new ConfigurationAnalysisExecutor(
            id: "cicd-pipeline-gate",
            name: "Pipeline CI/CD: Tags Mutables vs. SHA Pinning y Permisos Mínimos",
            moduleId: "MOD-09",
            target: ConfigurationAnalysisExecutor.ConfigurationTarget.GitHubActionsWorkflows,
            repoRoot: repoRoot),

        new AuditIntegrityExecutor(auditStore: auditStore)
    ];
}
