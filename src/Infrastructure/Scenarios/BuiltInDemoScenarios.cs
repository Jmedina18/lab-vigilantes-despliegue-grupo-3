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
            vulnerableDisplayCommand: "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/error\" -Method GET -IncludeHeaders",
            secureDisplayCommand: "Invoke-WebRequest -Uri \"http://secure-api:8080/demo/error\" -Method GET -IncludeHeaders",
            vulnerableRuleId: SecurityRuleIds.HttpErrorDetailsExposed,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new HttpScenarioExecutor(
            id: "http-security-headers",
            name: "Hardening HTTP: Cabeceras Divulgativas vs. Cabeceras Endurecidas (Lab 1)",
            moduleId: "MOD-02",
            relativePath: "/demo/error",
            vulnerableDisplayCommand: "(Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/error\" -Method GET).Headers",
            secureDisplayCommand: "(Invoke-WebRequest -Uri \"http://secure-api:8080/demo/error\" -Method GET).Headers",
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
            vulnerableDisplayCommand: "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/swagger/index.html\" -Method GET",
            secureDisplayCommand: "Invoke-WebRequest -Uri \"http://secure-api:8080/swagger/index.html\" -Method GET",
            vulnerableRuleId: SecurityRuleIds.SwaggerExposedInProduction,
            secureRuleId: null,
            httpClientFactory: httpClientFactory),

        new BurstHttpScenarioExecutor(
            httpClientFactory: httpClientFactory,
            burstCount: 6),

        new HttpScenarioExecutor(
            id: "jwt-validation",
            name: "Autenticación JWT Bearer: Validación Incompleta vs. Validación Estricta",
            moduleId: "MOD-06",
            relativePath: "/demo/protected",
            vulnerableDisplayCommand: "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/demo/protected\" -Headers @{ Authorization = \"Bearer <JWT:aud=untrusted-external-client>\" }",
            secureDisplayCommand: "Invoke-WebRequest -Uri \"http://secure-api:8080/demo/protected\" -Headers @{ Authorization = \"Bearer <JWT:aud=untrusted-external-client>\" }",
            vulnerableRuleId: SecurityRuleIds.JwtValidationFailure,
            secureRuleId: SecurityRuleIds.JwtValidationFailure,
            httpClientFactory: httpClientFactory,
            attachUntrustedAudienceJwt: true),

        new ArtifactInspectionExecutor(repoRoot: repoRoot),

        new HttpScenarioExecutor(
            id: "secrets-management",
            name: "Secretos: Clave Sintética en Configuración vs. Docker Secret + ISecretProvider",
            moduleId: "MOD-08",
            relativePath: "/demo/secret-status",
            vulnerableDisplayCommand: "Invoke-RestMethod -Uri \"http://vulnerable-api:8080/demo/secret-status\" -Method GET",
            secureDisplayCommand: "Invoke-RestMethod -Uri \"http://secure-api:8080/demo/secret-status\" -Method GET",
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
