using Application.Contracts;
using Demo.Contracts;
using Domain.Enums;

namespace Infrastructure.Scenarios;

public sealed class BuiltInDemoScenarios
{
    public static IReadOnlyList<IDemoScenario> CreateAll() =>
    [
        new DeterministicDemoScenario(
            id: "http-error-disclosure",
            name: "Hardening HTTP: Stack Trace vs. RFC 9457 ProblemDetails",
            moduleId: "MOD-02",
            vulnerableRuleId: SecurityRuleIds.HttpErrorDetailsExposed,
            secureRuleId: null,
            vulnerableStatus: 500,
            secureStatus: 500,
            isSimulated: false,
            vulnerableSummary: "Respuesta 500 expone stack trace System.InvalidOperationException, ruta interna y cadena Database=demo-db.",
            secureSummary: "Respuesta 500 estandarizada con RFC 9457 application/problem+json sin detalles internos.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"status\":500,\"errorDetailsExposed\":true,\"exception\":\"System.InvalidOperationException: Payment gateway connection failed at Demo.PaymentService.ChargeAsync()\",\"database\":\"demo-db\",\"headers\":{{\"Server\":\"Kestrel\",\"X-Powered-By\":\"ASP.NET\"}},\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"type\":\"https://demo.local/problems/internal-error\",\"title\":\"No fue posible procesar la solicitud.\",\"status\":500,\"instance\":\"/requests/{ctx.CorrelationId}\",\"errorDetailsExposed\":false,\"headers\":{{\"X-Content-Type-Options\":\"nosniff\",\"X-Frame-Options\":\"DENY\"}}}}"),

        new DeterministicDemoScenario(
            id: "http-security-headers",
            name: "Hardening HTTP: Cabeceras Divulgativas vs. Cabeceras Endurecidas (Lab 1)",
            moduleId: "MOD-02",
            vulnerableRuleId: SecurityRuleIds.HttpServerHeadersExposed,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: false,
            vulnerableSummary: "Cabeceras Server: Kestrel y X-Powered-By: ASP.NET visibles sin cabeceras de endurecimiento.",
            secureSummary: "Cabeceras divulgativas eliminadas y X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Referrer-Policy aplicadas.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"exposedHeaders\":[\"Server: Kestrel\",\"X-Powered-By: ASP.NET\"],\"missingHeaders\":[\"X-Content-Type-Options\",\"X-Frame-Options\"],\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"removedHeaders\":[\"Server\",\"X-Powered-By\"],\"securityHeaders\":{{\"X-Content-Type-Options\":\"nosniff\",\"X-Frame-Options\":\"DENY\",\"Referrer-Policy\":\"no-referrer\"}},\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "docker-exposed-ports",
            name: "Puertos y Servicios: Exposición en Host vs. Red Interna Docker",
            moduleId: "MOD-03",
            vulnerableRuleId: SecurityRuleIds.DatabasePortExposed,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: false,
            vulnerableSummary: "PostgreSQL (5432) y Vulnerable API (5101) publicados directamente al host.",
            secureSummary: "Solo 127.0.0.1:8080 publicado; PostgreSQL y APIs confinados a redes Docker internal:true.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"hostPublishedPorts\":[\"0.0.0.0:8080->8080\",\"0.0.0.0:5101->8080\",\"0.0.0.0:5432->5432\"],\"databaseExposedToHost\":true,\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"hostPublishedPorts\":[\"127.0.0.1:8080->8080\"],\"internalNetworks\":[\"control-internal (internal:true)\",\"demo-secure (internal:true)\"],\"databaseExposedToHost\":false,\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "swagger-exposure",
            name: "Swagger / OpenAPI: Exposición en Producción vs. Contrato Versionado",
            moduleId: "MOD-04",
            vulnerableRuleId: SecurityRuleIds.SwaggerExposedInProduction,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 404,
            isSimulated: false,
            vulnerableSummary: "Swagger UI accesible (HTTP 200 OK) en perfil Production.",
            secureSummary: "Swagger UI deshabilitado en Production (HTTP 404 Not Found); contrato mantenido en docs/openapi.yaml.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"environment\":\"Production\",\"swaggerUiAvailable\":true,\"httpStatus\":200,\"path\":\"/swagger/index.html\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"environment\":\"Production\",\"swaggerUiAvailable\":false,\"httpStatus\":404,\"versionedContract\":\"docs/openapi.yaml\",\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "rate-limiting",
            name: "Rate Limiting: Ráfaga de 6 Solicitudes (FixedWindow 5 req / 10s)",
            moduleId: "MOD-05",
            vulnerableRuleId: SecurityRuleIds.RateLimitExceededOrMissing,
            secureRuleId: SecurityRuleIds.RateLimitExceededOrMissing,
            vulnerableStatus: 200,
            secureStatus: 429,
            isSimulated: false,
            vulnerableSummary: "Las 6 solicitudes de la ráfaga fueron aceptadas con HTTP 200 por ausencia de política de Rate Limiting.",
            secureSummary: "Solicitudes 1..5 aceptadas (200 OK) y 6.ª solicitud bloqueada con HTTP 429 Too Many Requests.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"requestsSent\":6,\"statuses\":[200,200,200,200,200,200],\"throttled\":false,\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"requestsSent\":6,\"statuses\":[200,200,200,200,200,429],\"throttled\":true,\"policy\":\"FixedWindow(5/10s)\",\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "jwt-validation",
            name: "Autenticación JWT Bearer: Validación Incompleta vs. Validación Estricta",
            moduleId: "MOD-06",
            vulnerableRuleId: SecurityRuleIds.JwtValidationFailure,
            secureRuleId: SecurityRuleIds.JwtValidationFailure,
            vulnerableStatus: 200,
            secureStatus: 401,
            isSimulated: false,
            vulnerableSummary: "Token JWT sintético con audiencia inválida fue aceptado indebidamente (ValidateAudience=false).",
            secureSummary: "Token JWT sintético con audiencia inválida fue rechazado con HTTP 401 Unauthorized y redactado en logs.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"tokenIssuer\":\"https://demo.vigilantes.local\",\"tokenAudience\":\"untrusted-external-client\",\"validateAudience\":false,\"httpStatus\":200,\"authorizationHeader\":\"Bearer eyJhbGciOiJIUzI1NiJ9.synthetic.signature\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"tokenIssuer\":\"https://demo.vigilantes.local\",\"tokenAudience\":\"untrusted-external-client\",\"validateAudience\":true,\"httpStatus\":401,\"rejectionReason\":\"InvalidAudience\",\"authorizationHeader\":\"Bearer eyJhbGciOiJIUzI1NiJ9.synthetic.signature\",\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "dependency-vulnerability-scan",
            name: "Dependencias y Supply Chain: NuGet Audit, Dependency-Check y SBOM",
            moduleId: "MOD-07",
            vulnerableRuleId: SecurityRuleIds.VulnerableDependencyDetected,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: true,
            vulnerableSummary: "Paquete demostrativo Example.Package 1.2.3 reporta severidad HIGH (CVSS 8.2) y bloquea el despliegue.",
            secureSummary: "NuGet Audit, OWASP Dependency-Check, SBOM SPDX y Trivy reportan PASS con 0 vulnerabilidades.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"nugetAudit\":\"FAIL\",\"dependencyCheck\":\"FAIL\",\"package\":\"Example.Package 1.2.3\",\"cvss\":8.2,\"severity\":\"HIGH\",\"gateStatus\":\"DEPLOYMENT_BLOCKED\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"nugetAudit\":\"PASS\",\"dependencyCheck\":\"PASS\",\"sbom\":\"evidence/samples/sbom.spdx.json\",\"trivyImageScan\":\"PASS\",\"gateStatus\":\"APPROVED\",\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "secrets-management",
            name: "Secretos: Clave Sintética en Configuración vs. Docker Secret + ISecretProvider",
            moduleId: "MOD-08",
            vulnerableRuleId: SecurityRuleIds.SecretDetectedInConfiguration,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: false,
            vulnerableSummary: "Patrón de clave sintética detectado en appsettings.json; se registra únicamente el hash SHA-256 del artefacto.",
            secureSummary: "Secreto montado en /run/secrets/stripe_key y consumido vía ISecretProvider sin secretos en configuración.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"file\":\"appsettings.json\",\"detectedSecret\":\"sk_test_FAKE_FOR_CLASSROOM_ONLY\",\"artifactHashSha256\":\"4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"secretMountPath\":\"/run/secrets/stripe_key\",\"provider\":\"ISecretProvider\",\"hardcodedSecretsInRepo\":0,\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "cicd-pipeline-gate",
            name: "Pipeline CI/CD: Tags Mutables vs. SHA Pinning y Permisos Mínimos",
            moduleId: "MOD-09",
            vulnerableRuleId: SecurityRuleIds.CiCdSecurityGateFailed,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: false,
            vulnerableSummary: "Workflow utiliza tag mutable (@v1) sin bloque permissions: contents: read ni security gate.",
            secureSummary: "Workflow endurecido con permissions: contents: read, acciones fijadas por commit SHA de 40 caracteres y security gate activo.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"workflow\":\"ci-vulnerable.yml\",\"unpinnedAction\":\"vendor/changed-files@v1\",\"leastPrivilegeToken\":false,\"gateResult\":\"FAIL\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"workflow\":\".github/workflows/security.yml\",\"pinnedCommitSha\":true,\"permissions\":\"contents: read\",\"gateResult\":\"PASS\",\"correlationId\":\"{ctx.CorrelationId}\"}}"),

        new DeterministicDemoScenario(
            id: "audit-integrity",
            name: "Auditoría: Verificación Matemática de Cadena SHA-256",
            moduleId: "MOD-11",
            vulnerableRuleId: SecurityRuleIds.AuditIntegrityOrWriterDegraded,
            secureRuleId: null,
            vulnerableStatus: 200,
            secureStatus: 200,
            isSimulated: false,
            vulnerableSummary: "Copia de demostración con campo alterado rompe la cadena SHA-256 y dispara alerta crítica SEC-LOG-001.",
            secureSummary: "Cadena SHA-256 íntegra desde el bloque GENESIS en PostgreSQL.",
            vulnerablePayloadBuilder: ctx =>
                $"{{\"hashChainValid\":false,\"tamperedField\":\"action\",\"detectedBy\":\"SHA256(CanonicalEventJson || PreviousHash)\",\"correlationId\":\"{ctx.CorrelationId}\"}}",
            securePayloadBuilder: ctx =>
                $"{{\"hashChainValid\":true,\"algorithm\":\"SHA-256\",\"genesisAnchor\":\"GENESIS\",\"correlationId\":\"{ctx.CorrelationId}\"}}")
    ];

    private sealed class DeterministicDemoScenario : IDemoScenario
    {
        private readonly string? _vulnerableRuleId;
        private readonly string? _secureRuleId;
        private readonly int _vulnerableStatus;
        private readonly int _secureStatus;
        private readonly bool _isSimulated;
        private readonly string _vulnerableSummary;
        private readonly string _secureSummary;
        private readonly Func<ScenarioContext, string> _vulnerablePayloadBuilder;
        private readonly Func<ScenarioContext, string> _securePayloadBuilder;

        public string Id { get; }
        public string Name { get; }
        public string ModuleId { get; }

        public DeterministicDemoScenario(
            string id,
            string name,
            string moduleId,
            string? vulnerableRuleId,
            string? secureRuleId,
            int vulnerableStatus,
            int secureStatus,
            bool isSimulated,
            string vulnerableSummary,
            string secureSummary,
            Func<ScenarioContext, string> vulnerablePayloadBuilder,
            Func<ScenarioContext, string> securePayloadBuilder)
        {
            Id = id;
            Name = name;
            ModuleId = moduleId;
            _vulnerableRuleId = vulnerableRuleId;
            _secureRuleId = secureRuleId;
            _vulnerableStatus = vulnerableStatus;
            _secureStatus = secureStatus;
            _isSimulated = isSimulated;
            _vulnerableSummary = vulnerableSummary;
            _secureSummary = secureSummary;
            _vulnerablePayloadBuilder = vulnerablePayloadBuilder;
            _securePayloadBuilder = securePayloadBuilder;
        }

        public Task<ScenarioResult> ExecuteAsync(ScenarioContext context, CancellationToken cancellationToken)
        {
            var isVuln = context.Mode == SecurityMode.Vulnerable;
            var result = new ScenarioResult(
                ScenarioId: Id,
                Mode: context.Mode,
                Succeeded: true,
                HttpStatusObserved: isVuln ? _vulnerableStatus : _secureStatus,
                DurationMs: 14,
                IsSimulated: _isSimulated,
                TriggeredRuleId: isVuln ? _vulnerableRuleId : _secureRuleId,
                Severity: isVuln ? SecuritySeverity.High : SecuritySeverity.Info,
                Summary: isVuln ? _vulnerableSummary : _secureSummary,
                RawObservationJson: isVuln ? _vulnerablePayloadBuilder(context) : _securePayloadBuilder(context));

            return Task.FromResult(result);
        }

        public Task ResetAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
