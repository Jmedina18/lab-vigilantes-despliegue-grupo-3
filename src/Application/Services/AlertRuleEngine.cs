using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;

namespace Application.Services;

public sealed record AlertRuleDefinition(
    string RuleId,
    SecuritySeverity DefaultSeverity,
    string Title,
    string Description);

public sealed class AlertRuleEngine
{
    private static readonly TimeSpan DefaultDeduplicationWindow = TimeSpan.FromSeconds(30);

    private static readonly IReadOnlyDictionary<string, AlertRuleDefinition> RuleCatalog =
        new Dictionary<string, AlertRuleDefinition>(StringComparer.OrdinalIgnoreCase)
        {
            [SecurityRuleIds.HttpErrorDetailsExposed] = new(
                SecurityRuleIds.HttpErrorDetailsExposed,
                SecuritySeverity.High,
                "Stack trace o detalle interno expuesto en respuesta HTTP",
                "La respuesta HTTP de error contiene trazas de pila o detalles internos en lugar de RFC 9457 ProblemDetails."),
            [SecurityRuleIds.HttpServerHeadersExposed] = new(
                SecurityRuleIds.HttpServerHeadersExposed,
                SecuritySeverity.Low,
                "Cabeceras de servidor innecesarias expuestas",
                "La respuesta HTTP divulga metadatos de infraestructura en Server o X-Powered-By."),
            [SecurityRuleIds.InternalPortExposed] = new(
                SecurityRuleIds.InternalPortExposed,
                SecuritySeverity.Medium,
                "Servicio interno publica puerto al host",
                "Un servicio marcado para red interna publica un puerto accesible fuera de la red de contenedores."),
            [SecurityRuleIds.DatabasePortExposed] = new(
                SecurityRuleIds.DatabasePortExposed,
                SecuritySeverity.Critical,
                "Base de datos publicada directamente al host",
                "El motor de base de datos publica su puerto al host en lugar de permanecer en una red Docker internal:true."),
            [SecurityRuleIds.SwaggerExposedInProduction] = new(
                SecurityRuleIds.SwaggerExposedInProduction,
                SecuritySeverity.Medium,
                "Swagger UI habilitado en perfil Production",
                "La interfaz interactiva Swagger UI responde 200 OK cuando el entorno está configurado como Production."),
            [SecurityRuleIds.RateLimitExceededOrMissing] = new(
                SecurityRuleIds.RateLimitExceededOrMissing,
                SecuritySeverity.Medium,
                "Umbral de solicitudes superado o política de Rate Limiting ausente",
                "Se superó el umbral permitido (HTTP 429) o el servicio vulnerable procesó una ráfaga sin límite."),
            [SecurityRuleIds.JwtValidationFailure] = new(
                SecurityRuleIds.JwtValidationFailure,
                SecuritySeverity.High,
                "Intento de escalada de privilegios con JWT detectado",
                "Un usuario autenticado intentó ejecutar la compra de una tarjeta de regalo sin el scope giftcards.purchase."),
            [SecurityRuleIds.VulnerableDependencyDetected] = new(
                SecurityRuleIds.VulnerableDependencyDetected,
                SecuritySeverity.High,
                "Dependencia con vulnerabilidad conocida supera umbral CVSS",
                "El análisis de paquetes NuGet / Dependency-Check / SBOM identificó un componente vulnerable."),
            [SecurityRuleIds.SecretDetectedInConfiguration] = new(
                SecurityRuleIds.SecretDetectedInConfiguration,
                SecuritySeverity.Critical,
                "Credencial sintética detectada en configuración versionada",
                "El escáner detectó un patrón de clave secreta ficticia almacenado fuera de un gestor o /run/secrets."),
            [SecurityRuleIds.CiCdSecurityGateFailed] = new(
                SecurityRuleIds.CiCdSecurityGateFailed,
                SecuritySeverity.High,
                "Control obligatorio del pipeline CI/CD ausente o fallido",
                "El workflow carece de permisos mínimos, pinning por commit SHA completo o un security gate falló."),
            [SecurityRuleIds.AuditIntegrityOrWriterDegraded] = new(
                SecurityRuleIds.AuditIntegrityOrWriterDegraded,
                SecuritySeverity.Critical,
                "Integridad de auditoría comprometida o subsistema degradado",
                "Se detectó una alteración en la cadena de hashes SHA-256 o un fallo en el almacenamiento de auditoría.")
        };

    public static IReadOnlyCollection<AlertRuleDefinition> GetAllRules() => RuleCatalog.Values.ToArray();

    public static AlertRuleDefinition? ResolveRule(AuditEvent auditEvent)
    {
        if (!string.IsNullOrWhiteSpace(auditEvent.RuleId) &&
            RuleCatalog.TryGetValue(auditEvent.RuleId, out var explicitRule))
        {
            return explicitRule;
        }

        // Deterministic inference by event action / observation when RuleId is not explicitly pre-populated
        return auditEvent.Action switch
        {
            "HttpErrorDetailsExposed" => RuleCatalog[SecurityRuleIds.HttpErrorDetailsExposed],
            "HttpServerHeadersExposed" => RuleCatalog[SecurityRuleIds.HttpServerHeadersExposed],
            "InternalPortExposed" => RuleCatalog[SecurityRuleIds.InternalPortExposed],
            "DatabasePortExposed" => RuleCatalog[SecurityRuleIds.DatabasePortExposed],
            "SwaggerExposureDetected" => RuleCatalog[SecurityRuleIds.SwaggerExposedInProduction],
            "RateLimitThresholdTriggered" or "RateLimitMissingDetected" => RuleCatalog[SecurityRuleIds.RateLimitExceededOrMissing],
            "JwtInvalidTokenDetected" or "JwtWeakValidationDetected" or
            "GiftCardPrivilegeEscalationBlocked" or "GiftCardPrivilegeEscalationAllowed" => RuleCatalog[SecurityRuleIds.JwtValidationFailure],
            "VulnerableDependencyDetected" => RuleCatalog[SecurityRuleIds.VulnerableDependencyDetected],
            "SecretInConfigDetected" => RuleCatalog[SecurityRuleIds.SecretDetectedInConfiguration],
            "CiCdGateFailed" => RuleCatalog[SecurityRuleIds.CiCdSecurityGateFailed],
            "AuditIntegrityCompromised" or "AuditSubsystemDegraded" => RuleCatalog[SecurityRuleIds.AuditIntegrityOrWriterDegraded],
            _ => null
        };
    }

    public static (SecurityAlert Alert, bool IsNew) EvaluateAndDeduplicate(
        AuditEvent auditEvent,
        AlertRuleDefinition rule,
        IEnumerable<SecurityAlert> existingActiveAlerts,
        TimeSpan? deduplicationWindow = null)
    {
        var window = deduplicationWindow ?? DefaultDeduplicationWindow;
        var scenarioId = string.IsNullOrWhiteSpace(auditEvent.ScenarioId) ? "system" : auditEvent.ScenarioId;

        var matchingAlert = existingActiveAlerts.FirstOrDefault(a =>
            a.MatchesDeduplicationWindow(
                rule.RuleId,
                scenarioId,
                auditEvent.SessionId,
                auditEvent.TimestampUtc,
                window));

        if (matchingAlert is not null)
        {
            matchingAlert.RegisterOccurrence(auditEvent.CorrelationId, auditEvent.Id, auditEvent.TimestampUtc);
            return (matchingAlert, false);
        }

        var severity = auditEvent.Severity > rule.DefaultSeverity
            ? auditEvent.Severity
            : rule.DefaultSeverity;

        var newAlert = new SecurityAlert(
            ruleId: rule.RuleId,
            severity: severity,
            title: rule.Title,
            description: rule.Description,
            scenarioId: scenarioId,
            sessionId: auditEvent.SessionId,
            correlationId: auditEvent.CorrelationId,
            sourceEventId: auditEvent.Id,
            timestampUtc: auditEvent.TimestampUtc);

        return (newAlert, true);
    }
}
