using Demo.Contracts;

namespace EndToEnd.Tests;

public sealed class PresentationSmokeTests
{
    [Fact]
    public void LiveSecurityEventNotificationDto_PreservesCorrelationId()
    {
        var correlationId = Guid.NewGuid();
        var dto = new LiveSecurityEventNotificationDto(
            Type: "AlertCreated",
            TimestampUtc: DateTimeOffset.UtcNow,
            CorrelationId: correlationId,
            ScenarioId: "swagger-exposure",
            RuleId: SecurityRuleIds.SwaggerExposedInProduction,
            Severity: "Medium",
            Summary: "Swagger UI enabled in Production");

        Assert.Equal(correlationId, dto.CorrelationId);
    }
}
