using Demo.Contracts;

namespace Integration.Tests;

public sealed class ContractsSmokeTests
{
    [Fact]
    public void SecurityRuleIds_ExposeExpectedDeterministicIdentifiers()
    {
        Assert.Equal("SEC-SWAGGER-001", SecurityRuleIds.SwaggerExposedInProduction);
        Assert.Equal("SEC-LOG-001", SecurityRuleIds.AuditIntegrityOrWriterDegraded);
    }
}
