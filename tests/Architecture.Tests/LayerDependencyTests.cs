using System.Reflection;
using System.Xml.Linq;
using Application.Contracts;
using Demo.Contracts;
using Domain.Entities;
using Infrastructure;
using SyntheticData;

namespace Architecture.Tests;

public sealed class LayerDependencyTests
{
    private static readonly string RepoRoot = ResolveRepoRoot();

    [Fact]
    public void Domain_MustNotDependOnAnyInternalProject()
    {
        var refs = GetProjectReferences("src/Domain/Domain.csproj");
        Assert.Empty(refs);

        var assemblyRefs = typeof(AuditEvent).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToArray();

        Assert.DoesNotContain("Application", assemblyRefs);
        Assert.DoesNotContain("Infrastructure", assemblyRefs);
        Assert.DoesNotContain("Demo.Contracts", assemblyRefs);
        Assert.DoesNotContain("Presentation.Api", assemblyRefs);
        Assert.DoesNotContain("Presentation.Web", assemblyRefs);
        Assert.DoesNotContain("Vulnerable.Api", assemblyRefs);
        Assert.DoesNotContain("Secure.Api", assemblyRefs);
    }

    [Fact]
    public void DemoContracts_MustNotDependOnAnyInternalProject()
    {
        var refs = GetProjectReferences("src/Demo.Contracts/Demo.Contracts.csproj");
        Assert.Empty(refs);
        Assert.NotNull(typeof(SecurityRuleIds));
    }

    [Fact]
    public void Application_MayOnlyDependOnDomainAndDemoContracts()
    {
        var refs = GetProjectReferences("src/Application/Application.csproj");
        Assert.Superset(new HashSet<string>(["Domain", "Demo.Contracts"]), refs);
        Assert.Subset(new HashSet<string>(["Domain", "Demo.Contracts"]), refs);
        Assert.NotNull(typeof(IDemoScenario));
    }

    [Fact]
    public void Infrastructure_MayOnlyDependOnApplicationDomainAndDemoContracts()
    {
        var refs = GetProjectReferences("src/Infrastructure/Infrastructure.csproj");
        var allowed = new HashSet<string>(["Application", "Domain", "Demo.Contracts"]);
        Assert.Equal(allowed, refs);
        Assert.Equal("PostgreSQL", InfrastructureAssemblyMarker.DatabaseEngine);
    }

    [Fact]
    public void PresentationWeb_MayOnlyDependOnDemoContracts_AndNeverOnDatabaseOrVulnerableServices()
    {
        var refs = GetProjectReferences("src/Presentation.Web/Presentation.Web.csproj");
        var allowed = new HashSet<string>(["Demo.Contracts"]);
        Assert.Equal(allowed, refs);
        Assert.DoesNotContain("Infrastructure", refs);
        Assert.DoesNotContain("Domain", refs);
        Assert.DoesNotContain("Vulnerable.Api", refs);
        Assert.DoesNotContain("Secure.Api", refs);
    }

    [Fact]
    public void PresentationApi_MayOnlyDependOnApplicationInfrastructureAndDemoContracts()
    {
        var refs = GetProjectReferences("src/Presentation.Api/Presentation.Api.csproj");
        var allowed = new HashSet<string>(["Application", "Infrastructure", "Demo.Contracts"]);
        Assert.Equal(allowed, refs);
        Assert.DoesNotContain("Vulnerable.Api", refs);
        Assert.DoesNotContain("Secure.Api", refs);
    }

    [Fact]
    public void DemoPlaneLabs_MayOnlyDependOnDemoContractsAndSyntheticData_NeverOnControlPlane()
    {
        var allowed = new HashSet<string>(["Demo.Contracts", "SyntheticData"]);
        var vulnRefs = GetProjectReferences("labs/Vulnerable.Api/Vulnerable.Api.csproj");
        var secRefs = GetProjectReferences("labs/Secure.Api/Secure.Api.csproj");

        Assert.Equal(allowed, vulnRefs);
        Assert.Equal(allowed, secRefs);
        Assert.Equal("sk_test_FAKE_FOR_CLASSROOM_ONLY", SyntheticLabDefaults.FakeStripeSecret);
    }

    private static HashSet<string> GetProjectReferences(string relativeCsprojPath)
    {
        var fullPath = Path.Combine(RepoRoot, relativeCsprojPath.Replace('/', Path.DirectorySeparatorChar));
        var doc = XDocument.Load(fullPath);
        return doc
            .Descendants("ProjectReference")
            .Select(el => el.Attribute("Include")?.Value ?? string.Empty)
            .Select(p => Path.GetFileNameWithoutExtension(p.Replace('\\', '/')))
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .ToHashSet(StringComparer.Ordinal);
    }

    private static string ResolveRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null && !File.Exists(Path.Combine(current.FullName, "VigilantesDelDespliegue.slnx")))
        {
            current = current.Parent;
        }

        return current?.FullName
            ?? throw new InvalidOperationException("Could not locate repository root containing VigilantesDelDespliegue.slnx.");
    }
}
