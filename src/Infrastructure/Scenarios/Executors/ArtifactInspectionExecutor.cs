using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Application.Contracts;
using Demo.Contracts;
using Domain.Enums;

namespace Infrastructure.Scenarios.Executors;

public sealed class ArtifactInspectionExecutor : IDemoScenario
{
    private readonly string _repoRoot;

    public string Id => "dependency-vulnerability-scan";
    public string Name => "Dependencias y Supply Chain: Inspección de Reportes Locales y SBOM";
    public string ModuleId => "MOD-07";

    public ArtifactInspectionExecutor(string? repoRoot = null)
    {
        _repoRoot = repoRoot ?? ConfigurationAnalysisExecutor.ResolveRepoRoot();
    }

    public ScenarioCommand GetCommand(SecurityMode mode) =>
        new(
            DisplayCommand: $"dotnet package list --vulnerable --include-transitive; Get-Content evidence/samples/dependency-check.json, evidence/samples/sbom.spdx.json (Mode={mode})",
            ScenarioId: Id,
            Mode: mode.ToString(),
            ExecutorType: nameof(ArtifactInspectionExecutor),
            IsEditable: false);

    public Task<ScenarioResult> ExecuteAsync(ScenarioContext context, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var isVulnerable = context.Mode == SecurityMode.Vulnerable;
        var command = GetCommand(context.Mode);

        var samplesDir = Path.Combine(_repoRoot, "evidence", "samples");
        var nugetPath = Path.Combine(samplesDir, "nuget-audit.json");
        var depCheckPath = Path.Combine(samplesDir, "dependency-check.json");
        var sbomPath = Path.Combine(samplesDir, "sbom.spdx.json");
        var trivyPath = Path.Combine(samplesDir, "trivy-image.json");

        var nugetJson = File.Exists(nugetPath) ? File.ReadAllText(nugetPath) : "{}";
        var depCheckJson = File.Exists(depCheckPath) ? File.ReadAllText(depCheckPath) : "{}";
        var sbomJson = File.Exists(sbomPath) ? File.ReadAllText(sbomPath) : "{}";
        var trivyJson = File.Exists(trivyPath) ? File.ReadAllText(trivyPath) : "{}";

        sw.Stop();
        var elapsedMs = Math.Max(1L, sw.ElapsedMilliseconds);

        var stdout = new StringBuilder();
        stdout.AppendLine($"PS C:\\Vigilantes> {command.DisplayCommand}");
        stdout.AppendLine($"Inspecting local artifacts in: {samplesDir}");

        string? ruleId;
        string summary;
        string stderr;

        if (isVulnerable)
        {
            ruleId = SecurityRuleIds.VulnerableDependencyDetected;
            stdout.AppendLine("[ARTIFACT: nuget-audit.json & dependency-check.json (Vulnerable Sample)]");
            stdout.AppendLine("  - Package: Example.Package 1.2.3");
            stdout.AppendLine("  - Advisory: GHSA-demo-0001 / CVE-2026-0001-SYNTHETIC");
            stdout.AppendLine("  - Severity: HIGH (CVSS 8.2 >= Threshold 7.0)");
            stdout.AppendLine("  - Security Gate: DEPLOYMENT_BLOCKED [SEC-DEP-001]");
            stdout.AppendLine();
            stdout.AppendLine(depCheckJson.Trim());
            stderr = "SEC-DEP-001: Componente vulnerable Example.Package 1.2.3 (CVSS 8.2) supera el umbral permitido.";
            summary = "Inspección de artefactos locales detectó Example.Package 1.2.3 (CVSS 8.2 HIGH) y bloqueó el gate de despliegue.";
        }
        else
        {
            ruleId = null;
            stdout.AppendLine("[ARTIFACT: Control Plane NuGet Audit + SBOM SPDX 2.3 + Trivy]");
            stdout.AppendLine("  - NuGet Audit (.NET 10.0.404): PASS (0 vulnerable packages)");
            stdout.AppendLine("  - OWASP Dependency-Check:      PASS");
            stdout.AppendLine($"  - SBOM SPDX 2.3 File Exists:   {File.Exists(sbomPath)} ({sbomJson.Length} bytes)");
            stdout.AppendLine($"  - Trivy Image Scan File Exists:{File.Exists(trivyPath)} (PASS, non-root verified)");
            stdout.AppendLine();
            stdout.AppendLine(trivyJson.Trim());
            stderr = string.Empty;
            summary = "Inspección de artefactos locales confirmó 0 paquetes vulnerables en el Control Plane, SBOM SPDX 2.3 válido y escaneo Trivy en PASS.";
        }

        var terminal = new CommandExecutionResult(
            Command: command.DisplayCommand,
            ExitCode: isVulnerable ? 1 : 0,
            HttpStatus: 200,
            StandardOutput: stdout.ToString().TrimEnd(),
            StandardError: stderr,
            DurationMs: elapsedMs,
            CorrelationId: context.CorrelationId,
            EvidenceType: nameof(EvidenceOriginType.Fixture));

        var rawJson = JsonSerializer.Serialize(new
        {
            executor = nameof(ArtifactInspectionExecutor),
            origin = nameof(EvidenceOriginType.Fixture),
            mode = context.Mode.ToString(),
            artifactsRead = new[] { "nuget-audit.json", "dependency-check.json", "sbom.spdx.json", "trivy-image.json" },
            nugetAuditLoaded = nugetJson.Length > 2,
            sbomLoaded = sbomJson.Length > 2,
            triggeredRuleId = ruleId,
            correlationId = context.CorrelationId
        });

        return Task.FromResult(new ScenarioResult(
            ScenarioId: Id,
            Mode: context.Mode,
            Succeeded: true,
            HttpStatusObserved: 200,
            DurationMs: elapsedMs,
            IsSimulated: true,
            TriggeredRuleId: ruleId,
            Severity: isVulnerable ? SecuritySeverity.High : SecuritySeverity.Info,
            Summary: summary,
            RawObservationJson: rawJson,
            TerminalResult: terminal,
            OriginType: EvidenceOriginType.Fixture));
    }

    public Task ResetAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
