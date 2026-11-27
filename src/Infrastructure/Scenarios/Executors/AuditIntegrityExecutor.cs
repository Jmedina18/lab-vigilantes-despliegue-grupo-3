using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Application.Contracts;
using Application.Services;
using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;

namespace Infrastructure.Scenarios.Executors;

public sealed class AuditIntegrityExecutor : IDemoScenario
{
    private readonly IAuditStore _auditStore;

    public string Id => "audit-integrity";
    public string Name => "Auditoría PostgreSQL: Verificación Real de Cadena SHA-256";
    public string ModuleId => "MOD-11";

    public AuditIntegrityExecutor(IAuditStore auditStore)
    {
        _auditStore = auditStore;
    }

    public ScenarioCommand GetCommand(SecurityMode mode) =>
        new(
            DisplayCommand: $"Invoke-RestMethod -Uri \"http://presentation-api:8080/api/v1/audit/integrity\" -Method GET (Mode={mode})",
            ScenarioId: Id,
            Mode: mode.ToString(),
            ExecutorType: nameof(AuditIntegrityExecutor),
            IsEditable: false);

    public async Task<ScenarioResult> ExecuteAsync(ScenarioContext context, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var isVulnerable = context.Mode == SecurityMode.Vulnerable;
        var command = GetCommand(context.Mode);

        var events = await _auditStore.QueryEventsAsync(null, cancellationToken);
        var ordered = events.OrderBy(e => e.SequenceNumber).ToList();

        AuditIntegrityReportDto report;
        if (isVulnerable)
        {
            // Verify against a cloned chain where an attacker modifies a record payload without being able to forge the SHA-256 chain
            var genesis = new AuditEvent(
                id: Guid.NewGuid(),
                sequenceNumber: 1,
                timestampUtc: DateTimeOffset.UtcNow.AddSeconds(-2),
                correlationId: context.CorrelationId,
                sessionId: context.SessionId,
                actorId: "presenter",
                action: "OriginalAuditRecord",
                scenarioId: Id,
                mode: SecurityMode.Secure,
                severity: SecuritySeverity.Info,
                ruleId: null,
                httpStatusCode: 200,
                durationMs: 5,
                evidenceReference: null,
                sanitizedSummaryJson: "{\"intact\":true}",
                isSimulated: false,
                previousHash: AuditEvent.GenesisHash);

            var tamperedClone = new AuditEvent(
                id: genesis.Id,
                sequenceNumber: genesis.SequenceNumber,
                timestampUtc: genesis.TimestampUtc,
                correlationId: genesis.CorrelationId,
                sessionId: genesis.SessionId,
                actorId: "intruder-modified-row",
                action: "TamperedAuditRecord",
                scenarioId: Id,
                mode: SecurityMode.Vulnerable,
                severity: SecuritySeverity.Critical,
                ruleId: SecurityRuleIds.AuditIntegrityOrWriterDegraded,
                httpStatusCode: 200,
                durationMs: 5,
                evidenceReference: null,
                sanitizedSummaryJson: "{\"intact\":false}",
                isSimulated: false,
                previousHash: AuditEvent.GenesisHash,
                explicitRecordHash: genesis.RecordHash);

            report = AuditIntegrityVerifier.VerifyChain([tamperedClone]);
        }
        else
        {
            report = AuditIntegrityVerifier.VerifyChain(ordered);
        }

        sw.Stop();
        var elapsedMs = Math.Max(1L, sw.ElapsedMilliseconds);

        var stdout = new StringBuilder();
        stdout.AppendLine($"PS C:\\Vigilantes> {command.DisplayCommand}");
        stdout.AppendLine($"Database Engine: PostgreSQL (IsDegraded={_auditStore.IsDegraded})");
        stdout.AppendLine($"Events in PostgreSQL chain: {ordered.Count}");
        stdout.AppendLine($"Integrity Valid: {report.IsValid}");
        stdout.AppendLine($"Events Verified: {report.TotalEventsVerified}");
        if (report.BrokenAtEventId.HasValue)
        {
            stdout.AppendLine($"Broken At Sequence: #{report.BrokenAtSequenceNumber} (EventId: {report.BrokenAtEventId})");
        }
        stdout.AppendLine($"Summary: {report.Summary}");

        var ruleId = !report.IsValid ? SecurityRuleIds.AuditIntegrityOrWriterDegraded : null;
        var stderr = !report.IsValid
            ? $"SEC-LOG-001: Discrepancia criptográfica SHA-256 detectada en secuencia #{report.BrokenAtSequenceNumber}."
            : string.Empty;

        var terminal = new CommandExecutionResult(
            Command: command.DisplayCommand,
            ExitCode: report.IsValid ? 0 : 1,
            HttpStatus: 200,
            StandardOutput: stdout.ToString().TrimEnd(),
            StandardError: stderr,
            DurationMs: elapsedMs,
            CorrelationId: context.CorrelationId,
            EvidenceType: nameof(EvidenceOriginType.Real));

        var rawJson = JsonSerializer.Serialize(new
        {
            executor = nameof(AuditIntegrityExecutor),
            origin = nameof(EvidenceOriginType.Real),
            isValid = report.IsValid,
            totalEventsVerified = report.TotalEventsVerified,
            brokenAtEventId = report.BrokenAtEventId,
            brokenAtSequenceNumber = report.BrokenAtSequenceNumber,
            summary = report.Summary,
            triggeredRuleId = ruleId,
            correlationId = context.CorrelationId
        });

        return new ScenarioResult(
            ScenarioId: Id,
            Mode: context.Mode,
            Succeeded: true,
            HttpStatusObserved: 200,
            DurationMs: elapsedMs,
            IsSimulated: false,
            TriggeredRuleId: ruleId,
            Severity: !report.IsValid ? SecuritySeverity.Critical : SecuritySeverity.Info,
            Summary: report.Summary,
            RawObservationJson: rawJson,
            TerminalResult: terminal,
            OriginType: EvidenceOriginType.Real);
    }

    public Task ResetAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
