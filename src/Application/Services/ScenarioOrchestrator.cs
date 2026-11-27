using Application.Contracts;
using Demo.Contracts;
using Domain.Entities;
using Domain.Enums;
using Domain.Exceptions;

namespace Application.Services;

public sealed class ScenarioOrchestrator
{
    private readonly IReadOnlyDictionary<string, IDemoScenario> _scenarios;
    private readonly AuditPipelineService _auditPipeline;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, ScenarioStatus> _scenarioStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, ScenarioExecutionResponseDto> _executionsById = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, ScenarioExecutionResponseDto> _executionsByIdempotencyKey = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> _scenarioLocks = new(StringComparer.OrdinalIgnoreCase);

    public ScenarioOrchestrator(
        IEnumerable<IDemoScenario> scenarios,
        AuditPipelineService auditPipeline)
    {
        _scenarios = scenarios.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        _auditPipeline = auditPipeline;

        foreach (var id in _scenarios.Keys)
        {
            _scenarioStates[id] = ScenarioStatus.Ready;
            _scenarioLocks[id] = new SemaphoreSlim(1, 1);
        }
    }

    public IReadOnlyList<ScenarioSummaryDto> GetScenarios()
    {
        var modules = PresentationCurriculumCatalog.GetAllModules();
        return _scenarios.Values
            .OrderBy(s => s.ModuleId, StringComparer.OrdinalIgnoreCase)
            .Select(s =>
            {
                var status = _scenarioStates.GetValueOrDefault(s.Id, ScenarioStatus.Ready);
                var ruleId = modules.FirstOrDefault(m => string.Equals(m.ScenarioId, s.Id, StringComparison.OrdinalIgnoreCase))?.AssociatedRuleId
                             ?? string.Empty;
                return new ScenarioSummaryDto(s.Id, s.Name, s.ModuleId, status.ToString(), ruleId);
            })
            .ToArray();
    }

    public ScenarioSummaryDto? GetScenarioById(string id) =>
        GetScenarios().FirstOrDefault(s => string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase));

    public ScenarioExecutionResponseDto? GetExecutionById(Guid runId) =>
        _executionsById.GetValueOrDefault(runId);

    public void ForceScenarioStatusForTesting(string scenarioId, ScenarioStatus status)
    {
        if (!_scenarios.ContainsKey(scenarioId))
        {
            throw new ArgumentException($"Unknown scenario '{scenarioId}'.", nameof(scenarioId));
        }

        _scenarioStates[scenarioId] = status;
    }

    public async Task<ScenarioExecutionResponseDto> ExecuteScenarioAsync(
        string scenarioId,
        SecurityMode mode,
        Guid sessionId,
        Guid correlationId,
        string idempotencyKey,
        string actorId = "presenter",
        CancellationToken cancellationToken = default)
    {
        _auditPipeline.EnsureAuditAvailableOrFailClosed();

        if (!_scenarios.TryGetValue(scenarioId, out var scenario))
        {
            throw new KeyNotFoundException($"Scenario '{scenarioId}' is not a registered IDemoScenario strategy.");
        }

        if (!string.IsNullOrWhiteSpace(idempotencyKey) &&
            _executionsByIdempotencyKey.TryGetValue(idempotencyKey, out var cachedExecution))
        {
            return cachedExecution;
        }

        var currentStatus = _scenarioStates.GetValueOrDefault(scenario.Id, ScenarioStatus.Ready);
        if (currentStatus is ScenarioStatus.Starting or ScenarioStatus.Running or ScenarioStatus.Cancelling)
        {
            throw new InvalidScenarioStateTransitionException(scenario.Id, currentStatus, ScenarioStatus.Starting);
        }

        var gate = _scenarioLocks.GetOrAdd(scenario.Id, _ => new SemaphoreSlim(1, 1));
        if (!await gate.WaitAsync(0, cancellationToken))
        {
            throw new InvalidScenarioStateTransitionException(scenario.Id, ScenarioStatus.Running, ScenarioStatus.Starting);
        }

        var execution = new ScenarioExecution(
            scenarioId: scenario.Id,
            sessionId: sessionId == Guid.Empty ? Guid.NewGuid() : sessionId,
            correlationId: correlationId == Guid.Empty ? Guid.NewGuid() : correlationId,
            idempotencyKey: string.IsNullOrWhiteSpace(idempotencyKey) ? Guid.NewGuid().ToString("D") : idempotencyKey,
            mode: mode);

        try
        {
            execution.Start(DateTimeOffset.UtcNow);
            _scenarioStates[scenario.Id] = execution.Status;

            execution.MarkRunning();
            _scenarioStates[scenario.Id] = execution.Status;

            var context = new ScenarioContext(
                ScenarioId: scenario.Id,
                Mode: mode,
                SessionId: execution.SessionId,
                CorrelationId: execution.CorrelationId,
                ActorId: string.IsNullOrWhiteSpace(actorId) ? "presenter" : actorId);

            var result = await scenario.ExecuteAsync(context, cancellationToken);

            var originString = result.OriginType.ToString();
            var sanitizedTerminal = result.TerminalResult is null
                ? null
                : result.TerminalResult with
                {
                    StandardOutput = SensitiveDataRedactor.Redact(result.TerminalResult.StandardOutput),
                    StandardError = SensitiveDataRedactor.Redact(result.TerminalResult.StandardError)
                };

            var evidence = await _auditPipeline.SaveSanitizedEvidenceAsync(
                scenarioId: scenario.Id,
                mode: mode,
                correlationId: execution.CorrelationId,
                isSimulated: result.IsSimulated,
                evidenceType: originString,
                rawPayloadJson: result.RawObservationJson,
                cancellationToken: cancellationToken);

            await _auditPipeline.RecordEventAndEvaluateRulesAsync(
                sessionId: execution.SessionId,
                correlationId: execution.CorrelationId,
                actorId: context.ActorId,
                action: GetAuditActionName(scenario.Id, mode),
                scenarioId: scenario.Id,
                mode: mode,
                severity: result.Severity,
                ruleId: result.TriggeredRuleId,
                httpStatusCode: result.HttpStatusObserved,
                durationMs: result.DurationMs,
                evidenceReference: $"evidence/samples/{evidence.Id}.json",
                rawSummaryJson: result.RawObservationJson,
                isSimulated: result.IsSimulated,
                cancellationToken: cancellationToken);

            execution.Complete(
                httpStatusObserved: result.HttpStatusObserved,
                durationMs: result.DurationMs,
                isSimulated: result.IsSimulated,
                evidenceId: evidence.Id,
                triggeredRuleId: result.TriggeredRuleId,
                completedAtUtc: DateTimeOffset.UtcNow);

            _scenarioStates[scenario.Id] = ScenarioStatus.Ready;

            var responseDto = new ScenarioExecutionResponseDto(
                RunId: execution.RunId,
                ScenarioId: execution.ScenarioId,
                State: execution.Status.ToString(),
                Mode: execution.Mode.ToString(),
                CorrelationId: execution.CorrelationId,
                HttpStatusObserved: execution.HttpStatusObserved,
                DurationMs: execution.DurationMs,
                IsSimulated: execution.IsSimulated,
                EvidenceId: execution.EvidenceId,
                TriggeredRuleId: execution.TriggeredRuleId,
                ObservationSummary: result.Summary,
                SanitizedPayloadJson: evidence.SanitizedPayloadJson,
                TerminalResult: sanitizedTerminal,
                EvidenceOrigin: originString);

            _executionsById[execution.RunId] = responseDto;
            if (!string.IsNullOrWhiteSpace(idempotencyKey))
            {
                _executionsByIdempotencyKey[idempotencyKey] = responseDto;
            }

            return responseDto;
        }
        finally
        {
            if (_scenarioStates.GetValueOrDefault(scenario.Id) != ScenarioStatus.Running)
            {
                _scenarioStates[scenario.Id] = ScenarioStatus.Ready;
            }

            gate.Release();
        }
    }

    public async Task ResetScenariosAsync(string? scenarioId = null, CancellationToken cancellationToken = default)
    {
        if (!string.IsNullOrWhiteSpace(scenarioId) && _scenarios.TryGetValue(scenarioId, out var single))
        {
            await single.ResetAsync(cancellationToken);
            _scenarioStates[single.Id] = ScenarioStatus.Ready;
            return;
        }

        foreach (var s in _scenarios.Values)
        {
            await s.ResetAsync(cancellationToken);
            _scenarioStates[s.Id] = ScenarioStatus.Ready;
        }

        _executionsByIdempotencyKey.Clear();
    }

    private static string GetAuditActionName(string scenarioId, SecurityMode mode)
    {
        if (mode == SecurityMode.Secure)
        {
            return scenarioId switch
            {
                "rate-limiting" => "RateLimitThresholdTriggered",
                "jwt-validation" => "JwtInvalidTokenDetected",
                _ => "SecureScenarioVerified"
            };
        }

        return scenarioId switch
        {
            "http-error-disclosure" => "HttpErrorDetailsExposed",
            "http-security-headers" => "HttpServerHeadersExposed",
            "docker-exposed-ports" => "DatabasePortExposed",
            "swagger-exposure" => "SwaggerExposureDetected",
            "rate-limiting" => "RateLimitMissingDetected",
            "jwt-validation" => "JwtWeakValidationDetected",
            "dependency-vulnerability-scan" => "VulnerableDependencyDetected",
            "secrets-management" => "SecretInConfigDetected",
            "cicd-pipeline-gate" => "CiCdGateFailed",
            "audit-integrity" => "AuditIntegrityCompromised",
            _ => "VulnerableScenarioExecuted"
        };
    }
}
