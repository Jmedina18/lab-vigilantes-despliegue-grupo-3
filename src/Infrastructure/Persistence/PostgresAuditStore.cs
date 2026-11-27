using Application.Contracts;
using Application.Services;
using Domain.Entities;
using Domain.Enums;
using Domain.Exceptions;
using Microsoft.EntityFrameworkCore;

namespace Infrastructure.Persistence;

public sealed class PostgresAuditStore : IAuditStore
{
    private readonly IDbContextFactory<ControlPlaneDbContext> _dbFactory;
    private readonly SemaphoreSlim _appendLock = new(1, 1);
    private readonly SemaphoreSlim _schemaLock = new(1, 1);
    private volatile bool _simulatedFailure;
    private volatile bool _schemaInitialized;

    public PostgresAuditStore(IDbContextFactory<ControlPlaneDbContext> dbFactory)
    {
        _dbFactory = dbFactory;
    }

    public bool IsDegraded => _simulatedFailure;

    public void SetSimulatedFailure(bool simulateFailure) =>
        _simulatedFailure = simulateFailure;

    private async Task<ControlPlaneDbContext> CreateDbContextWithSchemaAsync(CancellationToken cancellationToken)
    {
        var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
        if (!_schemaInitialized)
        {
            await _schemaLock.WaitAsync(cancellationToken);
            try
            {
                if (!_schemaInitialized)
                {
                    await db.Database.EnsureCreatedAsync(cancellationToken);
                    _schemaInitialized = true;
                }
            }
            finally
            {
                _schemaLock.Release();
            }
        }

        return db;
    }

    public async Task<AuditEvent> AppendEventAsync(
        Guid sessionId,
        Guid correlationId,
        string actorId,
        string action,
        string? scenarioId,
        SecurityMode mode,
        SecuritySeverity severity,
        string? ruleId,
        int? httpStatusCode,
        long? durationMs,
        string? evidenceReference,
        string sanitizedSummaryJson,
        bool isSimulated,
        DateTimeOffset? timestampUtc = null,
        CancellationToken cancellationToken = default)
    {
        EnsureAvailable();

        await _appendLock.WaitAsync(cancellationToken);
        try
        {
            EnsureAvailable();

            await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);

            var lastEvent = await db.AuditEvents
                .AsNoTracking()
                .OrderByDescending(e => e.SequenceNumber)
                .FirstOrDefaultAsync(cancellationToken);

            var nextSequence = (lastEvent?.SequenceNumber ?? 0L) + 1L;
            var previousHash = lastEvent?.RecordHash ?? AuditEvent.GenesisHash;

            var auditEvent = new AuditEvent(
                id: Guid.NewGuid(),
                sequenceNumber: nextSequence,
                timestampUtc: timestampUtc ?? DateTimeOffset.UtcNow,
                correlationId: correlationId,
                sessionId: sessionId,
                actorId: actorId,
                action: action,
                scenarioId: scenarioId,
                mode: mode,
                severity: severity,
                ruleId: ruleId,
                httpStatusCode: httpStatusCode,
                durationMs: durationMs,
                evidenceReference: evidenceReference,
                sanitizedSummaryJson: sanitizedSummaryJson,
                isSimulated: isSimulated,
                previousHash: previousHash);

            db.AuditEvents.Add(auditEvent);
            await db.SaveChangesAsync(cancellationToken);
            return auditEvent;
        }
        catch (Exception ex) when (ex is not AuditSubsystemDegradedException)
        {
            _simulatedFailure = true;
            throw new AuditSubsystemDegradedException(
                $"Fallo de escritura en PostgreSQL Audit Store (Fail-Closed activado): {ex.Message}");
        }
        finally
        {
            _appendLock.Release();
        }
    }

    public async Task<IReadOnlyList<AuditEvent>> QueryEventsAsync(
        AuditEventFilter? filter = null,
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        var query = db.AuditEvents.AsNoTracking().AsQueryable();

        if (filter is not null)
        {
            if (!string.IsNullOrWhiteSpace(filter.ScenarioId))
            {
                var scenarioId = filter.ScenarioId.Trim();
                query = query.Where(e => e.ScenarioId == scenarioId);
            }

            if (filter.Severity.HasValue)
            {
                query = query.Where(e => e.Severity == filter.Severity.Value);
            }

            if (filter.Mode.HasValue)
            {
                query = query.Where(e => e.Mode == filter.Mode.Value);
            }

            if (filter.CorrelationId.HasValue)
            {
                query = query.Where(e => e.CorrelationId == filter.CorrelationId.Value);
            }
        }

        return await query
            .OrderByDescending(e => e.SequenceNumber)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<SecurityAlert>> GetAlertsAsync(
        AlertStatus? status = null,
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        var query = db.SecurityAlerts.AsNoTracking().AsQueryable();

        if (status.HasValue)
        {
            query = query.Where(a => a.Status == status.Value);
        }

        return await query
            .OrderByDescending(a => a.LastSeenUtc)
            .ToListAsync(cancellationToken);
    }

    public async Task<SecurityAlert?> GetAlertByIdAsync(
        Guid alertId,
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        return await db.SecurityAlerts
            .AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == alertId, cancellationToken);
    }

    public async Task SaveOrUpdateAlertAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken = default)
    {
        EnsureAvailable();

        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        var exists = await db.SecurityAlerts.AnyAsync(a => a.Id == alert.Id, cancellationToken);
        if (exists)
        {
            db.SecurityAlerts.Update(alert);
        }
        else
        {
            db.SecurityAlerts.Add(alert);
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ChecklistItem>> GetChecklistItemsAsync(
        CancellationToken cancellationToken = default)
    {
        await _appendLock.WaitAsync(cancellationToken);
        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
            await db.Database.EnsureCreatedAsync(cancellationToken);
            await EnsureChecklistSeededAsync(db, cancellationToken);
            return await db.ChecklistItems
                .AsNoTracking()
                .OrderBy(c => c.Id)
                .ToListAsync(cancellationToken);
        }
        finally
        {
            _appendLock.Release();
        }
    }

    public async Task<ChecklistItem?> UpdateChecklistItemAsync(
        int id,
        bool isCompleted,
        string actorId,
        DateTimeOffset timestampUtc,
        CancellationToken cancellationToken = default)
    {
        EnsureAvailable();

        await _appendLock.WaitAsync(cancellationToken);
        try
        {
            EnsureAvailable();
            await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
            await db.Database.EnsureCreatedAsync(cancellationToken);
            await EnsureChecklistSeededAsync(db, cancellationToken);

            var item = await db.ChecklistItems.FirstOrDefaultAsync(c => c.Id == id, cancellationToken);
            if (item is null)
            {
                return null;
            }

            item.SetCompletion(isCompleted, actorId, timestampUtc);
            await db.SaveChangesAsync(cancellationToken);
            return item;
        }
        finally
        {
            _appendLock.Release();
        }
    }

    public async Task<IReadOnlyList<Evidence>> GetEvidencesAsync(
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        return await db.Evidences
            .AsNoTracking()
            .OrderByDescending(e => e.CreatedAtUtc)
            .ToListAsync(cancellationToken);
    }

    public async Task<Evidence?> GetEvidenceByIdAsync(
        string id,
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        return await db.Evidences
            .AsNoTracking()
            .FirstOrDefaultAsync(e => e.Id == id, cancellationToken);
    }

    public async Task SaveEvidenceAsync(
        Evidence evidence,
        CancellationToken cancellationToken = default)
    {
        EnsureAvailable();

        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        var exists = await db.Evidences.AnyAsync(e => e.Id == evidence.Id, cancellationToken);
        if (exists)
        {
            db.Evidences.Update(evidence);
        }
        else
        {
            db.Evidences.Add(evidence);
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task TamperEventForDemonstrationAsync(
        Guid eventId,
        string modifiedAction,
        CancellationToken cancellationToken = default)
    {
        await using var db = await CreateDbContextWithSchemaAsync(cancellationToken);
        var existing = await db.AuditEvents.FirstOrDefaultAsync(e => e.Id == eventId, cancellationToken)
            ?? throw new InvalidOperationException($"AuditEvent '{eventId}' not found.");

        var tampered = new AuditEvent(
            id: existing.Id,
            sequenceNumber: existing.SequenceNumber,
            timestampUtc: existing.TimestampUtc,
            correlationId: existing.CorrelationId,
            sessionId: existing.SessionId,
            actorId: existing.ActorId,
            action: modifiedAction,
            scenarioId: existing.ScenarioId,
            mode: existing.Mode,
            severity: existing.Severity,
            ruleId: existing.RuleId,
            httpStatusCode: existing.HttpStatusCode,
            durationMs: existing.DurationMs,
            evidenceReference: existing.EvidenceReference,
            sanitizedSummaryJson: existing.SanitizedSummaryJson,
            isSimulated: existing.IsSimulated,
            previousHash: existing.PreviousHash,
            explicitRecordHash: existing.RecordHash);

        db.Entry(existing).State = EntityState.Detached;
        db.AuditEvents.Update(tampered);
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task ResetAsync(CancellationToken cancellationToken = default)
    {
        await _appendLock.WaitAsync(cancellationToken);
        try
        {
            _simulatedFailure = false;
            await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
            await db.Database.EnsureCreatedAsync(cancellationToken);
            db.SecurityAlerts.RemoveRange(db.SecurityAlerts);
            db.AuditEvents.RemoveRange(db.AuditEvents);
            db.Evidences.RemoveRange(db.Evidences);
            db.ChecklistItems.RemoveRange(db.ChecklistItems);
            await db.SaveChangesAsync(cancellationToken);
            await EnsureChecklistSeededAsync(db, cancellationToken);
        }
        finally
        {
            _appendLock.Release();
        }
    }

    private static async Task EnsureChecklistSeededAsync(
        ControlPlaneDbContext db,
        CancellationToken cancellationToken)
    {
        if (await db.ChecklistItems.AnyAsync(cancellationToken))
        {
            return;
        }

        foreach (var def in PresentationCurriculumCatalog.GetDefaultChecklistItems())
        {
            db.ChecklistItems.Add(new ChecklistItem(def.Id, def.Title, def.Category));
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    private void EnsureAvailable()
    {
        if (_simulatedFailure)
        {
            throw new AuditSubsystemDegradedException(
                "El subsistema de auditoría PostgreSQL se encuentra en estado AUDIT DEGRADED (Fail-Closed).");
        }
    }
}
