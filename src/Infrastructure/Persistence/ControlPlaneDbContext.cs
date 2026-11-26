using Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Infrastructure.Persistence;

public sealed class ControlPlaneDbContext : DbContext
{
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<SecurityAlert> SecurityAlerts => Set<SecurityAlert>();
    public DbSet<PresentationSession> PresentationSessions => Set<PresentationSession>();
    public DbSet<ScenarioExecution> ScenarioExecutions => Set<ScenarioExecution>();
    public DbSet<Evidence> Evidences => Set<Evidence>();
    public DbSet<ChecklistItem> ChecklistItems => Set<ChecklistItem>();

    public ControlPlaneDbContext(DbContextOptions<ControlPlaneDbContext> options)
        : base(options)
    {
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AuditEvent>(entity =>
        {
            entity.ToTable("audit_events");
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.SequenceNumber).IsUnique();
            entity.HasIndex(e => e.CorrelationId);
            entity.HasIndex(e => e.ScenarioId);
            entity.Property(e => e.ActorId).HasMaxLength(128).IsRequired();
            entity.Property(e => e.Action).HasMaxLength(256).IsRequired();
            entity.Property(e => e.ScenarioId).HasMaxLength(128);
            entity.Property(e => e.RuleId).HasMaxLength(64);
            entity.Property(e => e.PreviousHash).HasMaxLength(128).IsRequired();
            entity.Property(e => e.RecordHash).HasMaxLength(128).IsRequired();
            entity.Property(e => e.SanitizedSummaryJson).IsRequired();
        });

        modelBuilder.Entity<SecurityAlert>(entity =>
        {
            entity.ToTable("security_alerts");
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => new { e.RuleId, e.ScenarioId, e.SessionId, e.Status });
            entity.Property(e => e.RuleId).HasMaxLength(64).IsRequired();
            entity.Property(e => e.Title).HasMaxLength(256).IsRequired();
            entity.Property(e => e.ScenarioId).HasMaxLength(128).IsRequired();
        });

        modelBuilder.Entity<PresentationSession>(entity =>
        {
            entity.ToTable("presentation_sessions");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.PresenterName).HasMaxLength(128).IsRequired();
            entity.Property(e => e.ActiveModuleId).HasMaxLength(32).IsRequired();
        });

        modelBuilder.Entity<ScenarioExecution>(entity =>
        {
            entity.ToTable("scenario_executions");
            entity.HasKey(e => e.RunId);
            entity.HasIndex(e => e.IdempotencyKey);
            entity.Property(e => e.ScenarioId).HasMaxLength(128).IsRequired();
            entity.Property(e => e.IdempotencyKey).HasMaxLength(128).IsRequired();
        });

        modelBuilder.Entity<Evidence>(entity =>
        {
            entity.ToTable("evidences");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasMaxLength(128);
            entity.Property(e => e.ScenarioId).HasMaxLength(128).IsRequired();
        });

        modelBuilder.Entity<ChecklistItem>(entity =>
        {
            entity.ToTable("checklist_items");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Title).HasMaxLength(512).IsRequired();
            entity.Property(e => e.Category).HasMaxLength(128).IsRequired();
        });
    }
}
