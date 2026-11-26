namespace Domain.Entities;

public sealed class PresentationSession
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string PresenterName { get; private set; }
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? EndedAtUtc { get; private set; }
    public bool IsProjectorMode { get; private set; }
    public string ActiveModuleId { get; private set; } = "MOD-00";

    private PresentationSession()
    {
        PresenterName = string.Empty;
    }

    public PresentationSession(string presenterName, Guid? id = null)
    {
        if (string.IsNullOrWhiteSpace(presenterName))
        {
            throw new ArgumentException("Presenter name is required.", nameof(presenterName));
        }

        if (id.HasValue)
        {
            Id = id.Value;
        }

        PresenterName = presenterName.Trim();
    }

    public void SetActiveModule(string moduleId)
    {
        if (string.IsNullOrWhiteSpace(moduleId))
        {
            throw new ArgumentException("Module ID is required.", nameof(moduleId));
        }

        ActiveModuleId = moduleId.Trim();
    }

    public void SetProjectorMode(bool enabled) => IsProjectorMode = enabled;

    public void EndSession(DateTimeOffset endedAtUtc) => EndedAtUtc = endedAtUtc;
}
