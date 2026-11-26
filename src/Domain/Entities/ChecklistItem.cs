namespace Domain.Entities;

public sealed class ChecklistItem
{
    public int Id { get; init; }
    public string Title { get; init; }
    public string Category { get; init; }
    public bool IsCompleted { get; private set; }
    public string? VerifiedBy { get; private set; }
    public DateTimeOffset? VerifiedAtUtc { get; private set; }

    private ChecklistItem()
    {
        Title = string.Empty;
        Category = string.Empty;
    }

    public ChecklistItem(int id, string title, string category, bool isCompleted = false)
    {
        if (id is < 1 or > 10)
        {
            throw new ArgumentOutOfRangeException(nameof(id), "Production checklist items must be numbered 1 through 10.");
        }

        if (string.IsNullOrWhiteSpace(title))
        {
            throw new ArgumentException("Title is required.", nameof(title));
        }

        Id = id;
        Title = title.Trim();
        Category = string.IsNullOrWhiteSpace(category) ? "Production Control" : category.Trim();
        IsCompleted = isCompleted;
    }

    public void SetCompletion(bool completed, string actorId, DateTimeOffset timestampUtc)
    {
        IsCompleted = completed;
        if (completed)
        {
            VerifiedBy = string.IsNullOrWhiteSpace(actorId) ? "presenter" : actorId.Trim();
            VerifiedAtUtc = timestampUtc.ToUniversalTime();
        }
        else
        {
            VerifiedBy = null;
            VerifiedAtUtc = null;
        }
    }
}
