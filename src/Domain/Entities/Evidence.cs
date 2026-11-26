using Domain.Enums;

namespace Domain.Entities;

public sealed class Evidence
{
    public string Id { get; init; }
    public string ScenarioId { get; init; }
    public SecurityMode Mode { get; init; }
    public Guid CorrelationId { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; }
    public bool IsSimulated { get; init; }
    public string EvidenceType { get; init; }
    public string SanitizedPayloadJson { get; init; } = "{}";
    public string ArtifactHashSha256 { get; init; } = string.Empty;

    private Evidence()
    {
        Id = string.Empty;
        ScenarioId = string.Empty;
        EvidenceType = string.Empty;
    }

    public Evidence(
        string id,
        string scenarioId,
        SecurityMode mode,
        Guid correlationId,
        DateTimeOffset createdAtUtc,
        bool isSimulated,
        string evidenceType,
        string sanitizedPayloadJson,
        string artifactHashSha256)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ArgumentException("Id is required.", nameof(id));
        }

        if (string.IsNullOrWhiteSpace(scenarioId))
        {
            throw new ArgumentException("ScenarioId is required.", nameof(scenarioId));
        }

        Id = id.Trim();
        ScenarioId = scenarioId.Trim();
        Mode = mode;
        CorrelationId = correlationId;
        CreatedAtUtc = createdAtUtc.ToUniversalTime();
        IsSimulated = isSimulated;
        EvidenceType = string.IsNullOrWhiteSpace(evidenceType) ? "JsonObservation" : evidenceType.Trim();
        SanitizedPayloadJson = string.IsNullOrWhiteSpace(sanitizedPayloadJson) ? "{}" : sanitizedPayloadJson.Trim();
        ArtifactHashSha256 = artifactHashSha256?.Trim() ?? string.Empty;
    }
}
