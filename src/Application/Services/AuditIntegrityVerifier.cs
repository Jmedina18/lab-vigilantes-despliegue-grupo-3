using Demo.Contracts;
using Domain.Entities;

namespace Application.Services;

public static class AuditIntegrityVerifier
{
    public static AuditIntegrityReportDto VerifyChain(IReadOnlyList<AuditEvent> orderedEvents)
    {
        var checkedAt = DateTimeOffset.UtcNow;
        if (orderedEvents.Count == 0)
        {
            return new AuditIntegrityReportDto(
                IsValid: true,
                TotalEventsVerified: 0,
                BrokenAtEventId: null,
                BrokenAtSequenceNumber: null,
                Summary: "Cadena de auditoría vacía (estado inicial íntegro).",
                CheckedAtUtc: checkedAt);
        }

        var expectedPreviousHash = AuditEvent.GenesisHash;
        for (var i = 0; i < orderedEvents.Count; i++)
        {
            var current = orderedEvents[i];
            if (!current.VerifyIntegrity(expectedPreviousHash))
            {
                return new AuditIntegrityReportDto(
                    IsValid: false,
                    TotalEventsVerified: i,
                    BrokenAtEventId: current.Id,
                    BrokenAtSequenceNumber: current.SequenceNumber,
                    Summary: $"Integridad comprometida en secuencia #{current.SequenceNumber} (EventId: {current.Id}). El hash almacenado o el enlace previo no coincide con el cálculo SHA-256 canónico.",
                    CheckedAtUtc: checkedAt);
            }

            expectedPreviousHash = current.RecordHash;
        }

        return new AuditIntegrityReportDto(
            IsValid: true,
            TotalEventsVerified: orderedEvents.Count,
            BrokenAtEventId: null,
            BrokenAtSequenceNumber: null,
            Summary: $"Cadena criptográfica SHA-256 verificada exitosamente ({orderedEvents.Count} eventos encadenados desde GENESIS).",
            CheckedAtUtc: checkedAt);
    }
}
