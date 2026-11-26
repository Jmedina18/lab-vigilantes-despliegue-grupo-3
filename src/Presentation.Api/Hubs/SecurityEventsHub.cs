using System.Collections.Concurrent;
using Application.Contracts;
using Demo.Contracts;
using Microsoft.AspNetCore.SignalR;

namespace Presentation.Api.Hubs;

public sealed class SecurityEventsHub : Hub
{
    private readonly ISecurityEventBroadcaster _broadcaster;

    public SecurityEventsHub(ISecurityEventBroadcaster broadcaster)
    {
        _broadcaster = broadcaster;
    }

    public async Task<IReadOnlyList<LiveSecurityEventNotificationDto>> SyncRecentEvents(int maxCount = 50) =>
        await _broadcaster.GetRecentNotificationsAsync(maxCount, Context.ConnectionAborted);
}

public sealed class SignalRSecurityEventBroadcaster : ISecurityEventBroadcaster
{
    private const int MaxBufferSize = 200;
    private readonly IHubContext<SecurityEventsHub> _hubContext;
    private readonly ConcurrentQueue<LiveSecurityEventNotificationDto> _recentNotifications = new();

    public SignalRSecurityEventBroadcaster(IHubContext<SecurityEventsHub> hubContext)
    {
        _hubContext = hubContext;
    }

    public async Task BroadcastAuditEventAsync(AuditEventDto auditEvent, CancellationToken cancellationToken = default)
    {
        var notification = new LiveSecurityEventNotificationDto(
            Type: "AuditEventCreated",
            TimestampUtc: auditEvent.TimestampUtc,
            CorrelationId: auditEvent.CorrelationId,
            ScenarioId: auditEvent.ScenarioId ?? "system",
            RuleId: auditEvent.RuleId,
            Severity: auditEvent.Severity,
            Summary: $"{auditEvent.Action} ({auditEvent.Mode})");

        EnqueueNotification(notification);
        await _hubContext.Clients.All.SendAsync("SecurityEventReceived", notification, cancellationToken);
        await _hubContext.Clients.All.SendAsync("AuditEventCreated", auditEvent, cancellationToken);
    }

    public async Task BroadcastAlertAsync(SecurityAlertDto alert, string notificationType, CancellationToken cancellationToken = default)
    {
        var notification = new LiveSecurityEventNotificationDto(
            Type: notificationType,
            TimestampUtc: alert.LastSeenUtc,
            CorrelationId: alert.CorrelationId,
            ScenarioId: alert.ScenarioId,
            RuleId: alert.RuleId,
            Severity: alert.Severity,
            Summary: $"[{alert.RuleId}] {alert.Title} (x{alert.OccurrenceCount})");

        EnqueueNotification(notification);
        await _hubContext.Clients.All.SendAsync("SecurityEventReceived", notification, cancellationToken);
        await _hubContext.Clients.All.SendAsync(notificationType, alert, cancellationToken);
    }

    public Task<IReadOnlyList<LiveSecurityEventNotificationDto>> GetRecentNotificationsAsync(
        int maxCount = 50,
        CancellationToken cancellationToken = default)
    {
        var items = _recentNotifications
            .Reverse()
            .Take(Math.Clamp(maxCount, 1, MaxBufferSize))
            .ToArray();

        return Task.FromResult<IReadOnlyList<LiveSecurityEventNotificationDto>>(items);
    }

    private void EnqueueNotification(LiveSecurityEventNotificationDto notification)
    {
        _recentNotifications.Enqueue(notification);
        while (_recentNotifications.Count > MaxBufferSize && _recentNotifications.TryDequeue(out _))
        {
        }
    }
}
