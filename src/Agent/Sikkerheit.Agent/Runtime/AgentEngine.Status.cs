using Sikkerheit.Agent.Status;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Runtime;

public sealed partial class AgentEngine
{
    private bool _scanning;
    public Action? LocalStatusChanged { private get; set; }

    public LocalAgentStatus LocalStatus(bool running = true)
    {
        var state = _position.State == AgentState.Backoff ? _position.BackoffReturn ?? AgentState.Active : _position.State;
        var deliveryBlocked = _s.State.GetBool(StateKeys.DeliverySchemaBlocked);
        var label = state == AgentState.Active && deliveryBlocked ? "deliveryblocked"
            : state == AgentState.Active && _s.State.GetBool(StateKeys.ConfigRejected) ? "configurationrejected"
            : state == AgentState.Active && _s.State.Get(StateKeys.ScanFailure) is not null ? "runtimeerror" : state.ToString().ToLowerInvariant();
        var now = Now;
        var retry = _position.State == AgentState.Backoff ? _s.State.GetTime(StateKeys.BackoffUntil) : null;
        var stage = deliveryBlocked ? "delivery" : _scanning ? "none" : _s.State.Get(StateKeys.ScanFailure) switch
        {
            "queue_write" => "storage",
            "batch_build" => "assembly",
            not null => "collection",
            _ => _position.State == AgentState.Backoff || _s.Api.LastRequestSucceeded == false ? "connection" : "none",
        };
        return new(2, now, Environment.ProcessId, _s.AgentVersion, label,
            deliveryBlocked || _position.State == AgentState.Backoff ? "retrying" : _s.Api.LastRequestSucceeded switch { true => "available", false => "retrying", null => "unknown" },
            running, _scanning, _s.State.GetTime(StateKeys.LastCheckInAt), _s.State.GetTime(StateKeys.LastScanAt),
            _configuration?.CheckInIntervalHours ?? 4)
        {
            Stage = stage,
            LastScanAttemptAt = _s.State.GetTime(StateKeys.LastScanAttemptAt),
            LastReceiptAt = _s.State.GetTime(StateKeys.LastReceiptAt),
            RetryAt = running && retry > now ? retry : null,
        };
    }

    private async Task RunScanWithStatusAsync(CancellationToken ct)
    {
        _scanning = true;
        try { LocalStatusChanged?.Invoke(); await RunScanAsync(ct).ConfigureAwait(false); }
        finally { _scanning = false; LocalStatusChanged?.Invoke(); }
    }
}
